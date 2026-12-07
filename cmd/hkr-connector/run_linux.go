//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	osexec "os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/chrom-ar/hkr-connector/internal/agent"
	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/identity"
	"github.com/chrom-ar/hkr-connector/internal/imagecache"
	"github.com/chrom-ar/hkr-connector/internal/l2activity"
	"github.com/chrom-ar/hkr-connector/internal/listener"
	"github.com/chrom-ar/hkr-connector/internal/neighbours"
	"github.com/chrom-ar/hkr-connector/internal/netplumb"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
	"github.com/chrom-ar/hkr-connector/internal/scope"
	"github.com/chrom-ar/hkr-connector/internal/tally"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
	"github.com/chrom-ar/hkr-connector/internal/violations"
)

func run(ctx context.Context, opts runOptions, state identity.State, key identity.Key) error {
	if err := netplumb.Ready(); err != nil {
		return err
	}
	link, err := listener.Listen(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = link.Close() }()
	engine, runtimeName, err := chooseRuntime(runtime.DefaultSockets(), filepath.Join(opts.stateDir, "runtime"))
	if err != nil {
		return err
	}
	slog.Info("toolbox runtime", "runtime", runtimeName)
	images, err := imagecache.Open(filepath.Join(opts.stateDir, "images"), opts.imageCache)
	if err != nil {
		return err
	}
	sc := scope.New(state.Engagement.LanExclusions, discoverOn(opts.interfaces))
	if len(sc.Next().Segments) == 0 {
		if len(opts.interfaces) > 0 {
			return fmt.Errorf("no private network to test on %s", strings.Join(opts.interfaces, ", "))
		}
		return errors.New("this machine is on no private network to test")
	}
	client := &tunnel.Client{State: state, Key: key, Version: Version, HTTPClient: httpClient()}
	fence := &plumber{scope: sc, ifaces: opts.interfaces}
	ex := newExclusions(sc, opts.interfaces, fence.gateway(ctx), client)
	fence.dropped = ex.Dropped
	// A device excluded since the last look is found before it is fenced.
	fence.beforeRun = func(ctx context.Context) { ex.refresh(ctx, true) }
	ex.refresh(ctx, true)
	report := ex.report()
	slog.Info("boundary", "segments", report["segments"], "excluded", report["excluded"])

	up := func() listener.Upstream {
		if s := client.Session(); s != nil {
			return s
		}
		return nil
	}
	dmg := newDamage(client, sc.Enforced)
	ex.holds = dmg.holds
	dmg.macOf = func(ctx context.Context, a netip.Addr) net.HardwareAddr {
		parent, _, err := fence.uplink()
		if err != nil {
			return nil
		}
		found, err := neighbours.Probe(ctx, parent, []netip.Addr{a})
		if err != nil || len(found) == 0 || ex.gateway.IsValid() && bytes.Equal(found[0].MAC, ex.table.Latest(ex.gateway)) {
			return nil
		}
		return found[0].MAC
	}
	reason := func(e violations.Event) string {
		return refusalReason(sc.Enforced(), ex.Dropped(), dmg.Halted, e)
	}
	reporter := newReporter(client, reason, sc.Enforced)
	owned, err := agent.OpenRecord(filepath.Join(opts.stateDir, "toolboxes.json"))
	if err != nil {
		return fmt.Errorf("reading the record of toolboxes: %w", err)
	}
	limits := opts.limits
	if limits.Memory == 0 {
		limits.Memory = defaultMemory()
	}
	slog.Info("toolbox limits", "memory_gib", limits.Memory>>30, "pids", limits.Pids, "disk_gib", opts.diskLimit>>30)
	a := &agent.Agent{Runtime: engine, Net: fence, Images: images, ConnectorID: state.ConnectorID, Repository: opts.repository, Owned: owned, Limits: limits}
	go serveLink(ctx, link, up)
	a.OnStarted = func(pid int, runID string) {
		reporter.watch(ctx, pid, runID)
		ex.watch(ctx, pid)
		dmg.start(ctx, pid, runID)
	}
	a.OnStopped = func() {
		reporter.stop()
		ex.stop()
		dmg.stop()
		if sc.EndRun() {
			ex.ReportNow()
		}
	}
	out := &outbox{}
	flush := func() {
		if s := client.Session(); s != nil {
			out.flush(func(h map[string]any) error { return s.Send(h, nil) })
		}
	}
	stopToolbox := func(ctx context.Context, reason string) {
		if runID := a.RunID(); runID != "" {
			out.add(frame.Header{"t": "toolbox_stopped", "run_id": runID, "reason": reason})
		}
		if err := a.End(ctx); err != nil {
			// Still running: the watcher that asked tries again.
			slog.Error("could not remove the toolbox", "error", err)
		}
		flush()
	}
	ex.unfenced = func(ctx context.Context) { stopToolbox(ctx, "fence_update_failed") }
	dmg.unfenced = ex.unfenced
	go stopWhenOver(ctx, opts.diskLimit, time.Minute, a.DiskUsed, func(ctx context.Context) {
		slog.Error("the toolbox wrote past its disk limit; stopping it", "limit_gib", opts.diskLimit>>30)
		stopToolbox(ctx, "disk_limit")
	})
	go stopWhenOffline(ctx, offlineLimit, 5*time.Second, client.LastHeard,
		func() bool { return a.RunID() != "" },
		func(ctx context.Context) {
			slog.Error("HKr has been unreachable too long; stopping the toolbox", "after", offlineLimit)
			stopToolbox(ctx, "hkr_unreachable")
		})
	client.Handler = handler{agent: a, damage: dmg}
	client.OnReady = func(s *tunnel.Session) {
		ex.Report(s)
		_ = s.Send(hostFrame(runtimeName), nil)
		dmg.ReportAll()
		flush()
	}
	client.OnExclusions = func(list []string) {
		changed, tightened := sc.Set(list)
		if !changed {
			return
		}
		state.Engagement.LanExclusions = list
		if err := identity.SaveState(opts.stateDir, state); err != nil {
			slog.Error("could not save the new exclusions; they hold until the connector restarts", "error", err)
		}
		if tightened {
			ex.refence(ctx)
		}
		// Look the new exclusions' devices up now, not at the next timer.
		go ex.refresh(ctx, true)
		ex.ReportNow()
	}
	go reporter.flushLoop(ctx)
	go ex.loop(ctx)
	// A toolbox an earlier process left is unfenced from here on: nothing
	// would apply new exclusions or damage control to it.
	if err := a.End(ctx); err != nil {
		return fmt.Errorf("a toolbox an earlier run left could not be removed: %w", err)
	}
	// The session outlives a stop by the last report: it closes once that
	// went out.
	clientCtx, closeClient := context.WithCancel(context.WithoutCancel(ctx))
	defer closeClient()
	go func() {
		select {
		case <-ctx.Done():
			reporter.lastReport()
		case <-clientCtx.Done():
		}
		closeClient()
	}()
	err = client.Run(clientCtx)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	// Nothing supervises a toolbox once this process is gone. If one is
	// left, exit as a failure, even when revoked: systemd starts the
	// connector again, and it tries again before anything else.
	ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if endErr := a.End(ectx); endErr != nil {
		// Not wrapped: a revoked connector must not exit as done.
		return fmt.Errorf("%s; and a toolbox could not be removed: %w", err.Error(), endErr)
	}
	return err
}

// defaultMemory is the toolbox's share of this machine's memory: 75%.
func defaultMemory() int64 {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0
	}
	total := info.Totalram * uint64(info.Unit) / 4 * 3
	return int64(min(total, math.MaxInt64))
}

// offlineLimit is how long a toolbox may run without HKr reachable.
const offlineLimit = 15 * time.Minute

// hostFrame is what HKr needs to know of this machine: the toolbox image's
// platform, and where the toolbox runs.
func hostFrame(runtimeName string) frame.Header {
	var u unix.Utsname
	_ = unix.Uname(&u)
	return frame.Header{"t": "host", "arch": goruntime.GOARCH, "runtime": runtimeName, "kernel": unix.ByteSliceToString(u.Release[:])}
}

// discoverOn finds the boundary on the named interfaces, or on all of them,
// as they are when it is asked.
func discoverOn(names []string) scope.Discover {
	return func(exclusions []netip.Prefix) boundary.Boundary {
		ifaces, err := boundary.Host(names)
		if err != nil {
			slog.Error("could not read the host's interfaces", "error", err)
			return boundary.Boundary{}
		}
		if len(names) > 0 {
			return boundary.DiscoverNamed(ifaces, exclusions)
		}
		return boundary.Discover(ifaces, exclusions)
	}
}

// plumber fences the toolbox on the first IPv4 segment the host is on.
type plumber struct {
	scope   *scope.Scope
	ifaces  []string // as runOptions has them
	dropped func() []net.HardwareAddr
	// beforeRun looks excluded devices up before a toolbox is fenced.
	beforeRun func(context.Context)
}

// gateway is the router of the toolbox's segment; zero for none.
func (p *plumber) gateway(ctx context.Context) netip.Addr {
	_, seg, err := p.uplink()
	if err != nil {
		return netip.Addr{}
	}
	return defaultGateway(ctx, seg)
}

func (p *plumber) Plumb(ctx context.Context, pid int) (netip.Prefix, error) {
	parent, seg, err := p.uplink()
	if err != nil {
		return netip.Prefix{}, err
	}
	gw := defaultGateway(ctx, seg)
	if p.beforeRun != nil {
		p.beforeRun(ctx)
	}
	fence := hostFence(ctx, p.scope.BeginRun(), p.dropped())
	usable := func(a netip.Addr) bool {
		return fence.Boundary.Allows(a) && !slices.Contains(fence.Host, a) && !slices.Contains(fence.Routers, a)
	}
	addr, err := netplumb.PickAddress(ctx, seg, usable, netplumb.ARP{Iface: parent})
	if err != nil {
		p.scope.EndRun()
		return netip.Prefix{}, err
	}
	prefix := netip.PrefixFrom(addr, seg.Bits())
	plan := netplumb.Plan{PID: pid, Parent: parent, Address: prefix, Gateway: gw, Fence: fence}
	if err := netplumb.Apply(ctx, plan); err != nil {
		p.scope.EndRun()
		return netip.Prefix{}, err
	}
	return prefix, nil
}

func (p *plumber) Unplumb(ctx context.Context) { _ = netplumb.Teardown(ctx) }

func (p *plumber) uplink() (string, netip.Prefix, error) {
	ifaces, err := boundary.Host(p.ifaces)
	if err != nil {
		return "", netip.Prefix{}, err
	}
	for _, i := range ifaces {
		for _, a := range i.Addrs {
			for _, s := range p.scope.Next().Segments {
				if s.Addr().Is4() && s == a.Masked() {
					return i.Name, s, nil
				}
			}
		}
	}
	return "", netip.Prefix{}, errors.New("no IPv4 segment to attach the toolbox to")
}

// defaultGateway is the host's default route, when it lies on seg.
func defaultGateway(ctx context.Context, seg netip.Prefix) netip.Addr {
	for _, gw := range routers(ctx, false) {
		if seg.Contains(gw) {
			return gw
		}
	}
	return netip.Addr{}
}

// hostFence is the fence for b: with this host's own addresses and
// hardware addresses, on every interface, and its routers'.
func hostFence(ctx context.Context, b boundary.Boundary, dropped []net.HardwareAddr) netplumb.Fence {
	f := netplumb.Fence{Boundary: b, Dropped: dropped, Routers: append(routers(ctx, false), routers(ctx, true)...)}
	list, err := net.Interfaces()
	if err != nil {
		return f
	}
	for _, i := range list {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(i.HardwareAddr) == 6 {
			f.HostMACs = append(f.HostMACs, i.HardwareAddr)
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					f.Host = append(f.Host, ip.Unmap())
				}
			}
		}
	}
	return f
}

// routers are the next hops of the host's default IPv4 or IPv6 routes.
func routers(ctx context.Context, ipv6 bool) []netip.Addr {
	cmd := osexec.CommandContext(ctx, "ip", "-4", "route", "show", "default")
	if ipv6 {
		cmd = osexec.CommandContext(ctx, "ip", "-6", "route", "show", "default")
	}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseVia(string(out))
}

func parseVia(routes string) []netip.Addr {
	var out []netip.Addr
	fields := strings.Fields(routes)
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			if a, err := netip.ParseAddr(fields[i+1]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// serveLink answers the toolbox on its link until ctx ends.
func serveLink(ctx context.Context, l net.Listener, up func() listener.Upstream) {
	srv := &http.Server{Handler: listener.HTTP(up), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	// Closed on the way out, the listener ends quietly.
	if err := srv.Serve(l); err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		slog.Error("the toolbox's listener stopped", "error", err)
	}
}

// reporter sends what the boundary refused and the toolbox's L2 activity,
// every 10 s.
type reporter struct {
	client   *tunnel.Client
	refusals *violations.Aggregator
	l2       *l2activity.Tally
	reason   func(violations.Event) string
	boundary func() boundary.Boundary
	mu       sync.Mutex
	runID    string
	cancel   context.CancelFunc
}

func newReporter(client *tunnel.Client, reason func(violations.Event) string, b func() boundary.Boundary) *reporter {
	return &reporter{
		client: client, reason: reason, boundary: b,
		refusals: violations.NewAggregator(10000, reason), l2: l2activity.NewTally(10000),
	}
}

func (r *reporter) watch(ctx context.Context, pid int, runID string) {
	r.stop()
	wctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.runID, r.cancel = runID, cancel
	r.mu.Unlock()
	go nsnflog.Keep(wctx, pid, netplumb.LogGroup, r.refused)
	go nsnflog.Keep(wctx, pid, netplumb.L2Group, r.sent)
}

// refused counts what the fence refused: a non-IP frame as L2 activity,
// anything else as a violation.
func (r *reporter) refused(p nsnflog.Packet) {
	now := time.Now()
	if p.Lost > 0 {
		r.refusals.Unrecorded(int(p.Lost), now)
	}
	if frame, ok := p.Frame(); ok {
		if f, ok := l2activity.Parse(frame); ok {
			r.l2.Add(f, true, now)
			return
		}
	}
	dst, network := p.Split()
	if e, ok := violations.Parse(network, dst); ok {
		if frame, ok := p.Frame(); ok {
			e.SrcMAC = slices.Clone(net.HardwareAddr(frame[6:12]))
		}
		r.refusals.Add(e, now)
		return
	}
	// An IP ethertype heading something that is not IP: still a refusal.
	if frame, ok := p.Frame(); ok {
		r.l2.Add(l2activity.Unreadable(frame), true, now)
	}
}

// sent counts the ARP and LLDP the fence let out.
func (r *reporter) sent(p nsnflog.Packet) {
	if frame, ok := p.Frame(); ok {
		if f, ok := l2activity.Parse(frame); ok {
			r.l2.Add(f, false, time.Now())
		}
	}
}

func (r *reporter) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
}

func (r *reporter) flushLoop(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r.flush()
	}
}

// flush sends what was counted, if HKr is there; otherwise it is kept, up
// to the caps, until HKr is back.
func (r *reporter) flush() *tunnel.Session {
	s := r.client.Session()
	r.mu.Lock()
	runID := r.runID
	r.mu.Unlock()
	if s == nil || runID == "" {
		return nil
	}
	send(s, "violations", r.refusals.Flush(runID), r.refusals.Requeue)
	send(s, "l2_activity", r.l2.Flush(runID, r.boundary().Allows), r.l2.Requeue)
	return s
}

// lastReport sends what was counted since the last flush and waits, up to
// a few seconds, for it to go out: a stop must not lose it.
func (r *reporter) lastReport() {
	if s := r.flush(); s != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.Drained(ctx)
	}
}

// send reports items in pages; a page that cannot be sent is requeued for
// the next flush, so nothing goes unreported.
func send(s *tunnel.Session, t string, items []map[string]any, requeue func([]map[string]any)) {
	for _, page := range tally.Pages(items) {
		list := make([]any, len(page))
		for i, it := range page {
			list[i] = it
		}
		if err := s.Send(frame.Header{"t": t, "items": list}, nil); err != nil {
			requeue(page)
			slog.Warn("could not report to HKr; will retry", "frame", t, "error", fmt.Sprint(err))
		}
	}
}
