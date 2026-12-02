//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	osexec "os/exec"

	"github.com/chrom-ar/hkr-connector/internal/agent"
	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/identity"
	"github.com/chrom-ar/hkr-connector/internal/listener"
	"github.com/chrom-ar/hkr-connector/internal/netplumb"
	"github.com/chrom-ar/hkr-connector/internal/runtime"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
	"github.com/chrom-ar/hkr-connector/internal/violations"
)

func run(ctx context.Context, state identity.State, key ed25519.PrivateKey) error {
	if err := netplumb.Ready(); err != nil {
		return err
	}
	engine, err := runtime.Detect()
	if err != nil {
		return err
	}
	b, err := discover(state)
	if err != nil {
		return err
	}
	if len(b.Segments) == 0 {
		return errors.New("this machine is on no private network to test")
	}
	slog.Info("boundary", "segments", b.Report()["segments"], "excluded", b.Report()["excluded"])

	client := &tunnel.Client{State: state, Key: key, Version: Version, HTTPClient: httpClient()}
	up := func() listener.Upstream {
		if s := client.Session(); s != nil {
			return s
		}
		return nil
	}
	fence := &plumber{boundary: b}
	reporter := &reporter{client: client, agg: violations.NewAggregator(10000), boundary: b}
	a := &agent.Agent{Runtime: engine, Net: fence, ConnectorID: state.ConnectorID}
	a.OnStarted = func(pid int, runID string) {
		fence.startListeners(ctx, up, a.RunID)
		reporter.watch(ctx, pid, runID)
	}
	a.OnStopped = reporter.stop
	client.Handler = a
	client.OnReady = func(s *tunnel.Session) {
		h := frame.Header{"t": "boundary"}
		for k, v := range b.Report() {
			h[k] = v
		}
		_ = s.Send(h, nil)
	}
	go reporter.flushLoop(ctx)
	return client.Run(ctx)
}

func discover(state identity.State) (boundary.Boundary, error) {
	ifaces, err := boundary.Host()
	if err != nil {
		return boundary.Boundary{}, err
	}
	var exclusions []netip.Prefix
	for _, e := range state.Engagement.LanExclusions {
		if p, err := netip.ParsePrefix(e); err == nil {
			exclusions = append(exclusions, p)
		}
	}
	return boundary.Discover(ifaces, exclusions), nil
}

// plumber fences the toolbox on the first IPv4 segment the host is on.
type plumber struct {
	boundary boundary.Boundary
	once     sync.Once
}

func (p *plumber) Plumb(ctx context.Context, pid int) (netip.Prefix, error) {
	parent, host, seg, err := p.uplink()
	if err != nil {
		return netip.Prefix{}, err
	}
	gw := defaultGateway(seg)
	addr, err := netplumb.PickAddress(ctx, seg, host, gw, netplumb.ARP{Iface: parent})
	if err != nil {
		return netip.Prefix{}, err
	}
	prefix := netip.PrefixFrom(addr, seg.Bits())
	return prefix, netplumb.Apply(ctx, netplumb.Plan{PID: pid, Parent: parent, Address: prefix, Gateway: gw, Boundary: p.boundary})
}

func (p *plumber) Unplumb(ctx context.Context) { _ = netplumb.Teardown(ctx) }

func (p *plumber) uplink() (string, netip.Addr, netip.Prefix, error) {
	ifaces, err := boundary.Host()
	if err != nil {
		return "", netip.Addr{}, netip.Prefix{}, err
	}
	for _, i := range ifaces {
		for _, a := range i.Addrs {
			for _, s := range p.boundary.Segments {
				if s.Addr().Is4() && s == a.Masked() {
					return i.Name, a.Addr(), s, nil
				}
			}
		}
	}
	return "", netip.Addr{}, netip.Prefix{}, errors.New("no IPv4 segment to attach the toolbox to")
}

// defaultGateway is the host's default route, when it lies on seg.
func defaultGateway(seg netip.Prefix) netip.Addr {
	out, err := execOutput("ip", "-4", "route", "show", "default")
	if err != nil {
		return netip.Addr{}
	}
	fields := strings.Fields(out)
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			if gw, err := netip.ParseAddr(fields[i+1]); err == nil && seg.Contains(gw) {
				return gw
			}
		}
	}
	return netip.Addr{}
}

func (p *plumber) startListeners(ctx context.Context, up func() listener.Upstream, runID func() string) {
	p.once.Do(func() {
		go retryListen(ctx, "100.127.255.1:8787", func(l net.Listener) error {
			return (&http.Server{Handler: listener.HTTP(up), ReadHeaderTimeout: 30 * time.Second}).Serve(l)
		})
		go retryListen(ctx, "100.127.255.1:8788", func(l net.Listener) error {
			return listener.Connect(l, up, runID)
		})
	})
}

// The link address exists only while a toolbox is plumbed; listen when it does.
func retryListen(ctx context.Context, addr string, serve func(net.Listener) error) {
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			time.Sleep(time.Second)
			continue
		}
		go func() { <-ctx.Done(); l.Close() }()
		if err := serve(l); err != nil && ctx.Err() == nil {
			slog.Warn("listener stopped", "addr", addr, "error", err)
		}
		l.Close()
	}
}

// reporter sends what the boundary refused, every 10 s.
type reporter struct {
	client   *tunnel.Client
	agg      *violations.Aggregator
	boundary boundary.Boundary
	mu       sync.Mutex
	runID    string
	cancel   context.CancelFunc
}

func (r *reporter) watch(ctx context.Context, pid int, runID string) {
	r.stop()
	wctx, cancel := context.WithCancel(ctx)
	r.mu.Lock()
	r.runID, r.cancel = runID, cancel
	r.mu.Unlock()
	go func() {
		err := violations.Listen(wctx, pid, netplumb.LogGroup, func(e violations.Event) { r.agg.Add(e, time.Now()) })
		if err != nil && wctx.Err() == nil {
			slog.Error("could not read the boundary's refusals", "error", err)
		}
	}()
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
		s := r.client.Session()
		r.mu.Lock()
		runID := r.runID
		r.mu.Unlock()
		if s == nil || runID == "" {
			continue // kept in the aggregator, up to its cap, until HKr is back
		}
		for _, page := range violations.Pages(r.agg.Flush(runID, r.boundary)) {
			list := make([]any, len(page))
			for i, it := range page {
				list[i] = it
			}
			if err := s.Send(frame.Header{"t": "violations", "items": list}, nil); err != nil {
				// Kept for the next flush: nothing refused goes unreported.
				r.agg.Requeue(page)
				slog.Warn("could not report refusals; will retry", "error", fmt.Sprint(err))
			}
		}
	}
}

func execOutput(name string, args ...string) (string, error) {
	out, err := osexec.Command(name, args...).Output()
	return string(out), err
}
