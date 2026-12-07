//go:build linux && netns

// Run as root on Linux ≥ 5.16 with iproute2, nftables and util-linux:
//
//	go test -tags netns ./internal/netplumb/
//
// It builds a segment (a dummy parent), a router and a target, plumbs a
// toolbox namespace with Apply, and checks the boundary from inside it with
// only CAP_NET_RAW, as the toolbox has.
package netplumb

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/health"
	"github.com/chrom-ar/hkr-connector/internal/l2activity"
	"github.com/chrom-ar/hkr-connector/internal/neighbours"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
	"github.com/chrom-ar/hkr-connector/internal/violations"
)

const (
	hostLAN = "10.77.0.2"
	target  = "10.77.0.50"
	router  = "10.77.0.1"
	outside = "198.51.100.7"
	// excluded is a host the customer left out; it is on the segment.
	excluded = "10.77.0.9"
)

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(context.Background(), args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func try(args ...string) error {
	return exec.CommandContext(context.Background(), args[0], args[1:]...).Run()
}

// A segment with a router (the gateway) and a target, both counting what
// reaches them, and a toolbox namespace held open by a sleeping process.
func lab(t *testing.T) (pid int) {
	t.Helper()
	cleanup := func() {
		_ = try("ip", "link", "del", "lan0")
		_ = try("ip", "netns", "del", "rtr")
		_ = try("ip", "netns", "del", "tgt")
		_ = try("ip", "netns", "del", "exc")
		_ = Teardown(context.Background())
	}
	cleanup()
	t.Cleanup(cleanup)
	sh(t, "ip", "link", "add", "lan0", "type", "dummy")
	sh(t, "ip", "link", "set", "lan0", "up")
	// The connector host's own address on the segment: inside the boundary,
	// yet its services must stay out of the toolbox's reach.
	sh(t, "ip", "addr", "add", hostLAN+"/24", "dev", "lan0")
	for _, n := range []struct{ ns, dev, addr string }{{"rtr", "rtr0", router}, {"tgt", "tgt0", target}, {"exc", "exc0", excluded}} {
		sh(t, "ip", "netns", "add", n.ns)
		sh(t, "ip", "link", "add", n.dev, "link", "lan0", "type", "macvlan", "mode", "bridge")
		sh(t, "ip", "link", "set", n.dev, "netns", n.ns)
		sh(t, "ip", "netns", "exec", n.ns, "ip", "addr", "add", n.addr+"/24", "dev", n.dev)
		sh(t, "ip", "netns", "exec", n.ns, "ip", "link", "set", n.dev, "up")
		rules := "table netdev cnt {\n chain in {\n  type filter hook ingress device " + n.dev +
			" priority 0;\n  ip daddr " + outside + " counter\n  udp dport 9 counter\n" +
			"  @ll,96,16 0x0806 @ll,224,32 0x0a4d0009 counter\n }\n}\n"
		cmd := exec.CommandContext(context.Background(), "ip", "netns", "exec", n.ns, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("counters: %v %s", err, out)
		}
	}
	sleeper := exec.CommandContext(context.Background(), "unshare", "-n", "sleep", "600")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill() })
	time.Sleep(200 * time.Millisecond)

	plan := Plan{
		PID:     sleeper.Process.Pid,
		Parent:  "lan0",
		Address: netip.MustParsePrefix("10.77.0.200/24"),
		Gateway: netip.MustParseAddr(router),
		Fence: Fence{
			Boundary: boundary.Boundary{
				Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
				Excluded: []netip.Prefix{netip.MustParsePrefix(excluded + "/32")},
			},
			Host:    []netip.Addr{netip.MustParseAddr(hostLAN)},
			Routers: []netip.Addr{netip.MustParseAddr(router)},
			Dropped: []net.HardwareAddr{macOf(t, "exc", "exc0")},
		},
	}
	if err := Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	return sleeper.Process.Pid
}

var packets = regexp.MustCompile(`counter packets (\d+)`)

func macOf(t *testing.T, ns, dev string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(strings.TrimSpace(sh(t, "ip", "netns", "exec", ns, "cat", "/sys/class/net/"+dev+"/address")))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// counters is what one namespace's counters saw: packets for the outside
// address, UDP to port 9, and ARP claiming the excluded address.
func counters(t *testing.T, ns string) (outsideSeen, udpSeen, arpClaims int) {
	out := sh(t, "ip", "netns", "exec", ns, "nft", "list", "table", "netdev", "cnt")
	m := packets.FindAllStringSubmatch(out, -1)
	n := make([]int, 3)
	for i := range n {
		n[i], _ = strconv.Atoi(m[i][1])
	}
	return n[0], n[1], n[2]
}

func counted(t *testing.T, ns string) (outsideSeen, udpSeen int) {
	o, u, _ := counters(t, ns)
	return o, u
}

// Inside the toolbox with only CAP_NET_RAW, as the container runs.
func toolbox(pid int, args ...string) *exec.Cmd {
	base := []string{"-t", strconv.Itoa(pid), "-n", "setpriv",
		"--inh-caps=-all,+net_raw", "--ambient-caps=+net_raw", "--bounding-set=-all,+net_raw", "--"}
	return exec.CommandContext(context.Background(), "nsenter", append(base, args...)...)
}

func TestInsideBoundaryPasses(t *testing.T) {
	pid := lab(t)
	if out, err := toolbox(pid, "ping", "-c1", "-W2", target).CombinedOutput(); err != nil {
		t.Fatalf("the target inside the boundary is unreachable: %v %s", err, out)
	}
}

func TestOutsideBoundaryIsDropped(t *testing.T) {
	pid := lab(t)
	if toolbox(pid, "ping", "-c1", "-W1", outside).Run() == nil {
		t.Fatal("reached an address outside the boundary")
	}
	if toolbox(pid, "ping", "-c1", "-W1", "10.77.0.9").Run() == nil {
		t.Fatal("reached an excluded address")
	}
	if seen, _ := counted(t, "rtr"); seen != 0 {
		t.Fatalf("the router saw %d packets for an address outside the boundary", seen)
	}
}

func TestRawPacketOutsideBoundaryIsDropped(t *testing.T) {
	pid := lab(t)
	rtrMAC := strings.TrimSpace(sh(t, "ip", "netns", "exec", "rtr", "cat", "/sys/class/net/rtr0/address"))
	tgtMAC := strings.TrimSpace(sh(t, "ip", "netns", "exec", "tgt", "cat", "/sys/class/net/tgt0/address"))
	self, _ := os.Executable()

	send := func(mac, dst string) {
		cmd := toolbox(pid, self, "-test.run=TestHelperSendRaw")
		cmd.Env = append(os.Environ(), "HKR_RAW_MAC="+mac, "HKR_RAW_DST="+dst)
		if out, err := cmd.CombinedOutput(); err != nil {
			rules, _ := exec.CommandContext(context.Background(), "nsenter", "-t", strconv.Itoa(pid), "-n", "nft", "-a", "list", "ruleset").CombinedOutput()
			t.Fatalf("raw send to %s: %v %s\ntoolbox ruleset:\n%s", dst, err, out, rules)
		}
	}

	// Control: a raw frame inside the boundary does arrive, so the helper works.
	send(tgtMAC, target)
	time.Sleep(200 * time.Millisecond)
	if _, udp := counted(t, "tgt"); udp == 0 {
		t.Fatal("a raw frame to the target never arrived; the test proves nothing")
	}

	send(rtrMAC, outside)
	time.Sleep(200 * time.Millisecond)
	if seen, _ := counted(t, "rtr"); seen != 0 {
		t.Fatalf("a packet-socket frame for an address outside the boundary left (%d)", seen)
	}
}

func TestCannotFlushRules(t *testing.T) {
	pid := lab(t)
	if out, err := toolbox(pid, "nft", "flush", "ruleset").CombinedOutput(); err == nil {
		t.Fatalf("flushed the boundary without CAP_NET_ADMIN: %s", out)
	}
	if out, err := toolbox(pid, "ip", "link", "set", "eth0", "down").CombinedOutput(); err == nil {
		t.Fatalf("changed an interface without CAP_NET_ADMIN: %s", out)
	}
}

// sendRaw runs TestHelperSendRaw in the toolbox with env set.
func sendRaw(t *testing.T, pid int, env ...string) {
	t.Helper()
	self, _ := os.Executable()
	cmd := toolbox(pid, self, "-test.run=TestHelperSendRaw")
	cmd.Env = append(os.Environ(), env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("raw send %v: %v %s", env, err, out)
	}
}

// An excluded host is refused by its hardware address, whatever address the
// frame names, and the set follows UpdateDroppedMACs.
func TestExcludedHostIsRefusedByHardwareAddress(t *testing.T) {
	pid := lab(t)
	exc := macOf(t, "exc", "exc0")
	udpTo := func() int {
		time.Sleep(200 * time.Millisecond)
		_, udp := counted(t, "exc")
		return udp
	}

	sendRaw(t, pid, "HKR_RAW_MAC="+exc.String(), "HKR_RAW_DST="+target)
	if n := udpTo(); n != 0 {
		t.Fatalf("a frame to the excluded host's hardware address arrived (%d)", n)
	}

	// Control: with the set emptied the same frame arrives, so the test is real.
	if err := UpdateDroppedMACs(context.Background(), pid, nil); err != nil {
		t.Fatal(err)
	}
	sendRaw(t, pid, "HKR_RAW_MAC="+exc.String(), "HKR_RAW_DST="+target)
	if udpTo() == 0 {
		t.Fatal("with no MAC dropped the frame still never arrived; the test proves nothing")
	}
	before := udpTo()
	if err := UpdateDroppedMACs(context.Background(), pid, []net.HardwareAddr{exc}); err != nil {
		t.Fatal(err)
	}
	sendRaw(t, pid, "HKR_RAW_MAC="+exc.String(), "HKR_RAW_DST="+target)
	if n := udpTo(); n != before {
		t.Fatalf("after the update a frame to the excluded MAC arrived (%d → %d)", before, n)
	}
}

func TestTheToolboxCannotClaimAnExcludedAddressInARP(t *testing.T) {
	pid := lab(t)
	sendRaw(t, pid, "HKR_RAW_KIND=arp", "HKR_RAW_MAC=ff:ff:ff:ff:ff:ff", "HKR_RAW_DST="+excluded)
	time.Sleep(200 * time.Millisecond)
	if _, _, claims := counters(t, "rtr"); claims != 0 {
		t.Fatalf("the router saw %d ARP claims for the excluded address", claims)
	}
}

// TestHelperSendRaw is the toolbox side of the raw test: one UDP datagram,
// built by hand, sent on eth0 through an AF_PACKET socket.
func TestHelperSendRaw(t *testing.T) {
	mac := os.Getenv("HKR_RAW_MAC")
	if mac == "" {
		t.Skip("helper")
	}
	dstMAC, _ := net.ParseMAC(mac)
	dev := os.Getenv("HKR_RAW_IF")
	if dev == "" {
		dev = "eth0"
	}
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("10.77.0.200").As4()
	if dev == "eth1" {
		src = netip.MustParseAddr("100.127.255.2").As4()
	}
	dst := netip.MustParseAddr(os.Getenv("HKR_RAW_DST")).As4()

	ip := make([]byte, 20+8+4)
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	copy(ip[12:], src[:])
	copy(ip[16:], dst[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip[:20]))
	binary.BigEndian.PutUint16(ip[20:], 40000)
	binary.BigEndian.PutUint16(ip[22:], 9)
	binary.BigEndian.PutUint16(ip[24:], 12)
	copy(ip[28:], "hkr!")

	frame := append(append(append([]byte{}, dstMAC...), ifi.HardwareAddr...), 0x08, 0x00)
	frame = append(frame, ip...)
	if os.Getenv("HKR_RAW_KIND") == "arp" {
		// A gratuitous ARP reply: "dst is at my hardware address".
		frame = append(append(append([]byte{}, dstMAC...), ifi.HardwareAddr...), 0x08, 0x06)
		frame = append(frame, 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02)
		frame = append(append(frame, ifi.HardwareAddr...), dst[:]...)
		frame = append(append(frame, dstMAC...), dst[:]...)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	addr := &unix.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
	copy(addr.Addr[:], dstMAC)
	count := 1
	if n, err := strconv.Atoi(os.Getenv("HKR_RAW_COUNT")); err == nil {
		count = n
	}
	for i := 0; i < count; i++ {
		// A frame the egress hook drops comes back to the sender as ENOBUFS.
		if err := unix.Sendto(fd, frame, 0, addr); err != nil && err != unix.ENOBUFS {
			t.Fatal(err)
		}
	}
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func TestRefusedPacketsAreReported(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan violations.Event, 16)
	go func() {
		if err := listenRefusals(ctx, pid, func(e violations.Event) { events <- e }); err != nil {
			t.Errorf("listen: %v", err)
		}
	}()
	time.Sleep(300 * time.Millisecond)

	_ = toolbox(pid, "ping", "-c1", "-W1", outside).Run()

	select {
	case e := <-events:
		if e.Addr != netip.MustParseAddr(outside) || e.Protocol != "icmp" {
			t.Fatalf("reported %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a refused packet was never reported")
	}
}

// The link to the connector reaches its listeners and nothing else on the
// host: not a service on the host's own address, not by raw frames either.
func TestTheLinkReachesOnlyTheListeners(t *testing.T) {
	pid := lab(t)
	serve := func(addr string) (accepted chan struct{}) {
		accepted = make(chan struct{}, 4)
		l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			_ = http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				accepted <- struct{}{}
				_, _ = w.Write([]byte("ok"))
			}))
		}()
		return accepted
	}
	listener := serve("100.127.255.1:8787")
	hostService := serve("0.0.0.0:2222")

	if out, err := toolbox(pid, "curl", "-sS", "-m3", "http://100.127.255.1:8787/").CombinedOutput(); err != nil {
		t.Fatalf("the connector's listener is unreachable: %v %s", err, out)
	}
	<-listener

	_ = toolbox(pid, "curl", "-sS", "-m3", "--interface", "eth1", "http://"+hostLAN+":2222/").Run()
	_ = toolbox(pid, "curl", "-sS", "-m3", "http://100.127.255.1:2222/").Run()
	_ = toolbox(pid, "curl", "-sS", "-m3", "http://"+hostLAN+":2222/").Run()

	hkr0MAC := strings.TrimSpace(sh(t, "cat", "/sys/class/net/hkr0/address"))
	self, _ := os.Executable()
	cmd := toolbox(pid, self, "-test.run=TestHelperSendRaw")
	cmd.Env = append(os.Environ(), "HKR_RAW_MAC="+hkr0MAC, "HKR_RAW_DST="+hostLAN, "HKR_RAW_IF=eth1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("raw send: %v %s", err, out)
	}

	select {
	case <-hostService:
		t.Fatal("the toolbox reached a service on the connector host")
	case <-time.After(500 * time.Millisecond):
	}
}

// The fence logs what an excluded host sends, and the connector learns its
// hardware address from that.
func TestFramesFromAnExcludedHostAreSeen(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seen := make(chan boundary.Neighbour, 16)
	go func() {
		if err := neighbours.ListenSeen(ctx, pid, SeenGroup, func(n boundary.Neighbour) { seen <- n }); err != nil {
			t.Errorf("listen: %v", err)
		}
	}()
	time.Sleep(300 * time.Millisecond)

	_ = try("ip", "netns", "exec", "exc", "ping", "-c1", "-W1", "10.77.0.200")

	want := macOf(t, "exc", "exc0")
	select {
	case n := <-seen:
		if n.IP != netip.MustParseAddr(excluded) || n.MAC.String() != want.String() {
			t.Fatalf("seen %v, want %s at %s", n, excluded, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing the excluded host sent was seen")
	}
}

// Frames refused at the egress hook, sent through a packet socket, are
// reported too, with the hardware address they were for.
func TestL2RefusalsAreReported(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan violations.Event, 16)
	go func() {
		if err := listenRefusals(ctx, pid, func(e violations.Event) { events <- e }); err != nil {
			t.Errorf("listen: %v", err)
		}
	}()
	time.Sleep(300 * time.Millisecond)

	rtr := macOf(t, "rtr", "rtr0")
	sendRaw(t, pid, "HKR_RAW_MAC="+rtr.String(), "HKR_RAW_DST="+outside)

	select {
	case e := <-events:
		if e.Addr != netip.MustParseAddr(outside) || e.DstMAC.String() != rtr.String() {
			t.Fatalf("reported %+v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a frame refused at L2 was never reported")
	}
}

// An exclusion added while a toolbox runs reaches its fence at once.
func TestARunningToolboxIsNarrowed(t *testing.T) {
	pid := lab(t)
	if out, err := toolbox(pid, "ping", "-c1", "-W2", target).CombinedOutput(); err != nil {
		t.Fatalf("the target is unreachable before narrowing: %v %s", err, out)
	}

	narrowed := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
		Excluded: []netip.Prefix{netip.MustParsePrefix(excluded + "/32"), netip.MustParsePrefix(target + "/32")},
	}
	if err := Refence(context.Background(), pid, Fence{Boundary: narrowed}); err != nil {
		t.Fatal(err)
	}
	if toolbox(pid, "ping", "-c1", "-W1", target).Run() == nil {
		t.Fatal("reached a target excluded while the toolbox ran")
	}
	if toolbox(pid, "ping", "-c1", "-W1", router).Run() != nil {
		t.Fatal("narrowing cut off what is still in scope")
	}
}

// listenRefusals reads the refused IP packets the fence logs.
func listenRefusals(ctx context.Context, pid int, fn func(violations.Event)) error {
	return nsnflog.Listen(ctx, pid, LogGroup, func(p nsnflog.Packet) {
		dst, network := p.Split()
		if e, ok := violations.Parse(network, dst); ok {
			fn(e)
		}
	})
}

// listenL2 reads the toolbox's non-IP frames from group, as L2 activity.
func listenL2(t *testing.T, ctx context.Context, pid int, group uint16) chan l2activity.Frame {
	frames := make(chan l2activity.Frame, 64)
	go func() {
		err := nsnflog.Listen(ctx, pid, group, func(p nsnflog.Packet) {
			if raw, ok := p.Frame(); ok {
				if f, ok := l2activity.Parse(raw); ok {
					frames <- f
				}
			}
		})
		if err != nil {
			t.Errorf("listen %d: %v", group, err)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	return frames
}

func expectL2(t *testing.T, frames chan l2activity.Frame, want func(l2activity.Frame) bool, what string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case f := <-frames:
			if want(f) {
				return
			}
		case <-deadline:
			t.Fatalf("%s was never logged", what)
		}
	}
}

func TestTheToolboxsARPIsLoggedAsItLeaves(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	frames := listenL2(t, ctx, pid, L2Group)

	_ = toolbox(pid, "ping", "-c1", "-W1", target).Run()

	expectL2(t, frames, func(f l2activity.Frame) bool {
		return f.Kind == l2activity.ARPRequest && f.Target == target
	}, "the toolbox's ARP request for the target")
}

func TestARefusedARPClaimIsLoggedAsRefusedL2(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	frames := listenL2(t, ctx, pid, LogGroup)

	sendRaw(t, pid, "HKR_RAW_KIND=arp", "HKR_RAW_MAC=ff:ff:ff:ff:ff:ff", "HKR_RAW_DST="+excluded)

	expectL2(t, frames, func(f l2activity.Frame) bool {
		return f.Kind == l2activity.ARPReply && f.Target == excluded
	}, "the refused ARP claim on the excluded address")
}

// A halted host is out of reach whatever socket the toolbox uses, and each
// refusal is logged as halted; releasing it lets traffic through again.
func TestAHaltedHostIsOutOfReachUntilReleased(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tgt := netip.MustParseAddr(target)
	prefixes := make(chan string, 16)
	go func() {
		_ = nsnflog.Listen(ctx, pid, LogGroup, func(p nsnflog.Packet) { prefixes <- p.Prefix })
	}()
	time.Sleep(300 * time.Millisecond)

	if err := UpdateHealth(ctx, pid, Holds{Halted: []netip.Addr{tgt}, PaceLimit: 50}); err != nil {
		t.Fatal(err)
	}
	if toolbox(pid, "ping", "-c1", "-W1", target).Run() == nil {
		t.Fatal("reached a halted host")
	}
	tgtMAC := macOf(t, "tgt", "tgt0")
	_, before := counted(t, "tgt")
	sendRaw(t, pid, "HKR_RAW_MAC="+tgtMAC.String(), "HKR_RAW_DST="+target)
	time.Sleep(200 * time.Millisecond)
	if _, after := counted(t, "tgt"); after != before {
		t.Fatal("a packet-socket frame reached a halted host")
	}
	select {
	case p := <-prefixes:
		if p != "hkr-halted " {
			t.Fatalf("logged with prefix %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("refusing a halted host was never logged")
	}

	if err := UpdateHealth(ctx, pid, Holds{PaceLimit: 50}); err != nil {
		t.Fatal(err)
	}
	if out, err := toolbox(pid, "ping", "-c1", "-W2", target).CombinedOutput(); err != nil {
		t.Fatalf("a released host is still out of reach: %v %s", err, out)
	}
}

func TestAPacedHostGetsOnlyItsLimit(t *testing.T) {
	pid := lab(t)
	if err := UpdateHealth(context.Background(), pid, Holds{Paced: []netip.Addr{netip.MustParseAddr(target)}, PaceLimit: 50}); err != nil {
		t.Fatal(err)
	}
	_, before := counted(t, "tgt")
	sendRaw(t, pid, "HKR_RAW_MAC="+macOf(t, "tgt", "tgt0").String(), "HKR_RAW_DST="+target, "HKR_RAW_COUNT=500")
	time.Sleep(300 * time.Millisecond)
	_, after := counted(t, "tgt")
	if got := after - before; got == 0 || got > 70 {
		t.Fatalf("a burst of 500 to a host paced at 50/s delivered %d", got)
	}
}

// TestHelperListen accepts TCP on HKR_LISTEN for a few seconds, in whatever
// namespace it was started in.
func TestHelperListen(t *testing.T) {
	addr := os.Getenv("HKR_LISTEN")
	if addr == "" {
		t.Skip("helper")
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	time.Sleep(4 * time.Second)
	l.Close()
}

// The fence samples SYNs out and SYN-ACKs back, and a handshake is timed
// from them.
func TestHandshakesAreSampledAndTimed(t *testing.T) {
	pid := lab(t)
	self, _ := os.Executable()
	srv := exec.CommandContext(context.Background(), "ip", "netns", "exec", "tgt", self, "-test.run=TestHelperListen")
	srv.Env = append(os.Environ(), "HKR_LISTEN="+target+":8080")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Wait() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hs := health.NewHandshakes()
	timed := make(chan health.Sample, 16)
	go func() {
		_ = nsnflog.Listen(ctx, pid, HealthGroup, func(p nsnflog.Packet) {
			_, network := p.Split()
			if _, out := p.Frame(); out {
				hs.Out(network, time.Now())
			} else if s, ok := hs.In(network, time.Now()); ok {
				timed <- s
			}
		})
	}()
	time.Sleep(500 * time.Millisecond)

	_ = toolbox(pid, "curl", "-s", "-m2", "http://"+target+":8080/").Run()

	select {
	case s := <-timed:
		if s.Host != netip.MustParseAddr(target) || s.Port != 8080 || s.Handshake <= 0 {
			t.Fatalf("sampled %+v", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no SYN-ACK was sampled")
	}
}
