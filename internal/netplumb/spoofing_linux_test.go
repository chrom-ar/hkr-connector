//go:build linux && netns

package netplumb

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/neighbours"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
)

// toolboxMAC is the hardware address of the toolbox's dev.
func toolboxMAC(t *testing.T, pid int, dev string) net.HardwareAddr {
	t.Helper()
	out := sh(t, "nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "-o", "link", "show", dev)
	f := strings.Fields(out[strings.Index(out, "link/ether"):])
	m, err := net.ParseMAC(f[1])
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// arrivals counts, in the target's namespace, the unicast frames the
// toolbox sends it.
type arrivals struct {
	t   *testing.T
	pid int
	tgt net.HardwareAddr
}

func countArrivals(t *testing.T, pid int) *arrivals {
	a := &arrivals{t: t, pid: pid, tgt: macOf(t, "tgt", "tgt0")}
	rules := "table netdev arrivals {\n chain in {\n  type filter hook ingress device tgt0 priority 0;\n" +
		"  ether saddr " + toolboxMAC(t, pid, "eth0").String() + " ether daddr " + a.tgt.String() + " counter\n }\n}\n"
	cmd := exec.CommandContext(context.Background(), "ip", "netns", "exec", "tgt", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("arrivals counter: %v %s", err, out)
	}
	return a
}

func (a *arrivals) count() int {
	time.Sleep(200 * time.Millisecond)
	out := sh(a.t, "ip", "netns", "exec", "tgt", "nft", "list", "table", "netdev", "arrivals")
	m := packets.FindStringSubmatch(out)
	n, _ := strconv.Atoi(m[1])
	return n
}

// arrives sends one frame of the given ethertype and payload from the
// toolbox to the target, and reports whether it got there.
func (a *arrivals) arrives(etherType uint16, payload []byte) bool {
	a.t.Helper()
	before := a.count()
	sendFrame(a.t, a.pid, "eth0", a.tgt, etherType, payload)
	return a.count() > before
}

func sendFrame(t *testing.T, pid int, dev string, dst net.HardwareAddr, etherType uint16, payload []byte) {
	t.Helper()
	body := binary.BigEndian.AppendUint16(nil, etherType)
	self, _ := os.Executable()
	cmd := toolbox(pid, self, "-test.run=^TestHelperSendFrame$")
	cmd.Env = append(os.Environ(), "HKR_FRAME_IF="+dev, "HKR_FRAME_DST="+dst.String(), "HKR_FRAME="+hex.EncodeToString(append(body, payload...)))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("send frame: %v %s", err, out)
	}
}

// TestHelperSendFrame sends HKR_FRAME (ethertype and payload, in hex) from
// the toolbox's own hardware address to HKR_FRAME_DST.
func TestHelperSendFrame(t *testing.T) {
	raw := os.Getenv("HKR_FRAME")
	if raw == "" {
		t.Skip("helper")
	}
	body, _ := hex.DecodeString(raw)
	dst, _ := net.ParseMAC(os.Getenv("HKR_FRAME_DST"))
	ifi, err := net.InterfaceByName(os.Getenv("HKR_FRAME_IF"))
	if err != nil {
		t.Fatal(err)
	}
	frame := append(append(append([]byte{}, dst...), ifi.HardwareAddr...), body...)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	addr := &unix.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
	copy(addr.Addr[:], dst)
	if err := unix.Sendto(fd, frame, 0, addr); err != nil && err != unix.ENOBUFS {
		t.Fatal(err)
	}
}

const (
	etherIPv4 = 0x0800
	etherARP  = 0x0806
	etherIPv6 = 0x86dd
)

// ipv4 is an IPv4 packet to the target, with options (none when nil),
// carrying payload.
func ipv4(src string, proto byte, options, payload []byte) []byte {
	hl := 20 + len(options)
	p := make([]byte, hl, hl+len(payload))
	p[0], p[8], p[9] = 0x40|byte(hl/4), 64, proto
	binary.BigEndian.PutUint16(p[2:], uint16(hl+len(payload)))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(target).As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], options)
	binary.BigEndian.PutUint16(p[10:], checksum(p[:hl]))
	return append(p, payload...)
}

func udp(sport, dport uint16) []byte {
	u := make([]byte, 12)
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], 12)
	copy(u[8:], "hkr!")
	return u
}

// ipv6 is an IPv6 packet whose first header after the fixed one is next.
func ipv6(src, dst string, next byte, payload []byte) []byte {
	p := make([]byte, 40, 40+len(payload))
	p[0], p[6], p[7] = 0x60, next, 255
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	return append(p, payload...)
}

// icmp6 is an ICMPv6 message of type typ, its body zeroed.
func icmp6(typ byte) []byte { return append([]byte{typ, 0, 0, 0}, make([]byte, 20)...) }

// hopByHop is a hop-by-hop header with a router alert, before next.
func hopByHop(next byte) []byte { return []byte{next, 0, 5, 2, 0, 0, 1, 0} }

// arpClaim is an ARP reply saying sender is at the toolbox's address.
func arpClaim(self net.HardwareAddr, sender, target string) []byte {
	s, d := netip.MustParseAddr(sender).As4(), netip.MustParseAddr(target).As4()
	p := []byte{0, 1, 8, 0, 6, 4, 0, 2}
	p = append(append(p, self...), s[:]...)
	return append(append(p, make([]byte, 6)...), d[:]...)
}

const self4 = "10.77.0.200"

// The toolbox may send from any in-scope address, as a man in the middle
// between hosts in scope does, but not from an excluded host, the gateway,
// the connector host, or outside the boundary.
func TestTheToolboxSendsOnlyFromInScopeAddresses(t *testing.T) {
	pid := lab(t)
	a := countArrivals(t, pid)
	for _, src := range []string{self4, "10.77.0.77", "0.0.0.0"} {
		if !a.arrives(etherIPv4, ipv4(src, 17, nil, udp(40000, 9))) {
			t.Errorf("a datagram from %s was refused", src)
		}
	}
	for _, src := range []string{excluded, router, hostLAN, outside} {
		if a.arrives(etherIPv4, ipv4(src, 17, nil, udp(40000, 9))) {
			t.Errorf("a datagram from %s left", src)
		}
	}
	if !a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", 17, udp(40000, 9))) {
		t.Error("a link-local IPv6 datagram was refused")
	}
	if a.arrives(etherIPv6, ipv6("fd99::1", "fe80::50", 17, udp(40000, 9))) {
		t.Error("an IPv6 datagram from outside the boundary left")
	}
}

func TestTheToolboxCannotClaimTheGatewayOrTheHostInARP(t *testing.T) {
	pid := lab(t)
	a := countArrivals(t, pid)
	me := toolboxMAC(t, pid, "eth0")
	if !a.arrives(etherARP, arpClaim(me, "10.77.0.77", target)) {
		t.Fatal("an ARP claim on an in-scope address was refused")
	}
	for _, claimed := range []string{router, hostLAN} {
		if a.arrives(etherARP, arpClaim(me, claimed, target)) {
			t.Errorf("an ARP claim on %s left", claimed)
		}
	}
}

func TestNoRogueRouterOrDHCPServer(t *testing.T) {
	pid := lab(t)
	a := countArrivals(t, pid)
	if !a.arrives(etherIPv4, ipv4(self4, 17, nil, udp(68, 67))) {
		t.Fatal("a DHCP client's datagram was refused")
	}
	if a.arrives(etherIPv4, ipv4(self4, 17, nil, udp(67, 68))) {
		t.Error("a DHCP server's reply left")
	}
	if a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", 17, udp(547, 546))) {
		t.Error("a DHCPv6 server's reply left")
	}
	if !a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", 58, icmp6(135))) {
		t.Fatal("a neighbour solicitation was refused")
	}
	if a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", 58, icmp6(134))) {
		t.Error("a router advertisement left")
	}
}

// Header options could hide a neighbour message from the rules that read
// fixed offsets; only the ones IGMP and MLD need leave.
func TestOnlyTheOptionsMulticastNeedsLeave(t *testing.T) {
	pid := lab(t)
	a := countArrivals(t, pid)
	routerAlert := []byte{0x94, 4, 0, 0}
	if !a.arrives(etherIPv4, ipv4(self4, 2, routerAlert, make([]byte, 8))) {
		t.Error("an IGMP report with a router alert was refused")
	}
	if a.arrives(etherIPv4, ipv4(self4, 17, routerAlert, udp(40000, 9))) {
		t.Error("a datagram with IPv4 options left")
	}
	if !a.arrives(etherIPv6, ipv6("fe80::77", "ff02::16", 0, append(hopByHop(58), icmp6(143)...))) {
		t.Error("an MLD report was refused")
	}
	if a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", 0, append(hopByHop(58), icmp6(136)...))) {
		t.Error("a neighbour advertisement behind a hop-by-hop header left")
	}
	for _, next := range []byte{43, 60} {
		if a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", next, append([]byte{58, 0, 0, 0, 0, 0, 0, 0}, icmp6(136)...))) {
			t.Errorf("a neighbour advertisement behind header %d left", next)
		}
	}
	fragment := []byte{17, 0, 0, 0, 0, 0, 0, 1}
	if !a.arrives(etherIPv6, ipv6("fe80::77", "fe80::50", 44, append(fragment, udp(40000, 9)...))) {
		t.Error("an IPv6 fragment was refused")
	}
}

// Exclusions that overlap, as when one device's exclusion is widened to
// its subnet, install and hold.
func TestOverlappingExclusionsAreEnforced(t *testing.T) {
	pid := lab(t)
	widened := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
		Excluded: []netip.Prefix{
			netip.MustParsePrefix(excluded + "/32"), netip.MustParsePrefix("10.77.0.0/28"),
			netip.MustParsePrefix(target + "/32"), netip.MustParsePrefix("10.77.0.48/28"),
		},
	}
	if err := Refence(context.Background(), pid, Fence{Boundary: widened}); err != nil {
		t.Fatal(err)
	}
	if toolbox(pid, "ping", "-c1", "-W1", target).Run() == nil {
		t.Fatal("reached a target inside a widened exclusion")
	}
}

// Only the toolbox's own link address may speak ARP to the host, so it
// cannot fill or poison the host's neighbour table.
func TestTheLinkCarriesNoForeignARP(t *testing.T) {
	pid := lab(t)
	hkr0, _ := net.ParseMAC(strings.TrimSpace(sh(t, "cat", "/sys/class/net/hkr0/address")))
	link := toolboxMAC(t, pid, "eth1")
	request := func(sender string) []byte {
		s, d := netip.MustParseAddr(sender).As4(), netip.MustParseAddr("100.127.255.1").As4()
		p := []byte{0, 1, 8, 0, 6, 4, 0, 1}
		p = append(append(p, link...), s[:]...)
		return append(append(p, make([]byte, 6)...), d[:]...)
	}
	sendFrame(t, pid, "eth1", hkr0, etherARP, request("10.77.0.77"))
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(sh(t, "ip", "neigh", "show", "dev", "hkr0"), "10.77.0.77") {
		t.Fatal("the toolbox put a foreign address in the host's neighbour table")
	}
}

// The listener is for the toolbox alone: a host on the LAN that routes the
// link address through the connector host does not reach it.
func TestTheLANCannotReachTheListener(t *testing.T) {
	lab(t)
	cleanup := func() { _ = try("ip", "netns", "del", "lan") }
	cleanup()
	t.Cleanup(cleanup)
	sh(t, "ip", "netns", "add", "lan")
	sh(t, "ip", "link", "add", "lanv0", "type", "veth", "peer", "name", "lanv1", "netns", "lan")
	sh(t, "ip", "addr", "add", "10.78.0.1/24", "dev", "lanv0")
	sh(t, "ip", "link", "set", "lanv0", "up")
	sh(t, "ip", "netns", "exec", "lan", "ip", "addr", "add", "10.78.0.2/24", "dev", "lanv1")
	sh(t, "ip", "netns", "exec", "lan", "ip", "link", "set", "lanv1", "up")
	sh(t, "ip", "netns", "exec", "lan", "ip", "route", "add", "100.127.255.1/32", "via", "10.78.0.1")

	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "0.0.0.0:8787")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	connects := func(addr string) bool {
		return try("ip", "netns", "exec", "lan", "timeout", "2", "bash", "-c", "exec 3<>/dev/tcp/"+addr+"/8787") == nil
	}
	if !connects("10.78.0.1") {
		t.Fatal("the LAN host cannot reach the host at all; the test proves nothing")
	}
	if connects("100.127.255.1") {
		t.Fatal("a host on the LAN reached the listener")
	}
}

// A device excluded only by a small IPv6 prefix is asked for its hardware
// address, so the fence can refuse it at link-local too.
func TestSmallIPv6ExclusionsAreProbed(t *testing.T) {
	lab(t)
	sh(t, "ip", "netns", "exec", "exc", "ip", "addr", "add", "fd77::9/64", "dev", "exc0", "nodad")
	sh(t, "ip", "link", "add", "prb0", "link", "lan0", "type", "macvlan", "mode", "bridge")
	sh(t, "sysctl", "-qw", "net.ipv6.conf.prb0.accept_dad=0")
	sh(t, "ip", "addr", "add", "fd77::2/64", "dev", "prb0", "nodad")
	sh(t, "ip", "link", "set", "prb0", "up")
	time.Sleep(300 * time.Millisecond)

	found, err := neighbours.Probe(context.Background(), "prb0", []netip.Addr{netip.MustParseAddr("fd77::9")})
	if err != nil {
		t.Fatal(err)
	}
	want := macOf(t, "exc", "exc0")
	if len(found) != 1 || found[0].MAC.String() != want.String() {
		t.Fatalf("found %v, want fd77::9 at %s", found, want)
	}
}

// TestHelperForgeNFLOG sends every netfilter netlink socket in its
// namespace a logged packet of its own making, prefixed "hkr-forged ".
func TestHelperForgeNFLOG(t *testing.T) {
	if os.Getenv("HKR_FORGE_NFLOG") == "" {
		t.Skip("helper")
	}
	table, err := os.ReadFile("/proc/net/netlink")
	if err != nil {
		t.Fatal(err)
	}
	prefix := append([]byte("hkr-forged "), 0)
	attrs := binary.NativeEndian.AppendUint16(nil, uint16(4+len(prefix)))
	attrs = binary.NativeEndian.AppendUint16(attrs, 10)
	attrs = append(attrs, prefix...)
	for len(attrs)%4 != 0 {
		attrs = append(attrs, 0)
	}
	body := append([]byte{unix.AF_INET, 0, 0, LogGroup}, attrs...)
	msg := binary.NativeEndian.AppendUint32(nil, uint32(16+len(body)))
	msg = binary.NativeEndian.AppendUint16(msg, 4<<8)
	msg = append(append(msg, make([]byte, 10)...), body...)

	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, line := range strings.Split(string(table), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "12" || f[2] == "0" {
			continue
		}
		pid, _ := strconv.ParseUint(f[2], 10, 32)
		err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Pid: uint32(pid)})
		fmt.Printf("sent to %d: %v\n", pid, err)
	}
}

// Only the kernel's logged packets are read: the toolbox cannot feed the
// connector forged refusals, sightings of excluded hosts or handshake times.
func TestTheToolboxCannotForgeLoggedPackets(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prefixes := make(chan string, 16)
	go func() { _ = nsnflog.Listen(ctx, pid, LogGroup, func(p nsnflog.Packet) { prefixes <- p.Prefix }) }()
	time.Sleep(300 * time.Millisecond)

	self, _ := os.Executable()
	cmd := toolbox(pid, self, "-test.run=^TestHelperForgeNFLOG$")
	cmd.Env = append(os.Environ(), "HKR_FORGE_NFLOG=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("forge: %v %s", err, out)
	}
	// Without CAP_NET_ADMIN the kernel refuses to pass a netfilter message
	// to any socket but its own.
	if !strings.Contains(string(out), "sent to ") || strings.Contains(string(out), ": <nil>") {
		t.Fatalf("the toolbox could address the connector's socket:\n%s", out)
	}
	_ = toolbox(pid, "ping", "-c1", "-W1", outside).Run()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case p := <-prefixes:
			if p == "hkr-forged " {
				t.Fatal("a packet the toolbox forged was read as logged")
			}
			if p == "hkr-drop " {
				return
			}
		case <-deadline:
			t.Fatal("the real refusal was never read; the test proves nothing")
		}
	}
}

// A process number reused by a host process must not get the fence: the
// host's own network would be rebuilt as the toolbox's.
func TestApplyRefusesTheHostsOwnNamespace(t *testing.T) {
	lab(t)
	plan := Plan{PID: os.Getpid(), Parent: "lan0", Address: netip.MustParsePrefix("10.77.0.201/24"),
		Fence: Fence{Boundary: boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}}}}
	if err := Apply(context.Background(), plan); err == nil {
		t.Fatal("fenced the host's own namespace")
	}
	if try("nft", "list", "table", "inet", "hkr") == nil {
		t.Fatal("the toolbox's rules were installed on the host")
	}
	for _, link := range []string{"hkr0p", "hkrm0", "eth1"} {
		if try("ip", "link", "show", link) == nil {
			t.Errorf("the toolbox's link %s was made on the host", link)
		}
	}
}
