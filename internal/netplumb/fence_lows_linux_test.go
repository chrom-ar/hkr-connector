//go:build linux && netns

package netplumb

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
)

// broadcasts counts, in the target's namespace, the broadcast frames the
// toolbox sends.
func broadcasts(t *testing.T, pid int) func() int {
	t.Helper()
	nftIn(t, "tgt", "table netdev bcast {\n chain in {\n  type filter hook ingress device tgt0 priority 0;\n"+
		"  ether saddr "+toolboxMAC(t, pid, "eth0").String()+" ether daddr ff:ff:ff:ff:ff:ff udp dport 9 counter\n }\n}\n")
	return func() int {
		time.Sleep(200 * time.Millisecond)
		out := sh(t, "ip", "netns", "exec", "tgt", "nft", "list", "table", "netdev", "bcast")
		n, _ := strconv.Atoi(packets.FindStringSubmatch(out)[1])
		return n
	}
}

func nftIn(t *testing.T, ns, rules string) {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "ip", "netns", "exec", ns, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft in %s: %v %s", ns, err, out)
	}
}

// to readdresses an IPv4 packet and seals its header checksum again.
func to(p []byte, dst string) []byte {
	d := netip.MustParseAddr(dst).As4()
	copy(p[16:20], d[:])
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	return p
}

// The toolbox reaches nothing of the connector host's own: not its
// addresses, whatever the frame's hardware address.
func TestTheToolboxCannotReachTheHostsOwnAddresses(t *testing.T) {
	pid := lab(t)
	a := countArrivals(t, pid)
	if !a.arrives(etherIPv4, ipv4(self4, 17, nil, udp(40000, 9))) {
		t.Fatal("a datagram to the target was refused; the test proves nothing")
	}
	if a.arrives(etherIPv4, to(ipv4(self4, 17, nil, udp(40000, 9)), hostLAN)) {
		t.Fatal("a datagram for the connector host's address left")
	}
}

// A frame to the broadcast hardware address carries only broadcast or
// multicast: otherwise it would reach an excluded device past its MAC
// refusal.
func TestBroadcastFramesCarryOnlyBroadcast(t *testing.T) {
	pid := lab(t)
	count := broadcasts(t, pid)
	bcast, _ := net.ParseMAC("ff:ff:ff:ff:ff:ff")
	before := count()
	sendFrame(t, pid, "eth0", bcast, etherIPv4, to(ipv4(self4, 17, nil, udp(40000, 9)), "255.255.255.255"))
	if count() == before {
		t.Fatal("a broadcast datagram was refused; the test proves nothing")
	}
	before = count()
	sendFrame(t, pid, "eth0", bcast, etherIPv4, ipv4(self4, 17, nil, udp(40000, 9)))
	if count() != before {
		t.Fatal("a unicast datagram left in a broadcast frame")
	}
}

// The toolbox's namespace routes nothing: a packet from the LAN cannot
// cross it to the connector's listener.
func TestTheToolboxDoesNotForward(t *testing.T) {
	pid := lab(t)
	in := func(args ...string) string {
		return strings.TrimSpace(sh(t, append([]string{"nsenter", "-t", strconv.Itoa(pid), "-n"}, args...)...))
	}
	if got := in("cat", "/proc/sys/net/ipv4/ip_forward"); got != "0" {
		t.Errorf("ip_forward is %s", got)
	}
	if rules := in("nft", "list", "chain", "inet", "hkr", "forward"); !strings.Contains(rules, "hook forward") || !strings.Contains(rules, "policy drop;") {
		t.Error("no forward chain dropping")
	}
}

// Packets are counted one by one at the fence: segmentation offload would
// let one buffer of 64 pass a paced host's limit as one.
func TestTheToolboxSendsNoOffloadBatches(t *testing.T) {
	pid := lab(t)
	out := sh(t, "nsenter", "-t", strconv.Itoa(pid), "-n", "ip", "-d", "link", "show", "eth0")
	if !strings.Contains(out, "gso_max_segs 1 ") {
		t.Fatalf("eth0:\n%s", out)
	}
}

// An Apply cut short leaves nothing that would stop the next one.
func TestTeardownRemovesEveryLinkApplyMakes(t *testing.T) {
	lab(t)
	for _, link := range []string{"hkrm0", "hkr0p"} {
		_ = try("ip", "link", "del", link)
		sh(t, "ip", "link", "add", link, "type", "dummy")
	}
	if err := Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{"hkrm0", "hkr0p"} {
		if try("ip", "link", "show", link) == nil {
			t.Errorf("%s survived Teardown", link)
		}
	}
}

// A fence update aimed at a toolbox that has ended, whose number a host
// process now has, changes nothing on the host.
func TestUpdatesRefuseTheHostsOwnNamespace(t *testing.T) {
	lab(t)
	self := os.Getpid()
	b := Fence{Boundary: boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}}}
	for name, err := range map[string]error{
		"refence": Refence(context.Background(), self, b),
		"health":  UpdateHealth(context.Background(), self, Holds{PaceLimit: 50}),
		"macs":    UpdateDroppedMACs(context.Background(), self, nil),
	} {
		if err == nil {
			t.Errorf("%s went into the host's namespace", name)
		}
	}
	if try("nft", "list", "table", "inet", "hkr") == nil {
		t.Fatal("the toolbox's rules were installed on the host")
	}
}

// A halted host is refused by its hardware address too, so the toolbox
// cannot go on at another of its addresses.
func TestAHaltedHostIsRefusedByHardwareAddress(t *testing.T) {
	pid := lab(t)
	a := countArrivals(t, pid)
	other := to(ipv4(self4, 17, nil, udp(40000, 9)), "10.77.0.77")
	if !a.arrives(etherIPv4, other) {
		t.Fatal("a frame to the target's MAC was refused; the test proves nothing")
	}
	tgt := macOf(t, "tgt", "tgt0")
	if err := UpdateHealth(context.Background(), pid, Holds{Halted: []netip.Addr{netip.MustParseAddr(target)}, HaltedMACs: []net.HardwareAddr{tgt}, PaceLimit: 50}); err != nil {
		t.Fatal(err)
	}
	if a.arrives(etherIPv4, to(ipv4(self4, 17, nil, udp(40000, 9)), "10.77.0.77")) {
		t.Fatal("reached a halted host at another address")
	}
}

// The kernel numbers the records it logs, so the ones it drops are counted.
func TestLoggedRecordsAreNumbered(t *testing.T) {
	pid := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan nsnflog.Packet, 16)
	go nsnflog.Keep(ctx, pid, LogGroup, func(p nsnflog.Packet) { got <- p })
	time.Sleep(300 * time.Millisecond)
	_ = toolbox(pid, "ping", "-c2", "-i0.2", "-W1", outside).Run()
	var seqs []uint32
	for len(seqs) < 2 {
		select {
		case p := <-got:
			if !p.HasSeq {
				t.Fatal("a record with no number")
			}
			seqs = append(seqs, p.Seq)
		case <-time.After(3 * time.Second):
			t.Fatalf("records %v", seqs)
		}
	}
	if seqs[1] != seqs[0]+1 {
		t.Fatalf("numbers %v", seqs)
	}
}
