//go:build linux && netns

package netplumb

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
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
