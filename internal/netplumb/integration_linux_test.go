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
	"github.com/chrom-ar/hkr-connector/internal/violations"
)

const (
	hostLAN = "10.77.0.2"
	target  = "10.77.0.50"
	router  = "10.77.0.1"
	outside = "198.51.100.7"
)

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func try(args ...string) error { return exec.Command(args[0], args[1:]...).Run() }

// A segment with a router (the gateway) and a target, both counting what
// reaches them, and a toolbox namespace held open by a sleeping process.
func lab(t *testing.T) (pid int) {
	t.Helper()
	cleanup := func() {
		_ = try("ip", "link", "del", "lan0")
		_ = try("ip", "netns", "del", "rtr")
		_ = try("ip", "netns", "del", "tgt")
		_ = Teardown(context.Background())
	}
	cleanup()
	t.Cleanup(cleanup)
	sh(t, "ip", "link", "add", "lan0", "type", "dummy")
	sh(t, "ip", "link", "set", "lan0", "up")
	// The connector host's own address on the segment: inside the boundary,
	// yet its services must stay out of the toolbox's reach.
	sh(t, "ip", "addr", "add", hostLAN+"/24", "dev", "lan0")
	for _, n := range []struct{ ns, dev, addr string }{{"rtr", "rtr0", router}, {"tgt", "tgt0", target}} {
		sh(t, "ip", "netns", "add", n.ns)
		sh(t, "ip", "link", "add", n.dev, "link", "lan0", "type", "macvlan", "mode", "bridge")
		sh(t, "ip", "link", "set", n.dev, "netns", n.ns)
		sh(t, "ip", "netns", "exec", n.ns, "ip", "addr", "add", n.addr+"/24", "dev", n.dev)
		sh(t, "ip", "netns", "exec", n.ns, "ip", "link", "set", n.dev, "up")
		rules := "table netdev cnt {\n chain in {\n  type filter hook ingress device " + n.dev +
			" priority 0;\n  ip daddr " + outside + " counter\n  ip daddr " + n.addr + " udp dport 9 counter\n }\n}\n"
		cmd := exec.Command("ip", "netns", "exec", n.ns, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("counters: %v %s", err, out)
		}
	}
	sleeper := exec.Command("unshare", "-n", "sleep", "600")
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
		Boundary: boundary.Boundary{
			Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
			Excluded: []netip.Prefix{netip.MustParsePrefix("10.77.0.9/32")},
		},
	}
	if err := Apply(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	return sleeper.Process.Pid
}

var packets = regexp.MustCompile(`counter packets (\d+)`)

// counted is what one namespace's counters saw, outside then its own.
func counted(t *testing.T, ns string) (outsideSeen, udpSeen int) {
	out := sh(t, "ip", "netns", "exec", ns, "nft", "list", "table", "netdev", "cnt")
	m := packets.FindAllStringSubmatch(out, -1)
	a, _ := strconv.Atoi(m[0][1])
	b, _ := strconv.Atoi(m[1][1])
	return a, b
}

// Inside the toolbox with only CAP_NET_RAW, as the container runs.
func toolbox(pid int, args ...string) *exec.Cmd {
	base := []string{"-t", strconv.Itoa(pid), "-n", "setpriv",
		"--inh-caps=-all,+net_raw", "--ambient-caps=+net_raw", "--bounding-set=-all,+net_raw", "--"}
	return exec.Command("nsenter", append(base, args...)...)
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
			rules, _ := exec.Command("nsenter", "-t", strconv.Itoa(pid), "-n", "nft", "-a", "list", "ruleset").CombinedOutput()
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

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	addr := &unix.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
	copy(addr.Addr[:], dstMAC)
	// A frame the egress hook drops comes back to the sender as ENOBUFS.
	if err := unix.Sendto(fd, frame, 0, addr); err != nil && err != unix.ENOBUFS {
		t.Fatal(err)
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
	go func() { _ = violations.Listen(ctx, pid, LogGroup, func(e violations.Event) { events <- e }) }()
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
		l, err := net.Listen("tcp", addr)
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
