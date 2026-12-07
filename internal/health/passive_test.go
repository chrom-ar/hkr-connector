package health

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

var (
	toolboxAddr = netip.MustParseAddr("10.77.0.200")
	far         = netip.MustParseAddr("10.77.0.50")
)

func ipPacket(proto byte, src, dst netip.Addr, payload []byte) []byte {
	p := make([]byte, 20, 20+len(payload))
	p[0], p[9] = 0x45, proto
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	return append(p, payload...)
}

func tcpSegment(src, dst uint16, flags byte) []byte {
	s := make([]byte, 20)
	binary.BigEndian.PutUint16(s[0:], src)
	binary.BigEndian.PutUint16(s[2:], dst)
	s[13] = flags
	return s
}

func TestTimesASYNToItsSYNACK(t *testing.T) {
	h := NewHandshakes()
	syn := ipPacket(6, toolboxAddr, far, tcpSegment(40000, 443, 0x02))
	synAck := ipPacket(6, far, toolboxAddr, tcpSegment(443, 40000, 0x12))

	out, ok := h.Out(syn, t0)
	if !ok || out.Host != far || out.Port != 443 {
		t.Fatalf("out %+v %v", out, ok)
	}
	in, ok := h.In(synAck, t0.Add(42*time.Millisecond))
	if !ok || in.Host != far || in.Port != 443 || in.Handshake != 42*time.Millisecond {
		t.Fatalf("in %+v %v", in, ok)
	}
	if again, _ := h.In(synAck, t0.Add(time.Second)); again.Handshake != 0 {
		t.Fatal("a retransmitted SYN-ACK was timed twice")
	}
}

func TestIgnoresWhatIsNotASample(t *testing.T) {
	h := NewHandshakes()
	for name, p := range map[string][]byte{
		"options": append([]byte{0x46}, make([]byte, 40)...),
		"runt":    {0x45, 0},
	} {
		if _, ok := h.Out(p, t0); ok {
			t.Errorf("%s sampled", name)
		}
	}
	if s, ok := h.Out(ipPacket(1, toolboxAddr, far, []byte{8, 0, 0, 0}), t0); !ok || s.Host != far || s.Port != 0 {
		t.Fatalf("echo %+v %v", s, ok)
	}
}

func TestALateSYNACKIsNotTimed(t *testing.T) {
	h := NewHandshakes()
	h.Out(ipPacket(6, toolboxAddr, far, tcpSegment(40000, 22, 0x02)), t0)
	h.Expire(t0.Add(6 * time.Second))
	if s, _ := h.In(ipPacket(6, far, toolboxAddr, tcpSegment(22, 40000, 0x12)), t0.Add(6*time.Second)); s.Handshake != 0 {
		t.Fatalf("timed a SYN-ACK after its SYN expired: %v", s.Handshake)
	}
}

func TestTargetsKeepOpenPortsAndDropQuietHosts(t *testing.T) {
	other := netip.MustParseAddr("10.77.0.51")
	held := other
	tg := NewTargets(2, func(a netip.Addr) bool { return a == held })
	tg.Hit(Sample{Host: far, Port: 443}, true, t0)
	tg.Hit(Sample{Host: far, Port: 8080}, false, t0)
	tg.Hit(Sample{Host: other}, false, t0)

	due := tg.Due(t0.Add(time.Second))
	if len(due) != 2 || due[0].Host != far || !reflect.DeepEqual(due[0].Ports, []uint16{443}) || due[1].Host != other {
		t.Fatalf("due %+v", due)
	}
	due = tg.Due(t0.Add(2 * time.Minute))
	if len(due) != 1 || due[0].Host != other {
		t.Fatalf("after a quiet minute %+v", due)
	}
}

// When the list is full, a new host takes the place of the one quiet the
// longest that damage control does not hold: keeping many hosts barely
// busy cannot hide another.
func TestANewHostReplacesTheQuietestOne(t *testing.T) {
	a, b, c := netip.MustParseAddr("10.77.0.1"), netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3")
	tg := NewTargets(2, func(x netip.Addr) bool { return x == a })
	tg.Hit(Sample{Host: a}, false, t0)
	tg.Hit(Sample{Host: b}, false, t0.Add(time.Second))
	tg.Hit(Sample{Host: c}, false, t0.Add(2*time.Second))
	var hosts []netip.Addr
	for _, d := range tg.Due(t0.Add(3 * time.Second)) {
		hosts = append(hosts, d.Host)
	}
	if !reflect.DeepEqual(hosts, []netip.Addr{a, c}) {
		t.Fatalf("watched %v", hosts)
	}
}

// Every port seen open is probed, up to a few, so a quiet port cannot hide
// the one under load.
func TestEveryOpenPortIsProbed(t *testing.T) {
	tg := NewTargets(4, func(netip.Addr) bool { return false })
	for _, port := range []uint16{80, 443, 22, 8080, 9000} {
		tg.Hit(Sample{Host: far, Port: port}, true, t0)
	}
	due := tg.Due(t0)
	if len(due) != 1 || !reflect.DeepEqual(due[0].Ports, []uint16{80, 443, 22, 8080}) {
		t.Fatalf("due %+v", due)
	}
}

// A SYN-ACK the toolbox did not ask for, which any LAN host can forge,
// says nothing.
func TestAnUnaskedSYNACKIsNotASample(t *testing.T) {
	h := NewHandshakes()
	if _, ok := h.In(ipPacket(6, far, toolboxAddr, tcpSegment(443, 40000, 0x12)), t0); ok {
		t.Fatal("an unasked SYN-ACK counted")
	}
}

// Data on a connection already open is work on the host too.
func TestTCPDataCountsAsWork(t *testing.T) {
	h := NewHandshakes()
	s, ok := h.Out(ipPacket(6, toolboxAddr, far, tcpSegment(40000, 443, 0x18)), t0)
	if !ok || s.Host != far || s.Port != 0 {
		t.Fatalf("data %+v %v", s, ok)
	}
}

// A port seen open that now refuses is a service the test may have
// brought down: that is a failed probe, not an answer.
func TestMeasureCountsARefusedConnectAsAFailure(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	l.Close()

	p := Measure(context.Background(), ProbeTarget{Host: netip.MustParseAddr("127.0.0.1"), Ports: []uint16{port}})
	if p.OK {
		t.Fatalf("probe %+v", p)
	}
}

var (
	toolbox6 = netip.MustParseAddr("fd77::200")
	far6     = netip.MustParseAddr("fd77::50")
)

func ip6Packet(next byte, src, dst netip.Addr, payload []byte) []byte {
	p := make([]byte, 40, 40+len(payload))
	p[0], p[6] = 0x60, next
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	copy(p[8:24], src.AsSlice())
	copy(p[24:40], dst.AsSlice())
	return append(p, payload...)
}

// A host the toolbox floods over UDP, or works on over IPv6, is watched
// like one it hits with TCP SYNs over IPv4.
func TestUDPAndIPv6CountAsWork(t *testing.T) {
	h := NewHandshakes()
	for name, c := range map[string]struct {
		packet []byte
		host   netip.Addr
		port   uint16
	}{
		"udp":   {ipPacket(17, toolboxAddr, far, make([]byte, 8)), far, 0},
		"udp6":  {ip6Packet(17, toolbox6, far6, make([]byte, 8)), far6, 0},
		"syn6":  {ip6Packet(6, toolbox6, far6, tcpSegment(40000, 443, 0x02)), far6, 443},
		"echo6": {ip6Packet(58, toolbox6, far6, []byte{128, 0, 0, 0}), far6, 0},
	} {
		s, ok := h.Out(c.packet, t0)
		if !ok || s.Host != c.host || s.Port != c.port {
			t.Errorf("%s: %+v %v", name, s, ok)
		}
	}
	if _, ok := h.Out(ip6Packet(58, toolbox6, far6, []byte{135, 0, 0, 0}), t0); ok {
		t.Error("neighbour discovery counted as work")
	}
	in, ok := h.In(ip6Packet(6, far6, toolbox6, tcpSegment(443, 40000, 0x12)), t0.Add(30*time.Millisecond))
	if !ok || in.Host != far6 || in.Handshake != 30*time.Millisecond {
		t.Fatalf("SYN-ACK over IPv6: %+v %v", in, ok)
	}
}
