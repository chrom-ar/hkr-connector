package health

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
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
		"ack":     ipPacket(6, toolboxAddr, far, tcpSegment(40000, 443, 0x10)),
		"udp":     ipPacket(17, toolboxAddr, far, make([]byte, 8)),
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
	tg := NewTargets(2)
	other := netip.MustParseAddr("10.77.0.51")
	tg.Hit(Sample{Host: far, Port: 443}, true, t0)
	tg.Hit(Sample{Host: far, Port: 8080}, false, t0)
	tg.Hit(Sample{Host: other}, false, t0)
	tg.Hit(Sample{Host: netip.MustParseAddr("10.77.0.52")}, false, t0)

	due := tg.Due(t0.Add(time.Second), func(netip.Addr) bool { return false })
	if len(due) != 2 || due[0] != (ProbeTarget{far, 443}) || due[1] != (ProbeTarget{other, 0}) {
		t.Fatalf("due %+v", due)
	}

	held := func(a netip.Addr) bool { return a == other }
	due = tg.Due(t0.Add(2*time.Minute), held)
	if len(due) != 1 || due[0].Host != other {
		t.Fatalf("after a quiet minute %+v", due)
	}
}

func TestMeasureCountsARefusedConnectAsAnAnswer(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	l.Close()

	p := Measure(context.Background(), ProbeTarget{Host: netip.MustParseAddr("127.0.0.1"), Port: port})
	if !p.OK || p.RTT <= 0 {
		t.Fatalf("probe %+v", p)
	}
}
