package l2activity

import (
	"net/netip"
	"reflect"
	"testing"
	"time"
)

var (
	broadcast = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	toolbox   = []byte{0x02, 0, 0, 0, 0, 0x01}
)

func ether(dst []byte, typ uint16, body ...byte) []byte {
	f := append(append(append([]byte{}, dst...), toolbox...), byte(typ>>8), byte(typ))
	return append(f, body...)
}

func arpPacket(op byte, target [4]byte) []byte {
	p := []byte{0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, op}
	p = append(append(p, toolbox...), 10, 77, 0, 200)
	p = append(p, 0, 0, 0, 0, 0, 0)
	return append(p, target[:]...)
}

func TestParsesWhatTheToolboxSends(t *testing.T) {
	lldpDst := []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	cdpDst := []byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}
	for name, c := range map[string]struct {
		frame []byte
		want  Frame
	}{
		"arp request": {ether(broadcast, 0x0806, arpPacket(1, [4]byte{10, 77, 0, 9})...),
			Frame{ARPRequest, "10.77.0.9", "0x0806", netip.MustParseAddr("10.77.0.9")}},
		"arp reply": {ether(broadcast, 0x0806, arpPacket(2, [4]byte{10, 77, 0, 1})...),
			Frame{ARPReply, "10.77.0.1", "0x0806", netip.MustParseAddr("10.77.0.1")}},
		"lldp": {ether(lldpDst, 0x88cc, 0x02), Frame{Kind: LLDP, Target: "01:80:c2:00:00:0e", EtherType: "0x88cc"}},
		"stp":  {ether(stpGroup, 0x0026, 0x42, 0x42, 0x03), Frame{Kind: STP, Target: "01:80:c2:00:00:00", EtherType: "llc"}},
		"cdp":  {ether(cdpDst, 0x0030, cdpSNAP...), Frame{Kind: CDP, Target: "01:00:0c:cc:cc:cc", EtherType: "llc"}},
		"vlan": {ether(broadcast, 0x8100, 0, 5), Frame{Kind: Other, Target: "ff:ff:ff:ff:ff:ff", EtherType: "0x8100"}},
	} {
		got, ok := Parse(c.frame)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v %v", name, got, ok)
		}
	}
}

func TestIPIsNotL2Activity(t *testing.T) {
	for _, typ := range []uint16{0x0800, 0x86dd} {
		if _, ok := Parse(ether(broadcast, typ, 0x45)); ok {
			t.Fatalf("%#04x parsed as L2 activity", typ)
		}
	}
	if _, ok := Parse([]byte{1, 2, 3}); ok {
		t.Fatal("a runt parsed")
	}
}

func TestCountsPerTargetAndMarksWhatIsOutside(t *testing.T) {
	tl := NewTally(10)
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	excluded, _ := Parse(ether(broadcast, 0x0806, arpPacket(1, [4]byte{10, 77, 0, 9})...))
	inside, _ := Parse(ether(broadcast, 0x0806, arpPacket(1, [4]byte{10, 77, 0, 50})...))
	stp, _ := Parse(ether(stpGroup, 0x0026, 0x42, 0x42, 0x03))
	tl.Add(excluded, false, t0)
	tl.Add(excluded, false, t0.Add(9500*time.Millisecond))
	tl.Add(inside, false, t0)
	tl.Add(stp, true, t0)

	allows := func(a netip.Addr) bool { return a != netip.MustParseAddr("10.77.0.9") }
	items := tl.Flush("r1", allows)
	want := []map[string]any{
		{"run_id": "r1", "kind": "arp_request", "target": "10.77.0.9", "ethertype": "0x0806", "count": 2,
			"first_seen_at": "2026-12-02T10:00:00Z", "last_seen_at": "2026-12-02T10:00:09.5Z", "outside_boundary": true},
		{"run_id": "r1", "kind": "arp_request", "target": "10.77.0.50", "ethertype": "0x0806", "count": 1,
			"first_seen_at": "2026-12-02T10:00:00Z", "last_seen_at": "2026-12-02T10:00:00Z", "outside_boundary": false},
		{"run_id": "r1", "kind": "stp", "target": "01:80:c2:00:00:00", "ethertype": "llc", "count": 1,
			"first_seen_at": "2026-12-02T10:00:00Z", "last_seen_at": "2026-12-02T10:00:00Z", "outside_boundary": false,
			"refused": true},
	}
	if !reflect.DeepEqual(items, want) {
		t.Fatalf("got %v", items)
	}
}

func TestOverflowIsOneOtherItem(t *testing.T) {
	tl := NewTally(1)
	now := time.Now()
	for i := byte(1); i <= 3; i++ {
		f, _ := Parse(ether(broadcast, 0x0806, arpPacket(1, [4]byte{10, 77, 0, i})...))
		tl.Add(f, false, now)
	}
	items := tl.Flush("r1", func(netip.Addr) bool { return true })
	if len(items) != 2 || items[1]["target"] != "*" || items[1]["count"] != 2 || items[1]["kind"] != "other" {
		t.Fatalf("got %v", items)
	}
}

// Refused frames have their own room: allowed ARP cannot push them into
// an overflow reported as let out.
func TestRefusedFramesKeepTheirOwnCount(t *testing.T) {
	tl := NewTally(1)
	now := time.Now()
	for i := byte(1); i <= 3; i++ {
		f, _ := Parse(ether(broadcast, 0x0806, arpPacket(1, [4]byte{10, 77, 0, i})...))
		tl.Add(f, false, now)
	}
	stp, _ := Parse(ether([]byte{0x01, 0x80, 0xc2, 0, 0, 0}, 0x0026, 0x42, 0x42))
	tl.Add(stp, true, now)
	refused := 0
	for _, it := range tl.Flush("r1", func(netip.Addr) bool { return true }) {
		if it["refused"] == true {
			refused += it["count"].(int)
		}
	}
	if refused != 1 {
		t.Fatalf("refused frames reported: %d", refused)
	}
}

// ARP that names an IPv4 target is read whatever its hardware type, which
// a host answers all the same.
func TestARPOfAnyHardwareTypeNamesItsTarget(t *testing.T) {
	p := arpPacket(1, [4]byte{10, 77, 0, 9})
	p[1] = 6
	f, ok := Parse(ether(broadcast, 0x0806, p...))
	if !ok || f.Kind != ARPRequest || f.Target != "10.77.0.9" {
		t.Fatalf("got %+v", f)
	}
}

// A refused frame with an IP ethertype that does not parse as IP is still
// reported, as refused L2 activity.
func TestAnUnreadableIPFrameIsStillCounted(t *testing.T) {
	f := Unreadable(ether(broadcast, 0x0800, 0x00, 0x01))
	if f.Kind != Other || f.EtherType != "0x0800" || f.Target != "ff:ff:ff:ff:ff:ff" {
		t.Fatalf("got %+v", f)
	}
}
