package violations

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/frame"
	"github.com/chrom-ar/hkr-connector/internal/tally"
)

func ipv4(dst string, proto byte, port uint16) []byte {
	p := make([]byte, 28)
	p[0], p[9] = 0x45, proto
	d := netip.MustParseAddr(dst).As4()
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[22:], port)
	return p
}

func TestParsesIPv4(t *testing.T) {
	e, ok := Parse(ipv4("198.51.100.7", 6, 443), nil)
	if !ok || e.Addr != netip.MustParseAddr("198.51.100.7") || e.Protocol != "tcp" || e.Port != 443 || e.DstMAC != nil {
		t.Fatalf("got %+v %v", e, ok)
	}
}

func TestParsesIPv6(t *testing.T) {
	p := make([]byte, 44)
	p[0], p[6] = 0x60, 17
	d := netip.MustParseAddr("2001:db8::7").As16()
	copy(p[24:], d[:])
	binary.BigEndian.PutUint16(p[42:], 123)
	e, ok := Parse(p, nil)
	if !ok || e.Addr != netip.MustParseAddr("2001:db8::7") || e.Port != 123 || e.Protocol != "udp" {
		t.Fatalf("got %+v %v", e, ok)
	}
}

func TestGarbageIsIgnored(t *testing.T) {
	for _, p := range [][]byte{nil, {0x45}, {0x99, 0, 0}} {
		if _, ok := Parse(p, nil); ok {
			t.Fatalf("parsed %v", p)
		}
	}
}

func b() boundary.Boundary {
	return boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Excluded: []netip.Prefix{netip.MustParsePrefix("10.0.0.9/32")},
	}
}

func TestAggregatesPerDestination(t *testing.T) {
	a := NewAggregator(10, reasonFor(b()))
	t0 := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	ev := Event{Addr: netip.MustParseAddr("198.51.100.7"), Protocol: "tcp", Port: 443}
	a.Add(ev, t0)
	a.Add(ev, t0.Add(time.Second))
	a.Add(Event{Addr: netip.MustParseAddr("198.51.100.7"), Protocol: "tcp", Port: 80}, t0)

	items := a.Flush("run1")
	if len(items) != 2 {
		t.Fatalf("got %d items", len(items))
	}
	first := items[0]
	if first["run_id"] != "run1" || first["address"] != "198.51.100.7" || first["count"] != 2 ||
		first["reason"] != "address_not_in_scope" || first["port"] != 443 {
		t.Fatalf("item %v", first)
	}
	if len(a.Flush("run1")) != 0 {
		t.Fatal("a flush did not empty the aggregator")
	}
}

func TestExcludedReason(t *testing.T) {
	a := NewAggregator(10, reasonFor(b()))
	a.Add(Event{Addr: netip.MustParseAddr("10.0.0.9"), Protocol: "tcp", Port: 22}, time.Now())
	if r := a.Flush("run1")[0]["reason"]; r != "excluded" {
		t.Fatalf("reason %v", r)
	}
}

func TestOverflowIsCounted(t *testing.T) {
	a := NewAggregator(2, reasonFor(b()))
	now := time.Now()
	for i := 0; i < 5; i++ {
		a.Add(Event{Addr: netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), Protocol: "udp", Port: 1}, now)
	}
	items := a.Flush("run1")
	if len(items) != 3 {
		t.Fatalf("got %d items, want 2 kept and 1 overflow", len(items))
	}
	over := items[2]
	if over["address"] != "*" || over["count"] != 3 {
		t.Fatalf("overflow %v", over)
	}
}

// 10,000 aggregates are well over one frame: they go in pages that fit.
func TestPagesFitInAFrame(t *testing.T) {
	a := NewAggregator(10000, reasonFor(b()))
	now := time.Now()
	for i := 0; i < 10000; i++ {
		a.Add(Event{Addr: netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), Protocol: "tcp", Port: 65535}, now)
	}
	items := a.Flush("run-0123456789")
	pages := tally.Pages(items)
	total := 0
	for _, p := range pages {
		list := make([]any, len(p))
		for i, it := range p {
			list[i] = it
		}
		if _, err := frame.Encode(frame.Header{"t": "violations", "items": list}, nil); err != nil {
			t.Fatalf("a page of %d does not fit: %v", len(p), err)
		}
		total += len(p)
	}
	if total != len(items) || len(pages) < 2 {
		t.Fatalf("%d pages, %d of %d items", len(pages), total, len(items))
	}
}

// A page that could not be sent comes back on the next flush.
func TestRequeuedItemsComeBack(t *testing.T) {
	a := NewAggregator(10, reasonFor(b()))
	a.Requeue([]map[string]any{{"address": "198.51.100.7", "count": 3}})
	if got := a.Flush("run1"); len(got) != 1 || got[0]["count"] != 3 {
		t.Fatalf("got %v", got)
	}
}

func reasonFor(b boundary.Boundary) func(Event) string {
	return func(e Event) string {
		if b.Excludes(e.Addr) {
			return Excluded
		}
		return NotInScope
	}
}

func TestAnL2RefusalCarriesItsHardwareAddress(t *testing.T) {
	ipv6 := make([]byte, 40)
	ipv6[0], ipv6[6] = 0x60, 58
	copy(ipv6[24:40], netip.MustParseAddr("fe80::9").AsSlice())

	e, ok := Parse(ipv6, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09})
	if !ok || e.Addr != netip.MustParseAddr("fe80::9") || e.DstMAC.String() != "aa:bb:cc:dd:ee:09" {
		t.Fatalf("got %+v %v", e, ok)
	}
}

// Refusals of excluded devices keep their own room: a flood of others
// cannot push them into an anonymous overflow reported as out of scope.
func TestExcludedRefusalsSurviveAFlood(t *testing.T) {
	a := NewAggregator(2, reasonFor(b()))
	now := time.Now()
	for i := range 5 {
		a.Add(Event{Addr: netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), Protocol: "udp", Port: 1}, now)
	}
	for port := range 3 {
		a.Add(Event{Addr: netip.MustParseAddr("10.0.0.9"), Protocol: "tcp", Port: 22 + port}, now)
	}
	excluded := map[string]int{}
	for _, it := range a.Flush("run1") {
		if it["reason"] == Excluded {
			excluded[it["address"].(string)] += it["count"].(int)
		}
	}
	if excluded["10.0.0.9"] != 2 || excluded["*"] != 1 {
		t.Fatalf("excluded refusals %v", excluded)
	}
}

// Items requeued past the cap keep their counts in the overflow.
func TestRequeuePastTheCapKeepsCounts(t *testing.T) {
	a := NewAggregator(1, reasonFor(b()))
	at := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	var items []map[string]any
	for range 3 {
		items = append(items, map[string]any{"address": "198.51.100.7", "reason": NotInScope, "count": 5, "first_seen_at": at, "last_seen_at": at})
	}
	a.Requeue(items)
	total := 0
	for _, it := range a.Flush("run1") {
		total += it["count"].(int)
	}
	if total != 15 {
		t.Fatalf("15 refusals requeued, %d reported", total)
	}
}

// Refusals the kernel could not log are still reported, as a count with
// no address.
func TestUnrecordedRefusalsAreReported(t *testing.T) {
	a := NewAggregator(10, reasonFor(b()))
	a.Unrecorded(3, time.Now())
	a.Unrecorded(2, time.Now())
	items := a.Flush("run1")
	if len(items) != 1 || items[0]["reason"] != Unrecorded || items[0]["address"] != "*" || items[0]["count"] != 5 {
		t.Fatalf("got %v", items)
	}
}

// A refusal keeps who the packet claimed to be from, and what address a
// neighbour advertisement claimed: the toolbox impersonating an excluded
// device is reported as such.
func TestParseKeepsTheSourceAndAClaim(t *testing.T) {
	p := ipv4("10.0.0.50", 17, 9)
	copy(p[12:16], netip.MustParseAddr("10.0.0.9").AsSlice())
	if e, ok := Parse(p, nil); !ok || e.Src != netip.MustParseAddr("10.0.0.9") {
		t.Fatalf("source %+v %v", e, ok)
	}
	na := make([]byte, 40+24)
	na[0], na[6] = 0x60, 58
	copy(na[8:24], netip.MustParseAddr("fe80::77").AsSlice())
	copy(na[24:40], netip.MustParseAddr("fe80::50").AsSlice())
	na[40] = 136
	copy(na[48:64], netip.MustParseAddr("fd12::9").AsSlice())
	if e, ok := Parse(na, nil); !ok || e.Claimed != netip.MustParseAddr("fd12::9") {
		t.Fatalf("claim %+v %v", e, ok)
	}
}

// Pages are cut by size, not count: long run ids and IPv6 addresses still
// fit every page in a frame.
func TestLargeItemsStillFitTheirPages(t *testing.T) {
	a := NewAggregator(10000, reasonFor(b()))
	now := time.Now()
	for i := range 3000 {
		a.Add(Event{Addr: netip.AddrFrom16([16]byte{0xfd, 0x12, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, byte(i >> 16), byte(i >> 8), byte(i), 0xff, 0xff}), Protocol: "sctp", Port: 65535}, now)
	}
	for _, p := range tally.Pages(a.Flush(strings.Repeat("r", 200))) {
		list := make([]any, len(p))
		for i, it := range p {
			list[i] = it
		}
		if _, err := frame.Encode(frame.Header{"t": "violations", "items": list}, nil); err != nil {
			t.Fatalf("a page of %d does not fit: %v", len(p), err)
		}
	}
}
