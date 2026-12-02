package neighbours

import (
	"net"
	"net/netip"
	"reflect"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func n(ip, hw string) boundary.Neighbour {
	return boundary.Neighbour{IP: netip.MustParseAddr(ip), MAC: mac(hw)}
}

func TestParsesTheNeighbourTable(t *testing.T) {
	out := []byte(`[
		{"dst":"10.0.0.1","dev":"eth0","lladdr":"aa:bb:cc:dd:ee:01","state":["REACHABLE"]},
		{"dst":"10.0.0.7","dev":"eth0","state":["FAILED"]},
		{"dst":"fe80::1","dev":"eth0","lladdr":"aa:bb:cc:dd:ee:02","router":null,"state":["STALE"]}
	]`)
	got, err := ParseIPNeigh(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := []boundary.Neighbour{n("10.0.0.1", "aa:bb:cc:dd:ee:01"), n("fe80::1", "aa:bb:cc:dd:ee:02")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

var (
	src      = mac("aa:bb:cc:dd:ee:09")
	arpReply = []byte{0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02,
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09, 10, 0, 0, 9,
		0, 0, 0, 0, 0, 0, 10, 0, 0, 254}
	ipv4 = []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 9, 10, 0, 0, 254}
)

func TestParseSeenReadsTheSender(t *testing.T) {
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	copy(ipv6[8:24], netip.MustParseAddr("fd12::9").AsSlice())

	for name, c := range map[string]struct {
		payload  []byte
		protocol uint16
		hw       net.HardwareAddr
		want     string
	}{
		"arp":  {arpReply, 0x0806, src, "10.0.0.9"},
		"ipv4": {ipv4, 0x0800, src, "10.0.0.9"},
		"ipv6": {ipv6, 0x86dd, src, "fd12::9"},
	} {
		got, ok := ParseSeen(c.payload, c.protocol, c.hw)
		if !ok || got.IP != netip.MustParseAddr(c.want) || got.MAC.String() != src.String() {
			t.Errorf("%s: got %v %v", name, got, ok)
		}
	}
}

func TestParseSeenNeedsAHardwareAddress(t *testing.T) {
	if _, ok := ParseSeen(ipv4, 0x0800, nil); ok {
		t.Fatal("a packet with no hardware address parsed")
	}
}

func TestProbesOnlySmallIPv4ExclusionsInsideASegment(t *testing.T) {
	b := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd12::/64")},
		Excluded: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.8/30"),
			netip.MustParsePrefix("10.0.0.255/32"),
			netip.MustParsePrefix("fd12::9/128"),
		},
	}
	got := ProbeTargets(b)
	want := []netip.Addr{
		netip.MustParseAddr("10.0.0.8"), netip.MustParseAddr("10.0.0.9"),
		netip.MustParseAddr("10.0.0.10"), netip.MustParseAddr("10.0.0.11"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}

	b.Excluded = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
	b.Segments = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
	if got := ProbeTargets(b); len(got) != 0 {
		t.Fatalf("a /16 exclusion was probed: %d addresses", len(got))
	}
}

func TestTableReportsOnlyChanges(t *testing.T) {
	tb := NewTable()
	if !tb.Learn(n("10.0.0.9", "aa:bb:cc:dd:ee:09")) {
		t.Fatal("a new neighbour was no change")
	}
	if tb.Learn(n("10.0.0.9", "aa:bb:cc:dd:ee:09")) {
		t.Fatal("the same neighbour again was a change")
	}
	if !tb.Learn(n("10.0.0.9", "aa:bb:cc:dd:ee:10")) {
		t.Fatal("a new hardware address was no change")
	}
	if got := tb.All(); !reflect.DeepEqual(got, []boundary.Neighbour{n("10.0.0.9", "aa:bb:cc:dd:ee:10")}) {
		t.Fatalf("got %v", got)
	}
}
