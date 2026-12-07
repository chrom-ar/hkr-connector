package neighbours

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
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
		{"dst":"fe80::1","dev":"eth0","lladdr":"aa:bb:cc:dd:ee:02","router":null,"state":["STALE"]},
		{"dst":"10.0.0.77","dev":"hkr0","lladdr":"aa:bb:cc:dd:ee:09","state":["STALE"]}
	]`)
	got, err := ParseIPNeigh(out, []string{"eth0"})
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

func TestProbesOnlySmallExclusionsInsideASegment(t *testing.T) {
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
		netip.MustParseAddr("fd12::9"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}

	b.Excluded = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("fd12::/112")}
	b.Segments = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("fd12::/64")}
	if got := ProbeTargets(b); len(got) != 0 {
		t.Fatalf("a /16 or /112 exclusion was probed: %d addresses", len(got))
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
}

// A forged frame claiming an excluded address must not replace the real
// device's hardware address: every one seen is kept.
func TestTableKeepsEveryHardwareAddressSeen(t *testing.T) {
	tb := NewTable()
	tb.Learn(n("10.0.0.9", "aa:bb:cc:dd:ee:09"), n("10.0.0.9", "aa:bb:cc:dd:ee:10"))
	want := []boundary.Neighbour{n("10.0.0.9", "aa:bb:cc:dd:ee:09"), n("10.0.0.9", "aa:bb:cc:dd:ee:10")}
	if got := tb.All(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := tb.Latest(netip.MustParseAddr("10.0.0.9")); got.String() != "aa:bb:cc:dd:ee:10" {
		t.Fatalf("latest %v", got)
	}
	if !tb.Learn(n("10.0.0.9", "aa:bb:cc:dd:ee:09")) {
		t.Fatal("the latest changing back was no change")
	}
}

func TestTableKeepsTheFirstFewAddressesOfAHost(t *testing.T) {
	tb := NewTable()
	for i := range 20 {
		tb.Learn(boundary.Neighbour{IP: netip.MustParseAddr("10.0.0.9"), MAC: net.HardwareAddr{2, 0, 0, 0, 0, byte(i)}})
	}
	got := tb.All()
	if len(got) != maxPerHost || got[0].MAC.String() != "02:00:00:00:00:00" {
		t.Fatalf("kept %v", got)
	}
}

// Nothing the fence could not use, or would turn against the test, is
// learned: a broadcast or group address would refuse all broadcast.
func TestTableRefusesUnusableHardwareAddresses(t *testing.T) {
	tb := NewTable()
	ip := netip.MustParseAddr("10.0.0.9")
	for _, m := range []net.HardwareAddr{
		mac("ff:ff:ff:ff:ff:ff"), mac("01:00:5e:00:00:01"), mac("00:00:00:00:00:00"),
		{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09, 0, 0}, {0xaa},
	} {
		if tb.Learn(boundary.Neighbour{IP: ip, MAC: m}) {
			t.Errorf("learned %v", m)
		}
	}
	if len(tb.All()) != 0 {
		t.Fatalf("kept %v", tb.All())
	}
}

// A probe stops reading only at its deadline or when closed: one
// malformed packet from a LAN host must not end it.
func TestOnlyATimeoutOrCloseEndsAProbe(t *testing.T) {
	for err, again := range map[error]bool{
		os.ErrDeadlineExceeded:           false,
		net.ErrClosed:                    false,
		errors.New("invalid ARP packet"): true,
		io.ErrUnexpectedEOF:              true,
	} {
		if got := ReadAgain(err); got != again {
			t.Errorf("%v: read again %v", err, got)
		}
	}
}

// Forged frames cannot grow the table without end: past its cap, new
// addresses are not taken.
func TestTheTableHasACap(t *testing.T) {
	tb := NewTable()
	for i := range maxHosts + 10 {
		tb.Learn(boundary.Neighbour{IP: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), MAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}})
	}
	if n := len(tb.All()); n != maxHosts {
		t.Fatalf("kept %d addresses", n)
	}
}
