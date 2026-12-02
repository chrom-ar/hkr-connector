package boundary

import (
	"net/netip"
	"reflect"
	"testing"
)

func p(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func ifaces() []Iface {
	return []Iface{
		{Name: "lo", Up: true, Loopback: true, Addrs: []netip.Prefix{p("127.0.0.1/8")}},
		{Name: "eth0", Up: true, Addrs: []netip.Prefix{p("10.0.0.23/24"), p("fe80::1/64"), p("fd12:3456::23/64")}},
		{Name: "eth1", Up: true, Addrs: []netip.Prefix{p("192.168.7.10/24")}},
		{Name: "eth2", Up: false, Addrs: []netip.Prefix{p("10.9.0.5/24")}},
		{Name: "wan0", Up: true, Addrs: []netip.Prefix{p("203.0.113.5/24")}},
	}
}

func TestDefaultsToHostSegments(t *testing.T) {
	b := Discover(ifaces(), nil)

	want := []netip.Prefix{p("10.0.0.0/24"), p("192.168.7.0/24"), p("fd12:3456::/64")}
	if !reflect.DeepEqual(b.Segments, want) {
		t.Fatalf("segments %v, want %v", b.Segments, want)
	}
	if !reflect.DeepEqual(b.Interfaces, []string{"eth0", "eth1"}) {
		t.Fatalf("interfaces %v", b.Interfaces)
	}
}

func TestExclusionsInsideTheBoundaryAreKept(t *testing.T) {
	b := Discover(ifaces(), []netip.Prefix{p("10.0.0.9/32"), p("8.8.8.8/32")})

	if !reflect.DeepEqual(b.Excluded, []netip.Prefix{p("10.0.0.9/32")}) {
		t.Fatalf("excluded %v", b.Excluded)
	}
	if !b.Allows(netip.MustParseAddr("10.0.0.8")) || b.Allows(netip.MustParseAddr("10.0.0.9")) {
		t.Fatal("an excluded address is allowed, or its neighbour is not")
	}
	if b.Allows(netip.MustParseAddr("8.8.8.8")) || b.Allows(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("the public internet is inside the boundary")
	}
}

func TestSkipsBridgesAndTunnels(t *testing.T) {
	list := append(ifaces(),
		Iface{Name: "docker0", Up: true, Addrs: []netip.Prefix{p("172.17.0.1/16")}},
		Iface{Name: "br-1a2b", Up: true, Addrs: []netip.Prefix{p("172.18.0.1/16")}},
		Iface{Name: "wg0", Up: true, Addrs: []netip.Prefix{p("10.99.0.2/24")}},
		Iface{Name: "tailscale0", Up: true, Addrs: []netip.Prefix{p("100.101.1.1/32")}},
		Iface{Name: "hkr0", Up: true, Addrs: []netip.Prefix{p("100.127.255.1/30")}},
	)
	b := Discover(list, nil)

	for _, s := range b.Segments {
		for _, bad := range []string{"172.17.0.0/16", "172.18.0.0/16", "10.99.0.0/24", "100.101.1.1/32", "100.127.255.0/30"} {
			if s == p(bad) {
				t.Fatalf("%v is a container bridge, a tunnel or the link net", s)
			}
		}
	}
}

func TestLinkNetIsNeverInTheBoundary(t *testing.T) {
	list := []Iface{{Name: "eth0", Up: true, Addrs: []netip.Prefix{p("100.64.0.5/10")}}}
	b := Discover(list, nil)
	if b.Allows(netip.MustParseAddr("100.127.255.1")) {
		t.Fatal("the link net is inside the boundary")
	}
}

func TestReportIsWhatHKrStores(t *testing.T) {
	b := Discover(ifaces(), []netip.Prefix{p("10.0.0.9/32")})
	r := b.Report()

	if !reflect.DeepEqual(r["segments"], []string{"10.0.0.0/24", "192.168.7.0/24", "fd12:3456::/64"}) ||
		!reflect.DeepEqual(r["excluded"], []string{"10.0.0.9/32"}) ||
		!reflect.DeepEqual(r["interfaces"], []string{"eth0", "eth1"}) {
		t.Fatalf("report %v", r)
	}
}
