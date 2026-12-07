package boundary

import (
	"net"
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
	r := b.Report([]ExcludedHost{{Neighbour: Neighbour{netip.MustParseAddr("10.0.0.9"), mac("aa:bb:cc:dd:ee:09")}}})

	wantExcluded := []any{map[string]any{"prefix": "10.0.0.9/32", "hosts": []any{
		map[string]any{"ip": "10.0.0.9", "mac": "aa:bb:cc:dd:ee:09"},
	}}}
	if !reflect.DeepEqual(r["segments"], []string{"10.0.0.0/24", "192.168.7.0/24", "fd12:3456::/64"}) ||
		!reflect.DeepEqual(r["excluded"], wantExcluded) ||
		!reflect.DeepEqual(r["interfaces"], []string{"eth0", "eth1"}) {
		t.Fatalf("report %v", r)
	}
}

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func n(ip, hw string) Neighbour { return Neighbour{netip.MustParseAddr(ip), mac(hw)} }

func TestExcludedHostsAreOnlyThoseInsideAnExclusion(t *testing.T) {
	b := Discover(ifaces(), []netip.Prefix{p("10.0.0.8/29")})
	seen := []Neighbour{
		n("10.0.0.20", "aa:00:00:00:00:20"),
		n("10.0.0.9", "aa:00:00:00:00:09"),
		n("10.0.0.9", "aa:00:00:00:00:09"),
		n("10.0.0.10", "aa:00:00:00:00:10"),
	}

	got := b.ExcludedHosts(seen, nil)
	want := []ExcludedHost{
		{Neighbour: n("10.0.0.9", "aa:00:00:00:00:09")},
		{Neighbour: n("10.0.0.10", "aa:00:00:00:00:10")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

// The gateway answering for an excluded address (proxy ARP) must not be cut
// off at L2: everything routed through it is in scope. Any other MAC that
// answers for an excluded address is refused, even one that also answers
// for an in-scope address: a single forged ARP packet can claim that.
func TestOnlyTheGatewaysMACIsShared(t *testing.T) {
	b := Discover(ifaces(), []netip.Prefix{p("10.0.0.8/29")})
	seen := []Neighbour{
		n("10.0.0.1", "aa:00:00:00:00:01"),
		n("10.0.0.9", "aa:00:00:00:00:01"),
		n("10.0.0.10", "aa:00:00:00:00:10"),
		n("10.0.0.20", "aa:00:00:00:00:11"),
		n("10.0.0.11", "aa:00:00:00:00:11"),
	}

	hosts := b.ExcludedHosts(seen, mac("aa:00:00:00:00:01"))
	shared := map[string]bool{}
	for _, h := range hosts {
		shared[h.IP.String()] = h.Shared
	}
	if !reflect.DeepEqual(shared, map[string]bool{"10.0.0.9": true, "10.0.0.10": false, "10.0.0.11": false}) {
		t.Fatalf("shared %v", shared)
	}
	if got := DroppedMACs(hosts); !reflect.DeepEqual(got, []net.HardwareAddr{mac("aa:00:00:00:00:10"), mac("aa:00:00:00:00:11")}) {
		t.Fatalf("dropped %v", got)
	}
}

func TestOnlyKeepsTheNamedInterfaces(t *testing.T) {
	b := Discover(Only(ifaces(), []string{"eth1"}), nil)

	if !reflect.DeepEqual(b.Segments, []netip.Prefix{p("192.168.7.0/24")}) {
		t.Fatalf("segments %v", b.Segments)
	}
	if b.Allows(netip.MustParseAddr("10.0.0.8")) {
		t.Fatal("reaches a segment of an interface left out")
	}
	if got := Only(ifaces(), nil); !reflect.DeepEqual(got, ifaces()) {
		t.Fatalf("no names kept %v, want every interface", got)
	}
}
