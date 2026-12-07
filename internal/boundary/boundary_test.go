package boundary

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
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

// The report is the shared vector HKr reads, byte for byte once encoded:
// one entry per host, with every MAC seen for it.
func TestReportIsTheSharedVector(t *testing.T) {
	b := Boundary{
		Segments:   []netip.Prefix{p("10.77.0.0/24"), p("fd12::/64")},
		Excluded:   []netip.Prefix{p("10.77.0.8/29"), p("10.77.0.100/32")},
		Interfaces: []string{"eth0"},
	}
	r := b.Report([]ExcludedHost{
		{Neighbour: n("10.77.0.9", "aa:bb:cc:dd:ee:09")},
		{Neighbour: n("10.77.0.9", "aa:bb:cc:dd:ee:0a")},
		{Neighbour: n("10.77.0.10", "aa:bb:cc:dd:ee:01"), Gateway: true},
	})
	r["t"] = "boundary"
	r["requested"] = []string{"10.77.0.8/29", "10.77.0.100/32", "10.99.0.0/16"}

	raw, err := os.ReadFile("../frame/testdata/frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name   string         `json:"name"`
		Header map[string]any `json:"header"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(vectors, func(v struct {
		Name   string         `json:"name"`
		Header map[string]any `json:"header"`
	}) bool {
		return v.Name == "boundary_v4"
	})
	if i < 0 {
		t.Fatal("no boundary_v4 vector")
	}
	if got, want := asJSON(t, r), asJSON(t, vectors[i].Header); got != want {
		t.Fatalf("report\n%s\nvector\n%s", got, want)
	}
}

// asJSON is v as canonical JSON: keys sorted, as frame.Encode writes them.
func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var generic any
	_ = json.Unmarshal(raw, &generic)
	out, _ := json.Marshal(generic)
	return string(out)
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
		shared[h.IP.String()] = h.Gateway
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

// Carrier-grade NAT space can be an ISP's link to its other subscribers:
// it is a segment only on an interface the operator named.
func TestCGNATIsASegmentOnlyOnANamedInterface(t *testing.T) {
	list := []Iface{{Name: "eth0", Up: true, Addrs: []netip.Prefix{p("100.72.4.9/22"), p("10.0.0.23/24")}}}
	if got := Discover(list, nil).Segments; !reflect.DeepEqual(got, []netip.Prefix{p("10.0.0.0/24")}) {
		t.Fatalf("by default %v", got)
	}
	if got := DiscoverNamed(list, nil).Segments; !reflect.DeepEqual(got, []netip.Prefix{p("10.0.0.0/24"), p("100.72.4.0/22")}) {
		t.Fatalf("on a named interface %v", got)
	}
}

// The fence always lets link-local IPv6 out, so an exclusion there is kept
// though no segment holds it.
func TestALinkLocalExclusionIsKept(t *testing.T) {
	b := Discover(ifaces(), []netip.Prefix{p("fe80::9/128")})
	if !reflect.DeepEqual(b.Excluded, []netip.Prefix{p("fe80::9/128")}) {
		t.Fatalf("excluded %v", b.Excluded)
	}
}
