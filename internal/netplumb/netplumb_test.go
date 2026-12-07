package netplumb

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

type fakeProber map[netip.Addr]bool

func (f fakeProber) Answers(_ context.Context, a netip.Addr) (bool, error) { return f[a], nil }

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func not(taken ...netip.Addr) func(netip.Addr) bool {
	return func(a netip.Addr) bool { return !slices.Contains(taken, a) }
}

func TestPicksFreeAddress(t *testing.T) {
	seg := netip.MustParsePrefix("10.0.0.0/24")
	got, err := PickAddress(context.Background(), seg, not(addr("10.0.0.23"), addr("10.0.0.1")), fakeProber{})
	if err != nil || got != addr("10.0.0.254") {
		t.Fatalf("got %v %v, want the top of the segment", got, err)
	}
}

func TestSkipsAnsweringAddress(t *testing.T) {
	seg := netip.MustParsePrefix("10.0.0.0/24")
	taken := fakeProber{addr("10.0.0.254"): true, addr("10.0.0.253"): true}
	got, err := PickAddress(context.Background(), seg, not(addr("10.0.0.23"), addr("10.0.0.1")), taken)
	if err != nil || got != addr("10.0.0.252") {
		t.Fatalf("got %v %v: an address that answered ARP was not skipped", got, err)
	}
}

func TestSkipsTheHostAndTheGateway(t *testing.T) {
	seg := netip.MustParsePrefix("10.0.0.0/24")
	got, _ := PickAddress(context.Background(), seg, not(addr("10.0.0.254"), addr("10.0.0.253")), fakeProber{})
	if got != addr("10.0.0.252") {
		t.Fatalf("got %v", got)
	}
}

func TestGivesUpWithNoFreeAddress(t *testing.T) {
	seg := netip.MustParsePrefix("10.0.0.0/24")
	all := fakeProber{}
	for a := addr("10.0.0.1"); seg.Contains(a); a = a.Next() {
		all[a] = true
	}
	if _, err := PickAddress(context.Background(), seg, not(addr("10.0.0.23"), addr("10.0.0.1")), all); !errors.Is(err, ErrNoFreeAddress) {
		t.Fatalf("want ErrNoFreeAddress, got %v", err)
	}
}

func TestRulesetFencesTheBoundary(t *testing.T) {
	b := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd12::/64")},
		Excluded: []netip.Prefix{netip.MustParsePrefix("10.0.0.9/32")},
	}
	rules := Ruleset(Fence{Boundary: b}, "eth0")

	for _, want := range []string{
		"table inet hkr",
		"type filter hook output priority 0; policy drop;",
		`oif "lo" accept`,
		"ip daddr 100.127.255.1 tcp dport 8787 accept",
		"elements = { 10.0.0.0/24 }",
		"elements = { 10.0.0.9/32 }",
		"elements = { fd12::/64 }",
		"ip daddr @excluded4 log prefix \"hkr-excluded \" group 77 drop",
		"ip daddr @boundary4 accept",
		"ip6 daddr @boundary6 accept",
		`log prefix "hkr-drop " group 77 drop`,
		"table netdev hkr_l2",
		`type filter hook egress device "eth0" priority 0; policy drop;`,
		"@ll,96,16 { 0x0806, 0x88cc } counter log group 79 accept",
		`@ll,96,16 0x0800 @ll,240,32 { 0x0a000009-0x0a000009 } log prefix "hkr-l2 " group 77 drop`,
		"@ll,96,16 0x0800 @ll,240,32 { 0x0a000000-0x0a0000ff, 0xe0000000-0xe00000ff",
		`log prefix "hkr-l2 " group 77 drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, rules)
		}
	}
	// Excluded before allowed, or the segment's accept would let it through.
	if strings.Index(rules, "@excluded4 log") > strings.Index(rules, "@boundary4 accept") {
		t.Fatal("the exclusion is checked after the boundary accepts")
	}
}

func TestRulesetWithNoIPv6SegmentStillParsesAsEmptySets(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	rules := Ruleset(Fence{Boundary: b}, "eth0")
	if strings.Contains(rules, "elements = {  }") || strings.Contains(rules, "elements = { }") {
		t.Fatalf("an empty element list nft refuses:\n%s", rules)
	}
}

func TestTheLinkCarriesOnlyTheConnectorsPorts(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	rules := Ruleset(Fence{Boundary: b}, "eth0")
	for _, want := range []string{
		`oifname "eth1" ip daddr 100.127.255.1 tcp dport 8787 accept`,
		`oifname "eth1" log prefix "hkr-drop " group 77 drop`,
		`oifname "eth0" ip daddr @boundary4 accept`,
		`type filter hook egress device "eth1" priority 0; policy drop;`,
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,240,32 0x647fff01 @ll,288,16 8787 accept",
		"@ll,96,16 0x0806 @ll,224,32 0x647fff02 @ll,304,32 0x647fff01 accept",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, rules)
		}
	}
	if strings.Index(rules, `oifname "eth1" log`) > strings.Index(rules, `oifname "eth0" ip daddr @boundary4 accept`) {
		t.Fatal("the link is fenced after the boundary accepts")
	}
}

func TestTheHostAcceptsOnlyTheListenersFromTheLink(t *testing.T) {
	rules := HostRuleset()
	for _, want := range []string{
		"table inet hkr_host",
		`iifname != "hkr0" ip daddr 100.127.255.0/30 drop`,
		`iifname "hkr0" ip daddr 100.127.255.1 tcp dport 8787 accept`,
		`iifname "hkr0" ct state established,related accept`,
		`iifname "hkr0" drop`,
		"type filter hook forward priority -10; policy accept;",
		`iifname "hkr0" drop`,
		`oifname "hkr0" drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("host ruleset lacks %q:\n%s", want, rules)
		}
	}
}

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func TestExcludedHostsAreRefusedByHardwareAddress(t *testing.T) {
	b := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd12::/64")},
		Excluded: []netip.Prefix{netip.MustParsePrefix("10.0.0.9/32"), netip.MustParsePrefix("fd12::9/128")},
	}
	rules := Ruleset(Fence{Boundary: b, Dropped: []net.HardwareAddr{mac("aa:bb:cc:dd:ee:09"), mac("aa:bb:cc:dd:ee:0a")}}, "eth0")

	for _, want := range []string{
		"set excluded_mac {\n\t\ttype ether_addr;\n\t\telements = { aa:bb:cc:dd:ee:09, aa:bb:cc:dd:ee:0a }",
		`ether daddr @excluded_mac log prefix "hkr-l2 " group 77 drop`,
		`ether saddr @excluded_mac log prefix "hkr-l2 " group 77 drop`,
		`@ll,96,16 0x0806 @ll,224,32 { 0x0a000009-0x0a000009 } log prefix "hkr-l2 " group 77 drop`,
		`@ll,96,16 0x86dd @ll,160,8 58 @ll,432,8 136 @ll,496,128 { 0xfd120000000000000000000000000009-0xfd120000000000000000000000000009 } log prefix "hkr-l2 " group 77 drop`,
		`type filter hook ingress device "eth0" priority 0; policy accept;`,
		"@ll,96,16 0x0806 @ll,224,32 { 0x0a000009-0x0a000009 } update @seen_rate { ether saddr limit rate 20/second } log group 78",
		"@ll,96,16 0x0800 @ll,208,32 { 0x0a000009-0x0a000009 } update @seen_rate { ether saddr limit rate 20/second } log group 78",
		"@ll,96,16 0x86dd @ll,176,128 { 0xfd120000000000000000000000000009-0xfd120000000000000000000000000009 } update @seen_rate { ether saddr limit rate 20/second } log group 78",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, rules)
		}
	}
	// Refused before ARP and link-local are let through.
	if strings.Index(rules, "ether daddr @excluded_mac") > strings.Index(rules, "{ 0x0806, 0x88cc } counter log group 79 accept") {
		t.Fatal("the hardware address is checked after ARP is accepted")
	}
}

func TestNoExclusionsMeansNoWatchAndAnEmptyMACSet(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	rules := Ruleset(Fence{Boundary: b}, "eth0")

	if !strings.Contains(rules, "set excluded_mac {\n\t\ttype ether_addr;\n\t}") {
		t.Fatalf("no empty MAC set:\n%s", rules)
	}
	if strings.Contains(rules, "group 78") {
		t.Fatalf("a watch for excluded hosts with none excluded:\n%s", rules)
	}
}

func TestDroppedMACsUpdateReplacesTheSet(t *testing.T) {
	got := DroppedMACsUpdate([]net.HardwareAddr{mac("aa:bb:cc:dd:ee:09")})
	want := "flush set netdev hkr_l2 excluded_mac\nadd element netdev hkr_l2 excluded_mac { aa:bb:cc:dd:ee:09 }\n"
	if got != want {
		t.Fatalf("got %q", got)
	}
	if got := DroppedMACsUpdate(nil); got != "flush set netdev hkr_l2 excluded_mac\n" {
		t.Fatalf("empty: %q", got)
	}
}

func TestReplacementDeletesThenInstallsInOneTransaction(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	got := Replacement(Fence{Boundary: b}, "eth0")
	want := "table inet hkr {}\ndelete table inet hkr\ntable netdev hkr_l2 {}\ndelete table netdev hkr_l2\n" + Ruleset(Fence{Boundary: b}, "eth0")
	if got != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestDamageControlComesFirstAndIsSampled(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	rules := Ruleset(Fence{Boundary: b}, "eth0")
	for _, want := range []string{
		"chain health {\n\t}",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,376,8 & 0x12 == 0x02 limit rate 200/second log group 80",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 1 @ll,272,8 8 limit rate 200/second log group 80",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,376,8 & 0x12 == 0x12 limit rate 200/second log group 80",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 17 limit rate 200/second log group 80",
		"@ll,96,16 0x86dd @ll,160,8 6 @ll,536,8 & 0x12 == 0x02 limit rate 200/second log group 80",
		"@ll,96,16 0x86dd @ll,160,8 17 limit rate 200/second log group 80",
		"@ll,96,16 0x86dd @ll,160,8 58 @ll,432,8 128 limit rate 200/second log group 80",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,376,8 & 0x02 == 0x00 limit rate 200/second log group 80",
		"@ll,96,16 0x86dd @ll,160,8 6 @ll,536,8 & 0x02 == 0x00 limit rate 200/second log group 80",
		"@ll,96,16 0x86dd @ll,160,8 6 @ll,536,8 & 0x12 == 0x12 limit rate 200/second log group 80",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, rules)
		}
	}
	egress := rules[strings.Index(rules, "chain egress"):]
	if strings.Index(egress, "jump health") > strings.Index(egress, "ether daddr") {
		t.Fatal("damage control is not the first thing egress does")
	}
	// Only what leaves is sampled: a refused packet marks no host as busy.
	if strings.Index(egress, "log group 80") < strings.LastIndex(egress[:strings.Index(egress, "counter accept")], "drop") {
		t.Fatal("packets are sampled before the fence refuses them")
	}
}

func TestHealthUpdateHaltsAndPaces(t *testing.T) {
	got := HealthUpdate(Holds{
		Halted: []netip.Addr{netip.MustParseAddr("10.77.0.51")},
		Paced:  []netip.Addr{netip.MustParseAddr("10.77.0.50"), netip.MustParseAddr("fd12::50")}, PaceLimit: 50})
	want := "flush chain netdev hkr_l2 health\n" +
		"add rule netdev hkr_l2 health @ll,96,16 0x0800 @ll,240,32 0x0a4d0033 log prefix \"hkr-halted \" group 77 drop\n" +
		"add rule netdev hkr_l2 health @ll,96,16 0x0800 @ll,240,32 0x0a4d0032 limit rate over 50/second drop\n" +
		"add rule netdev hkr_l2 health @ll,96,16 0x86dd @ll,304,128 0xfd120000000000000000000000000050 limit rate over 50/second drop\n"
	if got != want {
		t.Fatalf("got:\n%s", got)
	}
}

func TestNothingButTheHTTPListenerIsReachable(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	for name, rules := range map[string]string{"toolbox": Ruleset(Fence{Boundary: b}, "eth0"), "host": HostRuleset()} {
		if strings.Contains(rules, "8788") {
			t.Fatalf("%s rules still open the old CONNECT port:\n%s", name, rules)
		}
	}
}

func TestNestedPrefixesAreMergedForNft(t *testing.T) {
	got := outermost([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.9/32"), netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("fd12::9/128"), netip.MustParsePrefix("10.0.1.0/24"),
	})
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("fd12::9/128")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestProtectedAddressesAreNeitherSentFromNorClaimed(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	rules := Ruleset(Fence{Boundary: b, Routers: []netip.Addr{addr("10.0.0.1"), addr("fe80::1%eth0")}}, "eth0")
	for _, want := range []string{
		`@ll,96,16 0x0800 @ll,208,32 { 0x0a000001-0x0a000001 } log prefix "hkr-l2 " group 77 drop`,
		`@ll,96,16 0x0806 @ll,224,32 { 0x0a000001-0x0a000001 } log prefix "hkr-l2 " group 77 drop`,
		`@ll,96,16 0x86dd @ll,176,128 { 0xfe800000000000000000000000000001-0xfe800000000000000000000000000001 } log prefix "hkr-l2 " group 77 drop`,
		`@ll,96,16 0x86dd @ll,160,8 58 @ll,432,8 136 @ll,496,128 { 0xfe800000000000000000000000000001-0xfe800000000000000000000000000001 }`,
		`@ll,96,16 0x0800 @ll,208,32 != { 0x00000000-0x00000000, 0x0a000000-0x0a0000ff }`,
		`@ll,96,16 0x86dd @ll,160,8 58 @ll,432,8 { 134, 137 }`,
		`@ll,96,16 0x0806 @ll,112,16 != 0x0001 log prefix "hkr-l2 " group 77 drop`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, rules)
		}
	}
	egress := rules[strings.Index(rules, "chain egress"):]
	if strings.Index(egress, "@ll,208,32 != {") > strings.Index(egress, "{ 0x0806, 0x88cc } counter log group 79 accept") {
		t.Fatal("sources are checked after ARP and LLDP are accepted")
	}
}

func TestPickAddressSkipsWhatIsNotUsable(t *testing.T) {
	seg := netip.MustParsePrefix("10.0.0.0/24")
	excluded := netip.MustParsePrefix("10.0.0.248/29")
	got, _ := PickAddress(context.Background(), seg, func(a netip.Addr) bool { return !excluded.Contains(a) }, fakeProber{})
	if got != addr("10.0.0.247") {
		t.Fatalf("got %v, an excluded address", got)
	}
}

// One host flooding from an excluded address must not use up the log every
// excluded device's frames share: the limit is per sending MAC.
func TestSightingsAreLimitedPerSender(t *testing.T) {
	b := boundary.Boundary{
		Segments: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Excluded: []netip.Prefix{netip.MustParsePrefix("10.0.0.9/32")},
	}
	rules := Ruleset(Fence{Boundary: b}, "eth0")
	for _, want := range []string{
		"set seen_rate {\n\t\ttype ether_addr; flags dynamic,timeout; timeout 1m; size 4096;\n\t}",
		"@ll,96,16 0x0800 @ll,208,32 { 0x0a000009-0x0a000009 } update @seen_rate { ether saddr limit rate 20/second } log group 78",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("ruleset lacks %q:\n%s", want, rules)
		}
	}
}

// Replacing the fence keeps damage control's halts and limits in the same
// transaction: a halted host is never reachable in between.
func TestTheFenceCarriesDamageControl(t *testing.T) {
	b := boundary.Boundary{Segments: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}}
	f := Fence{Boundary: b, Holds: Holds{Halted: []netip.Addr{addr("10.77.0.51")}, Paced: []netip.Addr{addr("10.77.0.50")}, PaceLimit: 50}}
	rules := Replacement(f, "eth0")
	chain := rules[strings.Index(rules, "chain health {"):]
	chain = chain[:strings.Index(chain, "}")]
	for _, want := range []string{
		`@ll,96,16 0x0800 @ll,240,32 0x0a4d0033 log prefix "hkr-halted " group 77 drop`,
		"@ll,96,16 0x0800 @ll,240,32 0x0a4d0032 limit rate over 50/second drop",
	} {
		if !strings.Contains(chain, want) {
			t.Fatalf("health chain lacks %q:\n%s", want, chain)
		}
	}
}
