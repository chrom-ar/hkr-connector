// Package netplumb gives the toolbox its two interfaces and the rules that
// fence them, inside the toolbox's own network namespace, before either
// interface comes up:
//
//   - eth0, a macvlan on the customer segment, with an address nothing on the
//     segment answers for (RFC 5227 probing), for scanning and L2 work;
//   - eth1, a veth to the connector (100.127.255.0/30), for HKr's traffic.
//
// The rules are plain nftables text (Ruleset), so a customer can read exactly
// what is enforced. The output hook drops anything outside the boundary; a
// netdev egress hook on eth0 does the same for frames that skip the IP stack
// (packet sockets), and the toolbox's seccomp profile refuses the one option
// that would skip that hook too. The toolbox has no CAP_NET_ADMIN, so it
// cannot change any of it.
package netplumb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

// ErrNoFreeAddress is every candidate on the segment answering ARP.
var ErrNoFreeAddress = errors.New("no free address on the segment: every address HKr tried answered. " +
	"Free one, or exclude fewer, and start the scan again")

const (
	// LogGroup is the NFLOG group refused packets are logged to.
	LogGroup = 77
	// SeenGroup is the NFLOG group frames from excluded hosts are logged to,
	// so the connector learns their hardware addresses.
	SeenGroup = 78
	// L2Group is the NFLOG group the toolbox's ARP and LLDP are logged to,
	// as they leave, for the L2 activity log.
	L2Group = 79
	// HealthGroup is the NFLOG group damage control samples from: the
	// toolbox's TCP SYNs and ICMP echoes out, the SYN-ACKs back.
	HealthGroup = 80
	// sampleRate caps each health sampling rule's logging, per second.
	sampleRate = 200
	// Candidates is how many addresses are probed before giving up.
	Candidates = 32
)

// Prober tells whether anything on the segment answers for an address.
type Prober interface {
	Answers(ctx context.Context, a netip.Addr) (bool, error)
}

// PickAddress walks the segment down from its top, skipping what is not
// usable (the host's own address, the gateway, what is excluded), and takes
// the first one nothing answers for.
func PickAddress(ctx context.Context, seg netip.Prefix, usable func(netip.Addr) bool, p Prober) (netip.Addr, error) {
	last := lastAddr(seg)
	tried := 0
	// The top address of an IPv4 segment is its broadcast.
	for a := last.Prev(); seg.Contains(a) && a != seg.Addr() && tried < Candidates; a = a.Prev() {
		if !usable(a) {
			continue
		}
		tried++
		taken, err := p.Answers(ctx, a)
		if err != nil {
			return netip.Addr{}, err
		}
		if !taken {
			return a, nil
		}
	}
	return netip.Addr{}, ErrNoFreeAddress
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 7; j >= 0; j-- {
			if i*8+(7-j) >= bits {
				b[i] |= 1 << j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Fence is what a toolbox's rules enforce.
type Fence struct {
	Boundary boundary.Boundary
	// Host are the connector host's own addresses, on every interface, and
	// HostMACs its hardware addresses: the toolbox may not reach them, send
	// from them, nor claim them.
	Host     []netip.Addr
	HostMACs []net.HardwareAddr
	// Routers are the host's default routers: the toolbox may not send
	// from them, nor claim them.
	Routers []netip.Addr
	// Holds is damage control's, kept in a replaced fence.
	Holds Holds
	// Dropped are the excluded hosts' hardware addresses known so far;
	// later ones arrive with DroppedMACsUpdate.
	Dropped []net.HardwareAddr
}

// Holds is what damage control holds the toolbox to: halted hosts refused,
// by address and hardware address, and paced ones held to PaceLimit
// packets a second each.
type Holds struct {
	Halted     []netip.Addr
	HaltedMACs []net.HardwareAddr
	Paced      []netip.Addr
	PaceLimit  int
}

// Ruleset is the nftables text installed in the toolbox's namespace.
func Ruleset(f Fence, segmentDev string) string {
	b, dropped := f.Boundary, f.Dropped
	v4, v6 := byFamily(b.Segments)
	x4, x6 := byFamily(b.Excluded)

	var r strings.Builder
	sets := func() {
		r.WriteString(set("boundary4", "ipv4_addr", v4))
		r.WriteString(set("boundary6", "ipv6_addr", v6))
		r.WriteString(set("excluded4", "ipv4_addr", x4))
		r.WriteString(set("excluded6", "ipv6_addr", x6))
	}

	r.WriteString("table inet hkr {\n")
	sets()
	fmt.Fprintf(&r, `	chain output {
		type filter hook output priority 0; policy drop;
		oif "lo" accept
		oifname "eth1" ip daddr 100.127.255.1 tcp dport 8787 accept
		oifname "eth1" log prefix "hkr-drop " group %[1]d drop
		ip daddr @excluded4 log prefix "hkr-excluded " group %[1]d drop
		ip6 daddr @excluded6 log prefix "hkr-excluded " group %[1]d drop
		oifname "eth0" ip daddr @boundary4 accept
		oifname "eth0" ip6 daddr @boundary6 accept
		oifname "eth0" ip daddr { 224.0.0.0/24, 239.255.255.250, 255.255.255.255 } accept
		oifname "eth0" ip6 daddr { fe80::/10, ff02::/16 } accept
		log prefix "hkr-drop " group %[1]d drop
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
	}
}
`, LogGroup)

	// Frames from packet sockets carry no reliable network-header offset, so
	// the egress hook reads the destination at fixed link-layer offsets: the
	// ethertype at bit 96, IPv4's destination at 240, IPv6's at 304. Only
	// untagged ARP, LLDP, IPv4 and IPv6 leave; VLAN tags, MPLS and PPPoE,
	// which could carry traffic off the segment, are refused.
	r.WriteString("table netdev hkr_l2 {\n")
	r.WriteString(macSet(dropped))
	r.WriteString("\tset seen_rate {\n\t\ttype ether_addr; flags dynamic,timeout; timeout 1m; size 4096;\n\t}\n")
	r.WriteString("\tchain health {\n")
	for _, rule := range healthRules(f.Holds) {
		r.WriteString("\t\t" + rule + "\n")
	}
	r.WriteString("\t}\n")
	fmt.Fprintf(&r, "\tchain egress {\n"+
		"\t\ttype filter hook egress device %q priority 0; policy drop;\n", segmentDev)
	// Damage control first: whatever socket sent it, nothing reaches a
	// halted host, nor a paced one faster than its limit.
	r.WriteString("\t\tjump health\n")
	// An excluded host is refused by hardware address too, which reaches it
	// at addresses no exclusion names (IPv6 link-local).
	fmt.Fprintf(&r, "\t\tether daddr @%s log prefix \"hkr-l2 \" group %d drop\n", macSetName, LogGroup)
	fmt.Fprintf(&r, "\t\tether saddr @%s log prefix \"hkr-l2 \" group %d drop\n", macSetName, LogGroup)
	r.WriteString(spoofingRules(f))
	r.WriteString(hostAndBroadcastRules(f))
	fmt.Fprintf(&r, "\t\t@ll,96,16 { 0x0806, 0x88cc } counter log group %d accept\n", L2Group)
	v4allow := append(append([]netip.Prefix{}, v4...), multicast4...)
	v6allow := append(append([]netip.Prefix{}, v6...), multicast6...)
	if len(x4) > 0 {
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x0800 @ll,240,32 { %s } log prefix \"hkr-l2 \" group %d drop\n", ranges(x4), LogGroup)
	}
	if len(x6) > 0 {
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x86dd @ll,304,128 { %s } log prefix \"hkr-l2 \" group %d drop\n", ranges(x6), LogGroup)
	}
	r.WriteString(samplingRules())
	fmt.Fprintf(&r, "\t\t@ll,96,16 0x0800 @ll,240,32 { %s } counter accept\n", ranges(v4allow))
	fmt.Fprintf(&r, "\t\t@ll,96,16 0x86dd @ll,304,128 { %s } accept\n", ranges(v6allow))
	fmt.Fprintf(&r, "\t\tcounter log prefix \"hkr-l2 \" group %d drop\n\t}\n", LogGroup)
	r.WriteString(ingressChain(segmentDev, x4, x6))
	// The link to the connector carries ARP between its two addresses and
	// TCP to its listener, nothing else, whatever socket sent it: so the
	// toolbox can neither poison nor fill the host's neighbour table.
	// Options-free IPv4 (0x45),
	// protocol 6, to 100.127.255.1, destination port 8787.
	fmt.Fprintf(&r, "\tchain link_egress {\n"+
		"\t\ttype filter hook egress device \"eth1\" priority 0; policy drop;\n"+
		"\t\t@ll,96,16 0x0806 @ll,224,32 0x647fff02 @ll,304,32 0x647fff01 accept\n"+
		"\t\t@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,240,32 0x647fff01 @ll,288,16 8787 accept\n"+
		"\t\tcounter log prefix \"hkr-link \" group %d drop\n\t}\n}\n", LogGroup)
	return r.String()
}

// samplingRules log, rate-limited, what tells damage control which hosts
// the toolbox works on: TCP SYNs and data, UDP and echo requests, over
// IPv4 and IPv6. They come after every refusal, so only what leaves is sampled.
func samplingRules() string {
	var r strings.Builder
	for _, rule := range []string{
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,376,8 & 0x12 == 0x02",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 1 @ll,272,8 8",
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 17",
		"@ll,96,16 0x86dd @ll,160,8 6 @ll,536,8 & 0x12 == 0x02",
		"@ll,96,16 0x86dd @ll,160,8 17",
		"@ll,96,16 0x86dd @ll,160,8 58 @ll,432,8 128",
		// Data on connections already open: the host is still worked on.
		"@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,376,8 & 0x02 == 0x00",
		"@ll,96,16 0x86dd @ll,160,8 6 @ll,536,8 & 0x02 == 0x00",
	} {
		fmt.Fprintf(&r, "\t\t%s limit rate %d/second log group %d\n", rule, sampleRate, HealthGroup)
	}
	return r.String()
}

// spoofingRules keep the toolbox from passing for a host it may not be: it
// sends only from in-scope addresses, claims no excluded or protected
// address in ARP or neighbour discovery, offers itself as no router or DHCP
// server, and uses no header option that would move what the rules read
// at fixed offsets, except those IGMP and MLD need.
func spoofingRules(f Fence) string {
	v4, v6 := byFamily(f.Boundary.Segments)
	x4, x6 := byFamily(f.Boundary.Excluded)
	p4, p6 := byFamily(hostPrefixes(slices.Concat(f.Host, f.Routers)))
	never4, never6 := append(x4, p4...), append(x6, p6...)
	from4 := append(v4, netip.MustParsePrefix("0.0.0.0/32"))
	from6 := append(v6, netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::/128"))

	const ip4, ip6 = "@ll,96,16 0x0800", "@ll,96,16 0x86dd"
	rules := []string{
		ip4 + " @ll,112,8 != { 0x45, 0x46 }",
		ip4 + " @ll,112,8 0x46 @ll,184,8 != 2",
		ip6 + " @ll,160,8 { 43, 60 }",
		ip6 + " @ll,160,8 0 @ll,432,16 != 0x3a00",
		ip6 + " @ll,160,8 0 @ll,496,8 != { 131, 132, 143 }",
		ip4 + " @ll,184,8 17 @ll,272,16 67",
		ip6 + " @ll,160,8 17 @ll,432,16 547",
		ip6 + " @ll,160,8 58 @ll,432,8 { 134, 137 }",
		// ARP only for Ethernet: another hardware type is answered all the
		// same, but would read differently in the L2 record.
		"@ll,96,16 0x0806 @ll,112,16 != 0x0001",
		ip4 + " @ll,208,32 != { " + ranges(from4) + " }",
		ip6 + " @ll,176,128 != { " + ranges(from6) + " }",
	}
	if len(never4) > 0 {
		rules = append(rules,
			ip4+" @ll,208,32 { "+ranges(never4)+" }",
			"@ll,96,16 0x0806 @ll,224,32 { "+ranges(never4)+" }")
	}
	if len(never6) > 0 {
		rules = append(rules,
			ip6+" @ll,176,128 { "+ranges(never6)+" }",
			ip6+" @ll,160,8 58 @ll,432,8 136 @ll,496,128 { "+ranges(never6)+" }")
	}
	var r strings.Builder
	for _, rule := range rules {
		fmt.Fprintf(&r, "\t\t%s log prefix \"hkr-l2 \" group %d drop\n", rule, LogGroup)
	}
	return r.String()
}

// hostAndBroadcastRules refuse what would reach the connector host itself,
// by address or hardware address, and a unicast destination in a frame to
// a group hardware address, which would pass the refusal of an excluded
// device's MAC.
func hostAndBroadcastRules(f Fence) string {
	const ip4, ip6 = "@ll,96,16 0x0800", "@ll,96,16 0x86dd"
	const group = "@ll,0,8 & 0x01 == 0x01"
	h4, h6 := byFamily(hostPrefixes(f.Host))
	v4, _ := byFamily(f.Boundary.Segments)
	broadcast4 := []netip.Prefix{netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("255.255.255.255/32")}
	for _, seg := range v4 {
		broadcast4 = append(broadcast4, netip.PrefixFrom(lastAddr(seg), 32))
	}
	rules := []string{
		group + " " + ip4 + " @ll,240,32 != { " + ranges(broadcast4) + " }",
		group + " " + ip6 + " @ll,304,8 != 0xff",
	}
	if len(f.HostMACs) > 0 {
		rules = append(rules, "ether daddr { "+macList(f.HostMACs)+" }")
	}
	if len(h4) > 0 {
		rules = append(rules, ip4+" @ll,240,32 { "+ranges(h4)+" }")
	}
	if len(h6) > 0 {
		rules = append(rules, ip6+" @ll,304,128 { "+ranges(h6)+" }")
	}
	var r strings.Builder
	for _, rule := range rules {
		fmt.Fprintf(&r, "\t\t%s log prefix \"hkr-l2 \" group %d drop\n", rule, LogGroup)
	}
	return r.String()
}

func byFamily(prefixes []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func hostPrefixes(addrs []netip.Addr) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

const macSetName = "excluded_mac"

func macSet(macs []net.HardwareAddr) string {
	s := "\tset " + macSetName + " {\n\t\ttype ether_addr;\n"
	if len(macs) > 0 {
		s += "\t\telements = { " + macList(macs) + " }\n"
	}
	return s + "\t}\n"
}

func macList(macs []net.HardwareAddr) string {
	parts := make([]string, len(macs))
	for i, m := range macs {
		parts[i] = m.String()
	}
	return strings.Join(parts, ", ")
}

// ingressChain logs, without refusing anything, what arrives on the
// segment that the connector learns from:
//   - frames an excluded host sends, for its hardware address: ARP from an
//     excluded address, and IPv4 or IPv6 from one;
//   - SYN-ACKs, for damage control's handshake times.
//
// Each is rate-limited, since a busy host would otherwise log every packet.
func ingressChain(segmentDev string, x4, x6 []netip.Prefix) string {
	var r strings.Builder
	fmt.Fprintf(&r, "\tchain ingress {\n\t\ttype filter hook ingress device %q priority 0; policy accept;\n", segmentDev)
	fmt.Fprintf(&r, "\t\t@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,376,8 & 0x12 == 0x12 limit rate %d/second log group %d\n", sampleRate, HealthGroup)
	fmt.Fprintf(&r, "\t\t@ll,96,16 0x86dd @ll,160,8 6 @ll,536,8 & 0x12 == 0x12 limit rate %d/second log group %d\n", sampleRate, HealthGroup)
	// Per sending MAC: one host flooding from an excluded address must not
	// use up what every excluded device's frames share.
	const perSender = "update @seen_rate { ether saddr limit rate 20/second }"
	if len(x4) > 0 {
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x0806 @ll,224,32 { %s } %s log group %d\n", ranges(x4), perSender, SeenGroup)
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x0800 @ll,208,32 { %s } %s log group %d\n", ranges(x4), perSender, SeenGroup)
	}
	if len(x6) > 0 {
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x86dd @ll,176,128 { %s } %s log group %d\n", ranges(x6), perSender, SeenGroup)
	}
	r.WriteString("\t}\n")
	return r.String()
}

// Replacement swaps a running toolbox's rules for a new boundary in one
// transaction: the empty declarations make each delete valid, and nothing
// goes unfenced between the old tables and the new ones.
func Replacement(f Fence, segmentDev string) string {
	return "table inet hkr {}\ndelete table inet hkr\n" +
		"table netdev hkr_l2 {}\ndelete table netdev hkr_l2\n" +
		Ruleset(f, segmentDev)
}

// HealthUpdate replaces damage control's rules in one transaction.
func HealthUpdate(h Holds) string {
	var r strings.Builder
	r.WriteString("flush chain netdev hkr_l2 health\n")
	for _, rule := range healthRules(h) {
		r.WriteString("add rule netdev hkr_l2 health " + rule + "\n")
	}
	return r.String()
}

// healthRules refuse halted hosts, logged as such, and hold paced ones to
// their limit.
func healthRules(h Holds) []string {
	var out []string
	for _, a := range h.Halted {
		out = append(out, fmt.Sprintf("%s log prefix \"hkr-halted \" group %d drop", match(a), LogGroup))
	}
	if len(h.HaltedMACs) > 0 {
		out = append(out, fmt.Sprintf("ether daddr { %s } log prefix \"hkr-halted \" group %d drop", macList(h.HaltedMACs), LogGroup))
	}
	for _, a := range h.Paced {
		out = append(out, fmt.Sprintf("%s limit rate over %d/second drop", match(a), h.PaceLimit))
	}
	return out
}

// match is a raw link-layer match on a's destination address.
func match(a netip.Addr) string {
	if a.Is4() {
		return "@ll,96,16 0x0800 @ll,240,32 0x" + hexOf(a)
	}
	return "@ll,96,16 0x86dd @ll,304,128 0x" + hexOf(a)
}

// DroppedMACsUpdate replaces the hardware addresses the L2 fence refuses, in
// one transaction.
func DroppedMACsUpdate(macs []net.HardwareAddr) string {
	s := "flush set netdev hkr_l2 " + macSetName + "\n"
	if len(macs) > 0 {
		s += "add element netdev hkr_l2 " + macSetName + " { " + macList(macs) + " }\n"
	}
	return s
}

// HostRuleset fences the host end of the link: from the toolbox, only the
// connector's listeners; to the link's addresses, only the toolbox; and
// nothing is forwarded either way. The host's own
// services and its other networks stay out of reach.
func HostRuleset() string {
	return `table inet hkr_host {
	chain input {
		type filter hook input priority -10; policy accept;
		iifname != "hkr0" ip daddr 100.127.255.0/30 drop
		iifname "hkr0" ip daddr 100.127.255.1 tcp dport 8787 accept
		iifname "hkr0" ct state established,related accept
		iifname "hkr0" drop
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "hkr0" drop
		oifname "hkr0" drop
	}
}
`
}

// Link-scope traffic discovery needs: IPv4 local multicast, SSDP and
// broadcast; IPv6 link-local and link-scope multicast (neighbour discovery).
var (
	multicast4 = []netip.Prefix{
		netip.MustParsePrefix("224.0.0.0/24"),
		netip.MustParsePrefix("239.255.255.250/32"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	multicast6 = []netip.Prefix{netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff02::/16")}
)

// outermost drops the prefixes another one contains, since nft refuses
// overlapping intervals in a set.
func outermost(prefixes []netip.Prefix) []netip.Prefix {
	sorted := make([]netip.Prefix, len(prefixes))
	for i, p := range prefixes {
		sorted[i] = p.Masked()
	}
	slices.SortFunc(sorted, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	var out []netip.Prefix
	for _, p := range sorted {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

// ranges writes prefixes as integer ranges, for raw payload matches.
func ranges(prefixes []netip.Prefix) string {
	prefixes = outermost(prefixes)
	parts := make([]string, len(prefixes))
	for i, p := range prefixes {
		parts[i] = "0x" + hexOf(p.Masked().Addr()) + "-0x" + hexOf(lastAddr(p))
	}
	return strings.Join(parts, ", ")
}

func hexOf(a netip.Addr) string {
	b := a.AsSlice()
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

func set(name, typ string, prefixes []netip.Prefix) string {
	prefixes = outermost(prefixes)
	s := fmt.Sprintf("\tset %s {\n\t\ttype %s; flags interval;\n", name, typ)
	if len(prefixes) > 0 {
		parts := make([]string, len(prefixes))
		for i, p := range prefixes {
			parts[i] = p.String()
		}
		s += "\t\telements = { " + strings.Join(parts, ", ") + " }\n"
	}
	return s + "\t}\n"
}
