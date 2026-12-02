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
	"net/netip"
	"strings"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
)

// ErrNoFreeAddress: every candidate on the segment answered ARP.
var ErrNoFreeAddress = errors.New("no free address on the segment: every address HKr tried answered. " +
	"Free one, or exclude fewer, and start the scan again")

const (
	// LogGroup is the NFLOG group refused packets are logged to.
	LogGroup = 77
	// Candidates is how many addresses are probed before giving up.
	Candidates = 32
)

// Prober tells whether anything on the segment answers for an address.
type Prober interface {
	Answers(ctx context.Context, a netip.Addr) (bool, error)
}

// PickAddress walks the segment down from its top, skipping the host's own
// address and the gateway, and takes the first one nothing answers for.
func PickAddress(ctx context.Context, seg netip.Prefix, host, gateway netip.Addr, p Prober) (netip.Addr, error) {
	last := lastAddr(seg)
	tried := 0
	// The top address of an IPv4 segment is its broadcast.
	for a := last.Prev(); seg.Contains(a) && a != seg.Addr() && tried < Candidates; a = a.Prev() {
		if a == host || a == gateway {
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

// Ruleset is the nftables text installed in the toolbox's namespace.
func Ruleset(b boundary.Boundary, segmentDev string) string {
	var v4, v6, x4, x6 []netip.Prefix
	for _, s := range b.Segments {
		if s.Addr().Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	for _, e := range b.Excluded {
		if e.Addr().Is4() {
			x4 = append(x4, e)
		} else {
			x6 = append(x6, e)
		}
	}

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
		oifname "eth1" ip daddr 100.127.255.1 tcp dport { 8787, 8788 } accept
		oifname "eth1" log prefix "hkr-drop " group %[1]d drop
		ip daddr @excluded4 log prefix "hkr-excluded " group %[1]d drop
		ip6 daddr @excluded6 log prefix "hkr-excluded " group %[1]d drop
		oifname "eth0" ip daddr @boundary4 accept
		oifname "eth0" ip6 daddr @boundary6 accept
		oifname "eth0" ip daddr { 224.0.0.0/24, 239.255.255.250, 255.255.255.255 } accept
		oifname "eth0" ip6 daddr { fe80::/10, ff02::/16 } accept
		log prefix "hkr-drop " group %[1]d drop
	}
}
`, LogGroup)

	// Frames from packet sockets carry no reliable network-header offset, so
	// the egress hook reads the destination at fixed link-layer offsets: the
	// ethertype at bit 96, IPv4's destination at 240, IPv6's at 304. Only
	// untagged ARP, LLDP, IPv4 and IPv6 leave; VLAN tags, MPLS and PPPoE,
	// which could carry traffic off the segment, are refused.
	fmt.Fprintf(&r, "table netdev hkr_l2 {\n\tchain egress {\n"+
		"\t\ttype filter hook egress device %q priority 0; policy drop;\n", segmentDev)
	r.WriteString("\t\t@ll,96,16 { 0x0806, 0x88cc } counter accept\n")
	v4allow := append(append([]netip.Prefix{}, v4...), multicast4...)
	v6allow := append(append([]netip.Prefix{}, v6...), multicast6...)
	if len(x4) > 0 {
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x0800 @ll,240,32 { %s } log prefix \"hkr-l2 \" group %d drop\n", ranges(x4), LogGroup)
	}
	fmt.Fprintf(&r, "\t\t@ll,96,16 0x0800 @ll,240,32 { %s } counter accept\n", ranges(v4allow))
	if len(x6) > 0 {
		fmt.Fprintf(&r, "\t\t@ll,96,16 0x86dd @ll,304,128 { %s } log prefix \"hkr-l2 \" group %d drop\n", ranges(x6), LogGroup)
	}
	fmt.Fprintf(&r, "\t\t@ll,96,16 0x86dd @ll,304,128 { %s } accept\n", ranges(v6allow))
	fmt.Fprintf(&r, "\t\tcounter log prefix \"hkr-l2 \" group %d drop\n\t}\n", LogGroup)
	// The link to the connector carries ARP and TCP to its two listeners,
	// nothing else, whatever socket sent it: options-free IPv4 (0x45),
	// protocol 6, to 100.127.255.1, destination port 8787 or 8788.
	fmt.Fprintf(&r, "\tchain link_egress {\n"+
		"\t\ttype filter hook egress device \"eth1\" priority 0; policy drop;\n"+
		"\t\t@ll,96,16 0x0806 accept\n"+
		"\t\t@ll,96,16 0x0800 @ll,112,8 0x45 @ll,184,8 6 @ll,240,32 0x647fff01 @ll,288,16 { 8787, 8788 } accept\n"+
		"\t\tcounter log prefix \"hkr-link \" group %d drop\n\t}\n}\n", LogGroup)
	return r.String()
}

// HostRuleset fences the host end of the link: from the toolbox, only the
// connector's listeners, and nothing is forwarded either way. The host's own
// services and its other networks stay out of reach.
func HostRuleset() string {
	return `table inet hkr_host {
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "hkr0" tcp dport { 8787, 8788 } accept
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

// ranges writes prefixes as integer ranges, for raw payload matches.
func ranges(prefixes []netip.Prefix) string {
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
