// Package boundary is what a connector may reach: every private segment the
// host sits on, minus what the customer left out. Container bridges, VPN
// tunnels and the connector's own link to the toolbox are never segments.
// The default is wide on purpose: an attacker inside is not scoped, and a
// narrow test hides what a broad one finds.
package boundary

import (
	"net"
	"net/netip"
	"regexp"
	"slices"
)

// LinkNet is the toolbox's link to the connector, taken from 100.64/10 and
// never a customer segment.
var LinkNet = netip.MustParsePrefix("100.127.255.0/30")

var private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// cgnat is carrier-grade NAT space: on a machine behind such an ISP, the
// ISP's other subscribers. It is a segment only on a named interface.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// linkLocal6 is always reachable from the toolbox, segment or not.
var linkLocal6 = netip.MustParsePrefix("fe80::/10")

// Not customer segments: container bridges and overlay networks, VPNs, and
// the connector's own link.
var skipped = regexp.MustCompile(`^(docker|br-|podman|cni|veth|virbr|flannel|cali|tun|tap|wg|tailscale|zt|hkr)`)

// Iface is one host interface, as the kernel reports it.
type Iface struct {
	Name     string
	Up       bool
	Loopback bool
	Addrs    []netip.Prefix
}

// Boundary is what the connector enforces and reports.
type Boundary struct {
	Segments   []netip.Prefix
	Excluded   []netip.Prefix
	Interfaces []string
}

// Discover computes the boundary from the host's interfaces and the
// customer's exclusions. Exclusions outside every segment, and outside
// link-local IPv6, are dropped: nothing else is reachable anyway.
func Discover(ifaces []Iface, exclusions []netip.Prefix) Boundary {
	return discover(ifaces, exclusions, false)
}

// DiscoverNamed is Discover on interfaces the operator named, where
// carrier-grade NAT space counts as a segment too.
func DiscoverNamed(ifaces []Iface, exclusions []netip.Prefix) Boundary {
	return discover(ifaces, exclusions, true)
}

func discover(ifaces []Iface, exclusions []netip.Prefix, named bool) Boundary {
	var b Boundary
	for _, i := range ifaces {
		if !i.Up || i.Loopback || skipped.MatchString(i.Name) {
			continue
		}
		found := false
		for _, a := range i.Addrs {
			seg := a.Masked()
			private := isPrivate(seg) || named && cgnat.Contains(seg.Addr()) && seg.Bits() >= cgnat.Bits()
			if !private || seg.Overlaps(LinkNet) || slices.Contains(b.Segments, seg) {
				continue
			}
			b.Segments = append(b.Segments, seg)
			found = true
		}
		if found {
			b.Interfaces = append(b.Interfaces, i.Name)
		}
	}
	// IPv4 first, then by address: the consent record reads the same every time.
	slices.SortFunc(b.Segments, func(x, y netip.Prefix) int {
		if x.Addr().Is4() != y.Addr().Is4() {
			if x.Addr().Is4() {
				return -1
			}
			return 1
		}
		return x.Addr().Compare(y.Addr())
	})
	for _, e := range exclusions {
		if e.Overlaps(linkLocal6) || slices.ContainsFunc(b.Segments, e.Overlaps) {
			b.Excluded = append(b.Excluded, e.Masked())
		}
	}
	return b
}

func isPrivate(p netip.Prefix) bool {
	if p.Addr().Is6() && p.Addr().IsLinkLocalUnicast() {
		// fe80::/64 is on every interface and routes nowhere.
		return false
	}
	for _, r := range private {
		if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
			return true
		}
	}
	return false
}

// Allows reports whether addr is inside the boundary.
func (b Boundary) Allows(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, e := range b.Excluded {
		if e.Contains(addr) {
			return false
		}
	}
	for _, s := range b.Segments {
		if s.Contains(addr) {
			return true
		}
	}
	return false
}

// Excludes reports whether addr is one the customer left out.
func (b Boundary) Excludes(addr netip.Addr) bool {
	for _, e := range b.Excluded {
		if e.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

// Report is the `boundary` frame HKr stores as the consent record: each
// exclusion with the hosts resolved inside it, one entry per address with
// every MAC seen for it.
func (b Boundary) Report(hosts []ExcludedHost) map[string]any {
	excluded := make([]any, 0, len(b.Excluded))
	for _, e := range b.Excluded {
		inside := []any{}
		for _, h := range hosts {
			if !e.Contains(h.IP) {
				continue
			}
			if last := len(inside) - 1; last >= 0 && inside[last].(map[string]any)["ip"] == h.IP.String() {
				addMAC(inside[last].(map[string]any), h)
				continue
			}
			entry := map[string]any{"ip": h.IP.String(), "macs": []string{}}
			addMAC(entry, h)
			inside = append(inside, entry)
		}
		excluded = append(excluded, map[string]any{"prefix": e.String(), "hosts": inside})
	}
	return map[string]any{
		"segments":   strings(b.Segments),
		"excluded":   excluded,
		"interfaces": append([]string{}, b.Interfaces...),
	}
}

// addMAC adds h's MAC to its address's entry; one of them being the
// gateway's means the host is refused by address only.
func addMAC(entry map[string]any, h ExcludedHost) {
	entry["macs"] = append(entry["macs"].([]string), h.MAC.String())
	if h.Gateway {
		entry["gateway"] = true
	}
}

func strings(ps []netip.Prefix) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// Only keeps the interfaces named, or all of them when names is empty.
func Only(ifaces []Iface, names []string) []Iface {
	if len(names) == 0 {
		return ifaces
	}
	return slices.DeleteFunc(slices.Clone(ifaces), func(i Iface) bool { return !slices.Contains(names, i.Name) })
}

// Host reads the host's interfaces, only those named when names has any.
func Host(names []string) ([]Iface, error) {
	list, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Iface
	for _, i := range list {
		addrs, _ := i.Addrs()
		iface := Iface{Name: i.Name, Up: i.Flags&net.FlagUp != 0, Loopback: i.Flags&net.FlagLoopback != 0}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil {
					iface.Addrs = append(iface.Addrs, p)
				}
			}
		}
		out = append(out, iface)
	}
	return Only(out, names), nil
}
