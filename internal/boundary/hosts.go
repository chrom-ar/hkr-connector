package boundary

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
)

// Neighbour is an address and the hardware address that answers for it.
type Neighbour struct {
	IP  netip.Addr
	MAC net.HardwareAddr
}

// ExcludedHost is a neighbour inside an exclusion. Its MAC is dropped at L2
// unless Shared: the same MAC also answers for an address in scope or for the
// gateway (a router, proxy ARP), so dropping it would cut off what the
// customer did put in scope. A shared host is still refused by address.
type ExcludedHost struct {
	Neighbour
	Shared bool
}

// ExcludedHosts picks, from what the connector has seen, the hosts inside an
// exclusion, sorted by address.
func (b Boundary) ExcludedHosts(seen []Neighbour, gateway netip.Addr) []ExcludedHost {
	inScope := map[string]bool{}
	for _, n := range seen {
		if b.Allows(n.IP) || n.IP == gateway {
			inScope[n.MAC.String()] = true
		}
	}
	var out []ExcludedHost
	for _, n := range seen {
		if b.Excludes(n.IP) {
			out = append(out, ExcludedHost{n, inScope[n.MAC.String()] || n.IP == gateway})
		}
	}
	slices.SortFunc(out, func(x, y ExcludedHost) int {
		if c := x.IP.Compare(y.IP); c != 0 {
			return c
		}
		return bytes.Compare(x.MAC, y.MAC)
	})
	return slices.CompactFunc(out, func(x, y ExcludedHost) bool {
		return x.IP == y.IP && bytes.Equal(x.MAC, y.MAC)
	})
}

// DroppedMACs are the hardware addresses the L2 fence refuses.
func DroppedMACs(hosts []ExcludedHost) []net.HardwareAddr {
	var out []net.HardwareAddr
	for _, h := range hosts {
		if !h.Shared && !slices.ContainsFunc(out, func(m net.HardwareAddr) bool { return bytes.Equal(m, h.MAC) }) {
			out = append(out, h.MAC)
		}
	}
	return out
}
