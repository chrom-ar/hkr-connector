//go:build linux

package neighbours

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"time"

	"github.com/mdlayher/arp"
	"github.com/mdlayher/ndp"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
)

// HostTable reads the host's neighbour table on devs.
func HostTable(ctx context.Context, devs []string) ([]boundary.Neighbour, error) {
	out, err := exec.CommandContext(ctx, "ip", "-j", "neigh", "show").Output()
	if err != nil {
		return nil, err
	}
	return ParseIPNeigh(out, devs)
}

// requestGap paces the probe: a /24 takes about 2.5 s of requests.
const requestGap = 10 * time.Millisecond

// answerWait is how long answers are read after the last request.
const answerWait = 2 * time.Second

// Probe asks once for each address from iface, with ARP or a neighbour
// solicitation, and returns who answered.
func Probe(ctx context.Context, iface string, addrs []netip.Addr) ([]boundary.Neighbour, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	var found []boundary.Neighbour
	if len(v4) > 0 {
		f, err := probeARP(ctx, ifi, v4)
		if err != nil {
			return nil, err
		}
		found = append(found, f...)
	}
	if len(v6) > 0 {
		f, err := probeNDP(ctx, ifi, v6)
		if err != nil {
			return found, err
		}
		found = append(found, f...)
	}
	return found, nil
}

// ask sends one request per address, paced, while answers are read until
// the deadline after the last.
func ask[A any](ctx context.Context, addrs []netip.Addr, setDeadline func(time.Time) error, request func(netip.Addr), read func() A) A {
	answers := make(chan A, 1)
	go func() { answers <- read() }()
	_ = setDeadline(time.Now().Add(time.Duration(len(addrs))*requestGap + answerWait))
	for _, a := range addrs {
		if ctx.Err() != nil {
			_ = setDeadline(time.Now())
			break
		}
		request(a)
		time.Sleep(requestGap)
	}
	return <-answers
}

func probeARP(ctx context.Context, ifi *net.Interface, addrs []netip.Addr) ([]boundary.Neighbour, error) {
	c, err := arp.Dial(ifi)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	wanted := set(addrs)
	return ask(ctx, addrs, c.SetReadDeadline, func(a netip.Addr) { _ = c.Request(a) }, func() []boundary.Neighbour {
		var found []boundary.Neighbour
		for {
			p, _, err := c.Read()
			if err != nil {
				if ReadAgain(err) {
					continue
				}
				return found
			}
			if p.Operation == arp.OperationReply && wanted[p.SenderIP] {
				found = append(found, boundary.Neighbour{IP: p.SenderIP, MAC: p.SenderHardwareAddr})
			}
		}
	}), nil
}

func probeNDP(ctx context.Context, ifi *net.Interface, addrs []netip.Addr) ([]boundary.Neighbour, error) {
	c, _, err := ndp.Listen(ifi, ndp.LinkLocal)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	wanted := set(addrs)
	solicit := func(a netip.Addr) {
		group, err := ndp.SolicitedNodeMulticast(a)
		if err != nil {
			return
		}
		m := &ndp.NeighborSolicitation{TargetAddress: a, Options: []ndp.Option{
			&ndp.LinkLayerAddress{Direction: ndp.Source, Addr: ifi.HardwareAddr},
		}}
		_ = c.WriteTo(m, nil, group)
	}
	return ask(ctx, addrs, c.SetReadDeadline, solicit, func() []boundary.Neighbour {
		var found []boundary.Neighbour
		for {
			m, _, _, err := c.ReadFrom()
			if err != nil {
				if ReadAgain(err) {
					continue
				}
				return found
			}
			if na, ok := m.(*ndp.NeighborAdvertisement); ok && wanted[na.TargetAddress] {
				if mac := targetMAC(na.Options); mac != nil {
					found = append(found, boundary.Neighbour{IP: na.TargetAddress, MAC: mac})
				}
			}
		}
	}), nil
}

func targetMAC(options []ndp.Option) net.HardwareAddr {
	for _, o := range options {
		if l, ok := o.(*ndp.LinkLayerAddress); ok && l.Direction == ndp.Target {
			return l.Addr
		}
	}
	return nil
}

func set(addrs []netip.Addr) map[netip.Addr]bool {
	out := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		out[a] = true
	}
	return out
}

// ListenSeen reads the frames the fence of the toolbox pid logged from
// excluded hosts, until ctx ends, listening again after a failure.
func ListenSeen(ctx context.Context, pid int, group uint16, fn func(boundary.Neighbour)) {
	nsnflog.Keep(ctx, pid, group, func(p nsnflog.Packet) {
		_, network := p.Split()
		if n, ok := ParseSeen(network, p.Protocol, p.HwAddr); ok {
			fn(n)
		}
	})
}
