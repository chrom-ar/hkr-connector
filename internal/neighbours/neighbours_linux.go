//go:build linux

package neighbours

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"time"

	"github.com/mdlayher/arp"

	"github.com/chrom-ar/hkr-connector/internal/boundary"
	"github.com/chrom-ar/hkr-connector/internal/nsnflog"
)

// HostTable reads the host's neighbour table.
func HostTable(ctx context.Context) ([]boundary.Neighbour, error) {
	out, err := exec.CommandContext(ctx, "ip", "-j", "neigh", "show").Output()
	if err != nil {
		return nil, err
	}
	return ParseIPNeigh(out)
}

// requestGap paces the probe: a /24 takes about 2.5 s of requests.
const requestGap = 10 * time.Millisecond

// answerWait is how long answers are read after the last request.
const answerWait = 2 * time.Second

// Probe sends one ARP request to each address from iface and returns who
// answered.
func Probe(ctx context.Context, iface string, addrs []netip.Addr) ([]boundary.Neighbour, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	c, err := arp.Dial(ifi)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	wanted := map[netip.Addr]bool{}
	answers := make(chan []boundary.Neighbour, 1)
	for _, a := range addrs {
		wanted[a] = true
	}
	go func() { answers <- readAnswers(c, wanted) }()

	deadline := time.Now().Add(time.Duration(len(addrs))*requestGap + answerWait)
	_ = c.SetReadDeadline(deadline)
	for _, a := range addrs {
		if ctx.Err() != nil {
			_ = c.SetReadDeadline(time.Now())
			break
		}
		_ = c.Request(a)
		time.Sleep(requestGap)
	}
	return <-answers, nil
}

// readAnswers collects replies from the wanted addresses until the read
// deadline passes.
func readAnswers(c *arp.Client, wanted map[netip.Addr]bool) []boundary.Neighbour {
	var found []boundary.Neighbour
	for {
		p, _, err := c.Read()
		if err != nil {
			return found
		}
		if p.Operation == arp.OperationReply && wanted[p.SenderIP] {
			found = append(found, boundary.Neighbour{IP: p.SenderIP, MAC: p.SenderHardwareAddr})
		}
	}
}

// ListenSeen reads the frames the fence of the toolbox pid logged from
// excluded hosts, until ctx ends.
func ListenSeen(ctx context.Context, pid int, group uint16, fn func(boundary.Neighbour)) error {
	return nsnflog.Listen(ctx, pid, group, func(p nsnflog.Packet) {
		_, network := p.Split()
		if n, ok := ParseSeen(network, p.Protocol, p.HwAddr); ok {
			fn(n)
		}
	})
}
