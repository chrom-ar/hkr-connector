package health

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// probeTimeout is how long a probe waits before it counts as failed.
const probeTimeout = 2 * time.Second

// Measure probes t once from the connector host: a TCP connect to each
// port it had open, or an ICMP echo. It fails if any fails, a refused
// connect included: that port was open, so its service may be down.
func Measure(ctx context.Context, t ProbeTarget) Probe {
	start := time.Now()
	if len(t.Ports) == 0 {
		err := echo(ctx, t.Host)
		return Probe{RTT: time.Since(start), OK: err == nil, At: start}
	}
	worst := Probe{OK: true, At: start}
	for _, port := range t.Ports {
		began := time.Now()
		err := connect(ctx, t.Host, port)
		worst.RTT = max(worst.RTT, time.Since(began))
		worst.OK = worst.OK && err == nil
	}
	return worst
}

func connect(ctx context.Context, host netip.Addr, port uint16) error {
	d := net.Dialer{Timeout: probeTimeout}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host.String(), strconv.Itoa(int(port))))
	if err == nil {
		_ = c.Close()
	}
	return err
}

// echo sends one ICMP echo and waits for its reply.
func echo(ctx context.Context, host netip.Addr) error {
	network, proto, request, reply := "ip4:icmp", 1, icmp.Type(ipv4.ICMPTypeEcho), icmp.Type(ipv4.ICMPTypeEchoReply)
	if host.Is6() {
		network, proto, request, reply = "ip6:ipv6-icmp", 58, ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	c, err := icmp.ListenPacket(network, "")
	if err != nil {
		return err
	}
	defer c.Close()

	id, seq := rand.IntN(0xffff), rand.IntN(0xffff)
	msg, err := (&icmp.Message{Type: request, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("hkr")}}).Marshal(nil)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(probeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	if _, err := c.WriteTo(msg, &net.IPAddr{IP: host.AsSlice()}); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		if a, ok := from.(*net.IPAddr); !ok || !a.IP.Equal(host.AsSlice()) {
			continue
		}
		m, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil || m.Type != reply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && e.ID == id && e.Seq == seq {
			return nil
		}
	}
}
