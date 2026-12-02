package health

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// probeTimeout is how long a probe waits before it counts as failed.
const probeTimeout = 2 * time.Second

// Measure probes t once from the connector host: a TCP connect to its open
// port, or an ICMP echo. A refused connect is still an answer: the host is
// up and said so.
func Measure(ctx context.Context, t ProbeTarget) Probe {
	start := time.Now()
	var err error
	if t.Port != 0 {
		err = connect(ctx, t)
	} else {
		err = echo(ctx, t.Host)
	}
	return Probe{RTT: time.Since(start), OK: err == nil || errors.Is(err, syscall.ECONNREFUSED), At: start}
}

func connect(ctx context.Context, t ProbeTarget) error {
	d := net.Dialer{Timeout: probeTimeout}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host.String(), strconv.Itoa(int(t.Port))))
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
