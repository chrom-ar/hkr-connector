//go:build linux

package nsnflog

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink_log message types and config commands.
const (
	subsysULOG = 4
	msgPacket  = subsysULOG << 8
	msgConfig  = subsysULOG<<8 | 1
	cfgCmd     = 1
	cfgMode    = 2
	cfgFlags   = 6
	flagSeq    = 1 // NFULNL_CFG_F_SEQ: number the records
	cmdBind    = 1
	copyPacket = 2
	copyRange  = 0xffff
	readBuffer = 4 << 20
)

// Listen reads group in the network namespace of pid, calling fn for each
// packet, until ctx ends. It returns at once if the group cannot be bound.
// Records the kernel dropped show as each packet's Lost. When ctx ends, what
// is already in the socket is still read.
func Listen(ctx context.Context, pid int, group uint16, fn func(Packet)) error {
	c, err := dialIn(pid)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := bind(c, group); err != nil {
		return err
	}
	_ = c.SetReadBuffer(readBuffer)

	stop := context.AfterFunc(ctx, func() {
		// Drain: what the kernel already handed over is read, not dropped.
		_ = c.SetReadDeadline(time.Now().Add(drainFor))
	})
	defer stop()
	var seq sequence
	for {
		msgs, err := c.Receive()
		for _, m := range msgs {
			if m.Header.Type != msgPacket {
				continue
			}
			if p, err := parsePacket(m.Data); err == nil {
				if p.HasSeq {
					p.Lost = seq.lost(p.Seq)
				}
				fn(p)
			}
		}
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, unix.ENOBUFS):
			// The kernel dropped some: the next sequence number says how many.
		default:
			return fmt.Errorf("nflog group %d: %w", group, err)
		}
	}
}

// drainFor is how long a listener whose context ended still reads.
const drainFor = 200 * time.Millisecond

// Keep listens as Listen does until ctx ends, starting again after a
// failure, such as a log message read while the group was being bound.
func Keep(ctx context.Context, pid int, group uint16, fn func(Packet)) {
	for ctx.Err() == nil {
		if err := Listen(ctx, pid, group, fn); err != nil && ctx.Err() == nil {
			slog.Warn("the fence's log stopped; listening again", "group", group, "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

func dialIn(pid int) (*netlink.Conn, error) {
	ns, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return nil, err
	}
	defer ns.Close()
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, &netlink.Config{NetNS: int(ns.Fd())})
	if err != nil {
		return nil, fmt.Errorf("nflog in the toolbox's namespace: %w", err)
	}
	return c, nil
}

// bind subscribes to group with whole packets copied.
func bind(c *netlink.Conn, group uint16) error {
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, copyRange)
	mode[4] = copyPacket
	for _, attr := range []netlink.Attribute{
		{Type: cfgCmd, Data: []byte{cmdBind}},
		{Type: cfgMode, Data: mode},
		{Type: cfgFlags, Data: []byte{0, flagSeq}},
	} {
		if err := configure(c, group, attr); err != nil {
			return fmt.Errorf("nflog group %d: %w", group, err)
		}
	}
	return nil
}

func configure(c *netlink.Conn, group uint16, attr netlink.Attribute) error {
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{attr})
	if err != nil {
		return err
	}
	header := make([]byte, nfgenmsgLen)
	header[0] = unix.AF_UNSPEC
	header[1] = unix.NFNETLINK_V0
	binary.BigEndian.PutUint16(header[2:], group)
	req, err := c.Send(netlink.Message{
		Header: netlink.Header{Type: msgConfig, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append(header, attrs...),
	})
	if err != nil {
		return err
	}
	// Once bound, the group's log messages may arrive before the kernel's
	// answer: skip anything that is not that answer.
	for {
		msgs, err := c.Receive()
		if err != nil {
			if errors.Is(err, unix.ENOBUFS) {
				continue
			}
			return err
		}
		for _, m := range msgs {
			if m.Header.Type == netlink.Error && m.Header.Sequence == req.Header.Sequence {
				return ackError(m.Data)
			}
		}
	}
}

// ackError is the error a netlink acknowledgement carries; nil for none.
func ackError(data []byte) error {
	var code int32
	if _, err := binary.Decode(data, binary.NativeEndian, &code); err != nil {
		return errors.New("a short netlink acknowledgement")
	}
	if code != 0 {
		return fmt.Errorf("netlink error %d", -code)
	}
	return nil
}
