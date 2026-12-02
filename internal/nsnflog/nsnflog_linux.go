//go:build linux

package nsnflog

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// nfnetlink_log message types and config commands.
const (
	subsysULOG = 4
	msgPacket  = subsysULOG<<8 | 0
	msgConfig  = subsysULOG<<8 | 1
	cfgCmd     = 1
	cfgMode    = 2
	cmdBind    = 1
	copyPacket = 2
	copyRange  = 0xffff
	readBuffer = 4 << 20
)

// Listen reads group in the network namespace of pid, calling fn for each
// packet, until ctx ends. It returns at once if the group cannot be bound.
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

	go func() {
		<-ctx.Done()
		_ = c.SetReadDeadline(time.Now())
	}()
	for {
		msgs, err := c.Receive()
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, unix.ENOBUFS):
			// The kernel dropped some: keep reading what comes next.
			continue
		case err != nil:
			return fmt.Errorf("nflog group %d: %w", group, err)
		}
		for _, m := range msgs {
			if m.Header.Type != msgPacket {
				continue
			}
			if p, err := parsePacket(m.Data); err == nil {
				fn(p)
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
	_, err = c.Execute(netlink.Message{
		Header: netlink.Header{Type: msgConfig, Flags: netlink.Request | netlink.Acknowledge},
		Data:   append(header, attrs...),
	})
	return err
}
