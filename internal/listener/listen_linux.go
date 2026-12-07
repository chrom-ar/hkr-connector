//go:build linux

package listener

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Addr is the listener's address on the toolbox's link.
const Addr = "100.127.255.1:8787"

// Listen binds Addr before the link exists (IP_FREEBIND), when the
// connector starts, so no other process on the host can take the port
// before the toolbox calls it.
func Listen(ctx context.Context) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_FREEBIND, 1) }); cerr != nil {
			return cerr
		}
		return err
	}}
	l, err := lc.Listen(ctx, "tcp", Addr)
	if err != nil {
		return nil, fmt.Errorf("could not hold %s for the toolbox; is another process using port 8787? %w", Addr, err)
	}
	return l, nil
}
