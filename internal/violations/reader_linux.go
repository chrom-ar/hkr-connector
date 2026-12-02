//go:build linux

package violations

import (
	"context"
	"fmt"
	"os"
	"runtime"

	nflog "github.com/florianl/go-nflog/v2"
	"golang.org/x/sys/unix"
)

// Listen reads NFLOG group `group` in the network namespace of `pid` (the
// toolbox's, where the boundary logs) until ctx ends.
func Listen(ctx context.Context, pid int, group uint16, fn func(Event)) error {
	nf, err := openIn(pid, group)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = nf.Close()
	}()
	hook := func(a nflog.Attribute) int {
		if a.Payload != nil {
			if e, ok := Parse(*a.Payload); ok {
				fn(e)
			}
		}
		return 0
	}
	return nf.RegisterWithErrorFunc(ctx, hook, func(err error) int {
		if ctx.Err() != nil {
			return 1
		}
		return 0
	})
}

// The netlink socket belongs to the namespace it was opened in, so it is
// opened from a thread moved there and the thread moved back.
func openIn(pid int, group uint16) (*nflog.Nflog, error) {
	runtime.LockOSThread()
	// Unlocked only once back in our own namespace: a thread that could not
	// return is left locked, and the runtime retires it with this goroutine.
	back := false
	defer func() {
		if back {
			runtime.UnlockOSThread()
		}
	}()

	self, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
	}
	defer self.Close()
	target, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return nil, err
	}
	defer target.Close()

	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		return nil, fmt.Errorf("entering the toolbox's namespace: %w", err)
	}
	defer func() { back = unix.Setns(int(self.Fd()), unix.CLONE_NEWNET) == nil }()

	return nflog.Open(&nflog.Config{Group: group, Copymode: nflog.CopyPacket, Bufsize: 128})
}
