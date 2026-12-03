//go:build linux

package bundled

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// forwarded are the signals init passes on to the toolbox.
var forwarded = []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP}

// maxLog is how much of the toolbox's output init passes on: its start,
// where a toolbox that will not run says why.
const maxLog = 4 << 20

// outputDrain is how long init waits for the output to end once the toolbox
// has: something it left behind may hold it open.
const outputDrain = time.Second

// RunInit is the toolbox's PID 1: it starts args (after "--"), forwards
// SIGTERM, SIGINT and SIGHUP to it, reaps every child that ends up its
// own, and exits with the toolbox's status. It returns only on error.
func RunInit(args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("toolbox-init: nothing to run")
	}
	// Outside a PID namespace (tests), orphans come here all the same.
	_ = unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
	sigs := make(chan os.Signal, 32)
	signal.Notify(sigs, append([]os.Signal{syscall.SIGCHLD}, forwarded...)...)

	path, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	out, in, err := os.Pipe()
	if err != nil {
		return err
	}
	toolbox, err := os.StartProcess(path, args, &os.ProcAttr{Env: os.Environ(), Files: []*os.File{os.Stdin, in, in}})
	_ = in.Close()
	if err != nil {
		return err
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.CopyN(os.Stdout, out, maxLog)
		_, _ = io.Copy(io.Discard, out)
	}()
	for sig := range sigs {
		if sig != syscall.SIGCHLD {
			_ = toolbox.Signal(sig)
			continue
		}
		if status, done := reap(toolbox.Pid); done {
			select {
			case <-drained:
			case <-time.After(outputDrain):
			}
			os.Exit(status)
		}
	}
	return errors.New("toolbox-init: signals stopped")
}

// reap collects every child that has ended; done is set, with its exit
// status, once the toolbox itself has.
func reap(toolbox int) (status int, done bool) {
	for {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if pid <= 0 || err != nil {
			return status, done
		}
		if pid == toolbox {
			done = true
			status = ws.ExitStatus()
			if ws.Signaled() {
				status = 128 + int(ws.Signal())
			}
		}
	}
}
