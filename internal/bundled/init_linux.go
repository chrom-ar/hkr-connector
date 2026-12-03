//go:build linux

package bundled

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// forwarded are the signals init passes on to the toolbox.
var forwarded = []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP}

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
	toolbox, err := os.StartProcess(path, args, &os.ProcAttr{Env: os.Environ(), Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		return err
	}
	for sig := range sigs {
		if sig != syscall.SIGCHLD {
			_ = toolbox.Signal(sig)
			continue
		}
		if status, done := reap(toolbox.Pid); done {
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
