//go:build linux

package bundled

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeCrun is a crun that logs its arguments and answers `state` with
// FAKE_STATE, or fails with FAKE_STATE_ERR; `delete` fails with
// FAKE_DELETE_ERR when set.
func fakeCrun(t *testing.T) (*Runtime, func() string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := `#!/bin/sh
echo "$*" >> ` + log + `
case "$3" in
state)
	if [ -n "$FAKE_STATE" ]; then echo "$FAKE_STATE"; exit 0; fi
	echo "$FAKE_STATE_ERR" >&2; exit 1;;
delete)
	if [ -n "$FAKE_DELETE_ERR" ]; then echo "$FAKE_DELETE_ERR" >&2; exit 1; fi;;
esac
exit 0
`
	crun := filepath.Join(dir, "crun")
	if err := os.WriteFile(crun, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := &Runtime{dir: dir, crun: crun}
	if err := os.MkdirAll(r.bundle("hkr-r1"), 0o700); err != nil {
		t.Fatal(err)
	}
	return r, func() string { raw, _ := os.ReadFile(log); return string(raw) }
}

const missing = "error opening file `/run/hkr-connector/crun/hkr-r1/status`: No such file or directory"

// A crun that cannot answer, say because the host cannot start processes,
// does not make a live toolbox look stopped, nor Stop look done.
func TestStateSaysWhenCrunCannotTell(t *testing.T) {
	r, _ := fakeCrun(t)
	t.Setenv("FAKE_STATE_ERR", "fork: resource temporarily unavailable")
	if state, err := r.State(context.Background(), "hkr-r1"); err == nil {
		t.Fatalf("state %q with crun failing", state)
	}
	if err := r.Stop(context.Background(), "hkr-r1"); err == nil {
		t.Fatal("Stop succeeded without knowing the toolbox stopped")
	}
	t.Setenv("FAKE_STATE_ERR", missing)
	if state, err := r.State(context.Background(), "hkr-r1"); err != nil || state != "stopped" {
		t.Fatalf("a container crun does not know: %q %v", state, err)
	}
}

// Remove always has crun delete the container, even for a request whose
// connection already dropped, and keeps the bundle if that failed.
func TestRemoveDeletesThroughCrunFirst(t *testing.T) {
	r, calls := fakeCrun(t)
	t.Setenv("FAKE_STATE_ERR", "fork: resource temporarily unavailable")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t.Setenv("FAKE_DELETE_ERR", "cannot kill")
	if err := r.Remove(ctx, "hkr-r1"); err == nil {
		t.Fatal("removed although crun could not delete it")
	}
	if !strings.Contains(calls(), "delete --force hkr-r1") {
		t.Fatalf("crun calls:\n%s", calls())
	}
	if _, err := os.Stat(r.bundle("hkr-r1")); err != nil {
		t.Fatal("the bundle went although the toolbox may still run")
	}
	t.Setenv("FAKE_DELETE_ERR", missing)
	if err := r.Remove(ctx, "hkr-r1"); err != nil {
		t.Fatalf("a container crun does not know: %v", err)
	}
	if _, err := os.Stat(r.bundle("hkr-r1")); err == nil {
		t.Fatal("the bundle was kept")
	}
}

// Stop's last word kills the whole cgroup, not only init: a process
// tracing init could otherwise keep the toolbox up.
func TestStopKillsTheWholeToolbox(t *testing.T) {
	r, calls := fakeCrun(t)
	t.Setenv("FAKE_STATE", `{"pid":4242,"status":"running"}`)
	old := stopGrace
	stopGrace = 100 * time.Millisecond
	t.Cleanup(func() { stopGrace = old })
	_ = r.Stop(context.Background(), "hkr-r1")
	if !strings.Contains(calls(), "kill --all hkr-r1 KILL") {
		t.Fatalf("crun calls:\n%s", calls())
	}
}

// Only a toolbox's id names a bundle: "" or a path would name the
// directory of all of them.
func TestOnlyAToolboxIDNamesABundle(t *testing.T) {
	r, _ := fakeCrun(t)
	for _, id := range []string{"", "..", "hkr-", "../hkr-r1", "x/hkr-r1"} {
		if err := r.Remove(context.Background(), id); err == nil {
			t.Errorf("removed %q", id)
		}
	}
	if _, err := os.Stat(r.bundle("hkr-r1")); err != nil {
		t.Fatal("another toolbox's bundle went")
	}
}

// On a command's timeout only a process still in the toolbox is killed:
// by then the number may be a host process's.
func TestTimeoutKillsOnlyAProcessOfTheToolbox(t *testing.T) {
	host := exec.CommandContext(context.Background(), "sleep", "30")
	if err := host.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = host.Wait(); close(exited) }()
	t.Cleanup(func() { _ = host.Process.Kill(); <-exited })
	pidFile := filepath.Join(t.TempDir(), "pid")
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(host.Process.Pid)), 0o600)
	killExec(pidFile, "hkr-r1")
	select {
	case <-exited:
		t.Fatal("killed a host process by its number")
	case <-time.After(300 * time.Millisecond):
	}
}
