//go:build linux

package bundled

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestHelperInit runs RunInit over TestHelperChild, as the toolbox's PID 1.
func TestHelperInit(t *testing.T) {
	if os.Getenv("HKR_TEST_INIT") == "" {
		t.Skip("helper")
	}
	self, _ := os.Executable()
	err := RunInit([]string{"--", self, "-test.run=^TestHelperChild$"})
	t.Fatalf("RunInit returned: %v", err)
}

// TestHelperChild leaves an orphan behind, then waits to be signalled.
func TestHelperChild(t *testing.T) {
	if os.Getenv("HKR_TEST_CHILD") == "" {
		t.Skip("helper")
	}
	if os.Getenv("HKR_TEST_LOUD") != "" {
		_, _ = os.Stdout.Write(make([]byte, 3*maxLog))
		os.Exit(7)
	}
	spawner := exec.CommandContext(context.Background(), "/bin/sh", "-c", "sleep 0.3 &")
	_ = spawner.Run()
	time.Sleep(time.Minute)
}

// zombies lists the zombie children of pid.
func zombies(t *testing.T, pid int) []string {
	t.Helper()
	entries, _ := os.ReadDir("/proc")
	var out []string
	for _, e := range entries {
		raw, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		fields := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
		if len(fields) > 1 && fields[0] == "Z" && fields[1] == strconv.Itoa(pid) {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestInitReapsAndForwardsSignals(t *testing.T) {
	self, _ := os.Executable()
	init := exec.CommandContext(context.Background(), self, "-test.run=^TestHelperInit$")
	init.Env = append(os.Environ(), "HKR_TEST_INIT=1", "HKR_TEST_CHILD=1")
	if err := init.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if z := zombies(t, init.Process.Pid); len(z) != 0 {
		t.Fatalf("init left zombies: %v", z)
	}

	_ = init.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- init.Wait() }()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 128+int(syscall.SIGTERM) {
			t.Fatalf("init exited %v, want status %d", err, 128+int(syscall.SIGTERM))
		}
	case <-time.After(5 * time.Second):
		_ = init.Process.Kill()
		t.Fatal("SIGTERM to init did not end the toolbox")
	}
}

func TestInitCapsTheToolboxsOutput(t *testing.T) {
	self, _ := os.Executable()
	init := exec.CommandContext(context.Background(), self, "-test.run=^TestHelperInit$")
	init.Env = append(os.Environ(), "HKR_TEST_INIT=1", "HKR_TEST_CHILD=1", "HKR_TEST_LOUD=1")
	out, _ := init.Output()
	if len(out) != maxLog || init.ProcessState.ExitCode() != 7 {
		t.Fatalf("init passed on %d bytes and exited %d, want %d and 7", len(out), init.ProcessState.ExitCode(), maxLog)
	}
}
