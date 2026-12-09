package main

import (
	"errors"
	"strings"
	"testing"
)

type fakeService struct {
	systemd, installed bool
	fail               error
	ran                []string
}

func (f *fakeService) svc() service {
	return service{
		systemd: func() bool { return f.systemd },
		systemctl: func(verb string) error {
			f.ran = append(f.ran, verb)
			if verb == "cat" && !f.installed {
				return errors.New("no such unit")
			}
			if verb != "cat" {
				return f.fail
			}
			return nil
		},
	}
}

func (f *fakeService) started() bool {
	for _, verb := range f.ran {
		if verb == "restart" {
			return true
		}
	}
	return false
}

// With the package's unit, enroll leaves it running: restarted, so a
// connector already running picks up the new enrollment.
func TestEnrollStartsTheInstalledService(t *testing.T) {
	f := &fakeService{systemd: true, installed: true}
	msg := f.svc().start(defaultStateDir)
	if !f.started() || !strings.Contains(msg, "Started") {
		t.Fatalf("ran %v, said %q", f.ran, msg)
	}
}

func TestWithoutTheUnitEnrollSaysHowToRun(t *testing.T) {
	for name, f := range map[string]*fakeService{
		"no systemd": {systemd: false, installed: true},
		"no unit":    {systemd: true, installed: false},
	} {
		msg := f.svc().start(defaultStateDir)
		if f.started() || !strings.Contains(msg, "sudo hkr-connector run") {
			t.Errorf("%s: ran %v, said %q", name, f.ran, msg)
		}
	}
}

// The unit reads the default state directory: another one is run by hand.
func TestAnotherStateDirIsNotStartedByTheUnit(t *testing.T) {
	f := &fakeService{systemd: true, installed: true}
	msg := f.svc().start("/srv/hkr")
	if f.started() || !strings.Contains(msg, "sudo hkr-connector run --state-dir /srv/hkr") {
		t.Fatalf("ran %v, said %q", f.ran, msg)
	}
}

// A start that fails keeps the enrollment and says what to run.
func TestAFailedStartSaysWhatToRun(t *testing.T) {
	f := &fakeService{systemd: true, installed: true, fail: errors.New("exit status 1")}
	msg := f.svc().start(defaultStateDir)
	if !strings.Contains(msg, "sudo systemctl enable --now hkr-connector") || !strings.Contains(msg, "exit status 1") {
		t.Fatalf("said %q", msg)
	}
}
