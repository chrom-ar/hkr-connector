package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"
)

const unit = "hkr-connector.service"

// service is the host's systemd, as enroll uses it to start the connector.
type service struct {
	systemd   func() bool
	systemctl func(verb string) error
}

func hostService() service {
	return service{
		systemd: func() bool {
			_, err := os.Stat("/run/systemd/system")
			return err == nil
		},
		systemctl: func(verb string) error {
			// A unit that never comes up must not hold enroll forever.
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			switch verb {
			case "cat":
				return exec.CommandContext(ctx, "systemctl", "cat", unit).Run()
			case "enable":
				return exec.CommandContext(ctx, "systemctl", "enable", unit).Run()
			case "restart":
				return exec.CommandContext(ctx, "systemctl", "restart", unit).Run()
			}
			return fmt.Errorf("no systemctl %s", verb)
		},
	}
}

// start runs the connector after enrollment, when the package's unit can,
// and answers what to tell the operator. Restarting, not only starting,
// makes a connector already running take up the new enrollment.
func (s service) start(dir string) string {
	if dir != defaultStateDir {
		return "Start it with: sudo hkr-connector run --state-dir " + dir
	}
	if !s.systemd() || s.systemctl("cat") != nil {
		return "Start it with: sudo hkr-connector run\n(no hkr-connector systemd unit here to start it as a service)"
	}
	for _, verb := range []string{"enable", "restart"} {
		if err := s.systemctl(verb); err != nil {
			return fmt.Sprintf("It could not be started (systemctl %s: %v). Start it with: sudo systemctl enable --now hkr-connector", verb, err)
		}
	}
	return "Started the hkr-connector service: it shows up in HKr as connected within a minute."
}
