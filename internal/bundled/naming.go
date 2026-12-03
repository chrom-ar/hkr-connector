package bundled

import (
	"fmt"
	"regexp"
)

// runIDs are names Docker would accept for a container, bounded: a run id
// goes into host paths and into the overlay's mount options.
var runIDs = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// containerID is the toolbox's id for a run.
func containerID(runID string) (string, error) {
	if !runIDs.MatchString(runID) {
		return "", fmt.Errorf("run id %q is not a valid container name", runID)
	}
	return "hkr-" + runID, nil
}
