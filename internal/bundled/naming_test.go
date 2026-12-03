package bundled

import "testing"

func TestContainerIDIsADockerName(t *testing.T) {
	if id, err := containerID("run-01J9_x.y"); err != nil || id != "hkr-run-01J9_x.y" {
		t.Fatalf("a valid run id: %q %v", id, err)
	}
	for _, bad := range []string{"", "../x", "a/b", "a,lowerdir=/", ".hidden", "a b", string(make([]byte, 200))} {
		if _, err := containerID(bad); err == nil {
			t.Errorf("run id %q was accepted", bad)
		}
	}
}
