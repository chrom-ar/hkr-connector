package bundled

import (
	"os"
	"path/filepath"
	"testing"
)

// What the toolbox wrote is what its upper layer holds on disk, links not
// followed.
func TestDiskUsageCountsWhatIsWritten(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "a"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "a", "f"), make([]byte, 1<<20), 0o644)
	_ = os.Symlink("/", filepath.Join(dir, "root"))
	got, err := diskUsage(dir)
	if err != nil || got < 1<<20 || got > 2<<20 {
		t.Fatalf("usage %d %v", got, err)
	}
}
