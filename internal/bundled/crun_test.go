package bundled

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestCrunInstallsTheLockedBinary(t *testing.T) {
	path, err := Crun(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := fileSHA(t, path); got != crunLock.sha[goruntime.GOARCH] {
		t.Fatalf("installed %s, the lock says %s", got, crunLock.sha[goruntime.GOARCH])
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o700 || filepath.Base(path) != "crun" {
		t.Fatalf("%s mode %v", path, info.Mode().Perm())
	}
}

func TestCrunReplacesATamperedBinary(t *testing.T) {
	dir := t.TempDir()
	path, err := Crun(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Crun(dir); err != nil {
		t.Fatal(err)
	}
	if got := fileSHA(t, path); got != crunLock.sha[goruntime.GOARCH] {
		t.Fatalf("a tampered crun was kept: %s", got)
	}
}

func TestTheLockPinsBothArchitectures(t *testing.T) {
	if crunLock.version == "" || len(crunLock.sha["amd64"]) != 64 || len(crunLock.sha["arm64"]) != 64 {
		t.Fatalf("lock %+v", crunLock)
	}
}

//go:embed crun/sources.lock
var sourcesLock string

func TestTheSourcesAreOfThePinnedCrun(t *testing.T) {
	if !strings.Contains(sourcesLock, " crun-"+crunLock.version+".tar.gz ") {
		t.Fatalf("sources.lock does not name crun %s's source", crunLock.version)
	}
}
