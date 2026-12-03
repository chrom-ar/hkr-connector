// Package bundled is the connector's own container runtime, for a machine
// with neither Docker nor Podman: images unpacked from the relayed blobs,
// an OCI bundle per toolbox, and a pinned static crun to run it.
package bundled

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
)

//go:embed crun/crun.lock
var lockFile string

// ErrNoCrun is a build that carries no crun for this architecture.
var ErrNoCrun = errors.New("this build of the connector carries no crun for " + goruntime.GOARCH +
	"; install Docker or Podman, or use a release build")

type lock struct {
	version string
	sha     map[string]string
}

var crunLock = mustParseLock()

func mustParseLock() lock {
	l := lock{sha: map[string]string{}}
	for _, line := range strings.Split(strings.TrimSpace(lockFile), "\n") {
		key, value, ok := strings.Cut(line, " ")
		if !ok {
			panic(fmt.Sprintf("crun.lock: malformed line %q", line))
		}
		if key == "version" {
			l.version = value
		} else {
			l.sha[key] = value
		}
	}
	if l.version == "" || len(l.sha) == 0 {
		panic("crun.lock: no version or no hashes")
	}
	return l
}

// Crun installs the embedded crun for this architecture at dir/crun, unless
// a binary with the locked hash is already there, and returns its path.
func Crun(dir string) (string, error) {
	want := crunLock.sha[goruntime.GOARCH]
	embedded, err := crunBinary.ReadFile("crun/" + goruntime.GOARCH + "/crun")
	if err != nil || want == "" || sha(embedded) != want {
		return "", ErrNoCrun
	}
	path := filepath.Join(dir, "crun")
	if installed, err := os.ReadFile(path); err == nil && bytes.Equal(installed, embedded) {
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".crun-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(embedded); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return path, os.Rename(tmp.Name(), path)
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
