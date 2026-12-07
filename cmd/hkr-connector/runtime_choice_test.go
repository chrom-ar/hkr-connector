package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

func TestBundledOnlyWithoutDockerOrPodman(t *testing.T) {
	dir := t.TempDir()
	silent := filepath.Join(dir, "nothing.sock")

	rt, name, err := chooseRuntime([]string{silent}, filepath.Join(dir, "runtime"))
	if err == nil && (name != "bundled" || rt == nil) {
		t.Fatalf("with no engine: %q %v", name, rt)
	}
	if err != nil && !strings.Contains(err.Error(), "bundled runtime") {
		t.Fatalf("with no engine, an error that is not the bundled runtime's: %v", err)
	}

	// Unix socket paths are short on macOS; t.TempDir's is too long there.
	short, err := os.MkdirTemp("/tmp", "hkr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	sock := filepath.Join(short, "docker.sock")
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("OK")) })}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	rt, name, err = chooseRuntime([]string{silent, sock}, filepath.Join(dir, "runtime"))
	if err != nil || name != "docker" || rt == nil {
		t.Fatalf("with an engine answering: %q %v %v", name, rt, err)
	}
}

// An engine whose socket is there but slow to answer, such as Docker under
// load, is waited for by systemd's restart, never swapped for the bundled
// runtime: that would lose its profiles and the toolboxes it runs.
func TestASlowEngineIsNotReplaced(t *testing.T) {
	short, err := os.MkdirTemp("/tmp", "hkr-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	sock := filepath.Join(short, "docker.sock")
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	if _, name, err := chooseRuntime([]string{sock}, filepath.Join(t.TempDir(), "runtime")); !errors.Is(err, runtime.ErrEngineSilent) {
		t.Fatalf("chose %q (%v) although Docker is there", name, err)
	}
}
