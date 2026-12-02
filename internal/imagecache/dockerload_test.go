//go:build dockerload

// Run against a real engine: go test -tags dockerload ./internal/imagecache
// (DOCKER_HOST is not read; it talks to /var/run/docker.sock or Podman's.)
package imagecache

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os/exec"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/runtime"
)

// A one-file layer, gzipped, as a registry serves it.
func layer(t *testing.T) (gz []byte, diffID string) {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	content := []byte("relayed\n")
	_ = tw.WriteHeader(&tar.Header{Name: "hello.txt", Mode: 0o644, Size: int64(len(content))})
	_, _ = tw.Write(content)
	_ = tw.Close()
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(raw.Bytes())
	_ = zw.Close()
	return out.Bytes(), digestOf(raw.Bytes())
}

func TestADockerEngineLoadsTheArchive(t *testing.T) {
	engine, err := runtime.Detect()
	if err != nil {
		t.Skip(err)
	}
	gz, diffID := layer(t)
	config, _ := json.Marshal(map[string]any{
		"architecture": goruntime.GOARCH, "os": "linux",
		"config": map[string]any{"Cmd": []string{"/hello.txt"}},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{diffID}},
	})
	c := open(t, 1<<20)
	put(t, c, config)
	put(t, c, gz)
	raw, digest := manifest(t, config, gz)
	m, err := ParseManifest(raw, digest)
	if err != nil {
		t.Fatal(err)
	}
	const ref = "hkr-connector-loadtest:1"
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", ref).Run() })

	tarball, err := c.Archive(ref, m)
	if err != nil {
		t.Fatal(err)
	}
	defer tarball.Close()
	if err := engine.Load(context.Background(), tarball); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("docker", "image", "inspect", "--format", "{{json .RootFS.Layers}}", ref).Output()
	if err != nil || strings.TrimSpace(string(out)) != `["`+diffID+`"]` {
		t.Fatalf("loaded layers %s (%v), want [%s]", out, err, diffID)
	}
}
