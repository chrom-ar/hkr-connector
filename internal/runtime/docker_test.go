//go:build dockerload

// Run against a real engine: go test -tags dockerload ./internal/runtime
package runtime

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestARealEngineWritesFilesWhereTheirDirectoryIsMissing(t *testing.T) {
	e, err := Detect()
	if err != nil {
		t.Skip(err)
	}
	out, err := exec.Command("docker", "run", "-d", "--network", "none", "alpine:3", "sh", "-c",
		"mkdir /real && ln -s /real /link && sleep 120").Output()
	if err != nil {
		t.Fatal(err)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })

	ctx := context.Background()
	for _, file := range []string{"/etc/opencode/deep/opencode.json", "/tmp/plain", "/link/new/file"} {
		if err := e.WriteFile(ctx, id, file, []byte("data")); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
	res, err := e.Exec(ctx, id, ExecSpec{Cmd: []string{"sh", "-c",
		"cat /etc/opencode/deep/opencode.json /tmp/plain /real/new/file; stat -c ' %a' /tmp /etc/opencode; readlink /link"}})
	if want := "datadatadata 1777\n 755\n/real\n"; err != nil || string(res.Output) != want {
		t.Fatalf("got %q (%v), want %q", res.Output, err, want)
	}
}
