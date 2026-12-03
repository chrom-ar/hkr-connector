package imagecache

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
)

// Every digest a manifest gives becomes a file name.
func FuzzParseManifest(f *testing.F) {
	d := "sha256:" + hex.EncodeToString(make([]byte, 32))
	f.Add(`{"config":{"digest":"` + d + `"},"layers":[{"digest":"` + d + `"}]}`)
	f.Add(`{"config":{"digest":"sha256:../../../../etc/passwd"}}`)
	c := &Cache{dir: "/cache"}
	f.Fuzz(func(t *testing.T, raw string) {
		sum := sha256.Sum256([]byte(raw))
		m, err := ParseManifest(raw, "sha256:"+hex.EncodeToString(sum[:]))
		if err != nil {
			return
		}
		for _, b := range m.Blobs() {
			if path := c.blob(b); filepath.Dir(path) != "/cache/blobs" {
				t.Fatalf("digest %q is kept at %s", b, path)
			}
		}
	})
}
