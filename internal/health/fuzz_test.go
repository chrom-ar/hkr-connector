package health

import (
	"testing"
	"time"
)

func FuzzHandshakes(f *testing.F) {
	header := "\x45\x00\x00\x28\x00\x00\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02"
	f.Add([]byte(header + "\x12\x34\x00\x50\x00\x00\x00\x00\x00\x00\x00\x00\x50\x02"))
	f.Add([]byte(header + "\x00\x50\x12\x34\x00\x00\x00\x00\x00\x00\x00\x00\x50\x12"))
	f.Fuzz(func(t *testing.T, p []byte) {
		h := NewHandshakes()
		now := time.Now()
		for _, read := range []func([]byte, time.Time) (Sample, bool){h.Out, h.In} {
			if s, ok := read(p, now); ok && !s.Host.IsValid() {
				t.Fatalf("sample %+v", s)
			}
		}
	})
}
