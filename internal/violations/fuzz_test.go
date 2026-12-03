package violations

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte("\x45\x00\x00\x28\x00\x00\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02\x12\x34\x00\x50"))
	f.Add([]byte("\x40\x00\x00\x28\x00\x00\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02\x12\x34\x00\x50"))
	f.Add([]byte("\x45\x00\x00\x28\x00\x00\x00\xb9\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02\x12\x34\x00\x50"))
	f.Add(append([]byte("\x60\x00\x00\x00\x00\x04\x11\x40"), make([]byte, 36)...))
	f.Fuzz(func(t *testing.T, p []byte) {
		e, ok := Parse(p, nil)
		if !ok {
			return
		}
		if !e.Addr.IsValid() || e.Port < 0 || e.Port > 65535 {
			t.Fatalf("event %+v", e)
		}
		if p[0]>>4 == 4 && e.Port != 0 && (p[0]&0x0f < 5 || p[6]&0x1f != 0 || p[7] != 0) {
			t.Fatalf("read port %d where the packet has none", e.Port)
		}
	})
}
