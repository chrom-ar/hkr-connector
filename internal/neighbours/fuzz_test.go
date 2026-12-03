package neighbours

import (
	"net"
	"testing"
)

func FuzzParseSeen(f *testing.F) {
	f.Add([]byte("\x00\x01\x08\x00\x06\x04\x00\x02\x02\x00\x00\x00\x00\x01\x0a\x00\x00\x09"), uint16(etherARP))
	f.Add(append([]byte{0x45}, make([]byte, 19)...), uint16(etherIPv4))
	f.Add(append([]byte{0x60}, make([]byte, 39)...), uint16(etherIPv6))
	f.Fuzz(func(t *testing.T, p []byte, protocol uint16) {
		if n, ok := ParseSeen(p, protocol, net.HardwareAddr{2, 0, 0, 0, 0, 1}); ok && !n.IP.IsValid() {
			t.Fatalf("neighbour %+v", n)
		}
	})
}
