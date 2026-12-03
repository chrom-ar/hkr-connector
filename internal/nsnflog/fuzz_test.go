package nsnflog

import "testing"

func FuzzParsePacket(f *testing.F) {
	// A netdev egress message: its packet header, then a 16-byte payload.
	f.Add([]byte("\x05\x00\x00\x00" + "\x08\x00\x01\x00\x08\x06\x01\x00" +
		"\x14\x00\x09\x00" + "\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00\x00\x01\x08\x06\x00\x01"))
	// A hardware address.
	f.Add([]byte("\x01\x00\x00\x00" + "\x0e\x00\x08\x00\x00\x06\x00\x00\x02\x00\x00\x00\x00\x01\x00\x00"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := parsePacket(raw)
		if err != nil {
			return
		}
		dst, network := p.Split()
		if frame, ok := p.Frame(); ok && (len(dst) != 6 || len(network) != len(frame)-etherHeader) {
			t.Fatalf("split a %d-byte frame into %d and %d", len(frame), len(dst), len(network))
		}
	})
}
