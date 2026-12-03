package l2activity

import "testing"

func FuzzParse(f *testing.F) {
	const addresses = "\xff\xff\xff\xff\xff\xff\x02\x00\x00\x00\x00\x01"
	f.Add([]byte(addresses + "\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01" +
		"\x02\x00\x00\x00\x00\x01\x0a\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0a\x00\x00\x02"))
	f.Add([]byte(addresses + "\x00\x08\xaa\xaa\x03\x00\x00\x0c\x20\x00"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if fr, ok := Parse(raw); ok && (fr.Kind == "" || fr.Target == "" || fr.EtherType == "") {
			t.Fatalf("incomplete frame %+v", fr)
		}
	})
}
