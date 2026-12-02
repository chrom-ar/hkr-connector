package nsnflog

import (
	"bytes"
	"testing"

	"github.com/mdlayher/netlink"
)

func message(t *testing.T, family byte) []byte {
	t.Helper()
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: attrPacketHdr, Data: []byte{0x08, 0x06, 1, 0}},
		{Type: attrHwAddr, Data: []byte{0, 6, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09, 0, 0}},
		{Type: attrPayload, Data: []byte{0x00, 0x01, 0x08, 0x00}},
		{Type: attrPrefix, Data: []byte("hkr-l2 \x00")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{family, 0, 0, 78}, attrs...)
}

// go-nflog dropped these: a netdev chain logs with family 5.
func TestParsesEveryFamily(t *testing.T) {
	for _, family := range []byte{2, 5, 7, 10} {
		p, err := parsePacket(message(t, family))
		if err != nil {
			t.Fatalf("family %d: %v", family, err)
		}
		if p.Protocol != 0x0806 || p.HwAddr.String() != "aa:bb:cc:dd:ee:09" ||
			!bytes.Equal(p.Payload, []byte{0x00, 0x01, 0x08, 0x00}) || p.Prefix != "hkr-l2 " {
			t.Fatalf("family %d: %+v", family, p)
		}
	}
}

func TestRefusesAShortMessage(t *testing.T) {
	if _, err := parsePacket([]byte{5, 0}); err == nil {
		t.Fatal("a 2-byte message parsed")
	}
}

func TestSplitsOnlyANetdevEgressFrame(t *testing.T) {
	frame := append([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09, 1, 2, 3, 4, 5, 6, 0x08, 0x00}, 0x45, 0)

	dst, network := Packet{Family: 5, Hook: 1, Payload: frame}.Split()
	if dst.String() != "aa:bb:cc:dd:ee:09" || !bytes.Equal(network, []byte{0x45, 0}) {
		t.Fatalf("egress: %v %x", dst, network)
	}
	for _, p := range []Packet{{Family: 5, Hook: 0, Payload: frame}, {Family: 2, Hook: 3, Payload: frame}} {
		if dst, network := p.Split(); dst != nil || !bytes.Equal(network, frame) {
			t.Fatalf("family %d hook %d split: %v", p.Family, p.Hook, dst)
		}
	}
}
