// Package nsnflog reads an NFLOG group inside another process's network
// namespace, where the toolbox's fence logs. It speaks nfnetlink_log
// directly: the messages of every nftables family, netdev included, carry
// the same 4-byte header before their attributes.
package nsnflog

import (
	"encoding/binary"
	"errors"
	"net"

	"github.com/mdlayher/netlink"
)

// Packet is one logged packet.
type Packet struct {
	Family uint8 // the nftables family that logged it (NFPROTO_*)
	Hook   uint8
	Prefix string
	// Protocol is the link-layer protocol (an ethertype), from the packet
	// header the kernel adds.
	Protocol uint16
	// HwAddr is the source hardware address, when the kernel had one.
	HwAddr  net.HardwareAddr
	Payload []byte
	// Seq is the kernel's number for this record in its group, when asked
	// for; Lost is how many records it dropped just before this one.
	Seq    uint32
	HasSeq bool
	Lost   uint32
}

// sequence follows a group's record numbers, to count the ones dropped.
type sequence struct {
	last uint32
	have bool
}

// lost is how many records were dropped before seq.
func (s *sequence) lost(seq uint32) uint32 {
	var n uint32
	if s.have && seq > s.last+1 {
		n = seq - s.last - 1
	}
	s.last, s.have = seq, true
	return n
}

const (
	nfprotoNetdev = 5
	netdevEgress  = 1
	etherHeader   = 14
)

// Frame is the whole Ethernet frame, which only a netdev egress hook logs;
// every other hook logs from the network header.
func (p Packet) Frame() ([]byte, bool) {
	if p.Family != nfprotoNetdev || p.Hook != netdevEgress || len(p.Payload) < etherHeader {
		return nil, false
	}
	return p.Payload, true
}

// Split separates the payload's link layer from its network layer; dst is
// nil when the hook logged no link layer.
func (p Packet) Split() (dst net.HardwareAddr, network []byte) {
	if frame, ok := p.Frame(); ok {
		return net.HardwareAddr(frame[:6]), frame[etherHeader:]
	}
	if p.Family == nfprotoNetdev && p.Hook == netdevEgress {
		return nil, nil
	}
	return nil, p.Payload
}

// nfnetlink_log attribute types (linux/netfilter/nfnetlink_log.h).
const (
	attrPacketHdr = 1
	attrHwAddr    = 8
	attrPayload   = 9
	attrPrefix    = 10
	attrSeq       = 12
)

// nfgenmsgLen is the family, version and resource id before the attributes.
const nfgenmsgLen = 4

var errShort = errors.New("nflog: message too short")

// parsePacket reads one NFULNL_MSG_PACKET's data.
func parsePacket(data []byte) (Packet, error) {
	if len(data) < nfgenmsgLen {
		return Packet{}, errShort
	}
	ad, err := netlink.NewAttributeDecoder(data[nfgenmsgLen:])
	if err != nil {
		return Packet{}, err
	}
	p := Packet{Family: data[0]}
	for ad.Next() {
		b := ad.Bytes()
		switch ad.Type() {
		case attrPacketHdr:
			if len(b) >= 3 {
				p.Protocol = binary.BigEndian.Uint16(b)
				p.Hook = b[2]
			}
		case attrHwAddr:
			if len(b) >= 4 {
				n := int(binary.BigEndian.Uint16(b))
				if n > 0 && 4+n <= len(b) {
					p.HwAddr = net.HardwareAddr(append([]byte{}, b[4:4+n]...))
				}
			}
		case attrPayload:
			p.Payload = append([]byte{}, b...)
		case attrPrefix:
			p.Prefix = ad.String()
		case attrSeq:
			if len(b) == 4 {
				p.Seq, p.HasSeq = binary.BigEndian.Uint32(b), true
			}
		}
	}
	return p, ad.Err()
}
