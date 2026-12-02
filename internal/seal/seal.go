// Package seal authenticates every frame after the handshake: each socket
// message is the frame followed by an HMAC-SHA256 tag over an implicit
// per-direction sequence number and the frame, so a frame injected,
// replayed, reordered or dropped by anything between the two ends fails the
// next tag.
package seal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// TagSize is the trailer every sealed message carries.
const TagSize = sha256.Size

// minMessage is a frame's 4-byte length prefix plus the tag.
const minMessage = 4 + TagSize

// ErrBadMAC means the message is not the next one the other end sealed.
var ErrBadMAC = errors.New("seal: bad MAC")

// Stream is one direction of a session. It is not safe for concurrent use:
// sealing belongs to the one goroutine that writes the socket, in wire order,
// and opening to the one that reads it.
type Stream struct {
	key []byte
	seq uint64
}

// NewStream starts a direction at sequence 0 under key.
func NewStream(key []byte) *Stream {
	return &Stream{key: key}
}

// Seal returns frame with its tag appended and advances the sequence.
func (s *Stream) Seal(frame []byte) []byte {
	tag := s.tag(frame)
	s.seq++
	return append(frame[:len(frame):len(frame)], tag...)
}

// Open checks msg's tag at the expected sequence and returns the frame.
// The sequence advances only on success; a failure ends the session anyway.
func (s *Stream) Open(msg []byte) ([]byte, error) {
	if len(msg) < minMessage {
		return nil, ErrBadMAC
	}
	frame, tag := msg[:len(msg)-TagSize], msg[len(msg)-TagSize:]
	if !hmac.Equal(tag, s.tag(frame)) {
		return nil, ErrBadMAC
	}
	s.seq++
	return frame, nil
}

func (s *Stream) tag(frame []byte) []byte {
	m := hmac.New(sha256.New, s.key)
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], s.seq)
	m.Write(seq[:])
	m.Write(frame)
	return m.Sum(nil)
}
