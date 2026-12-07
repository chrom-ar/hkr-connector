// Package seal encrypts and authenticates every frame after the handshake:
// each socket message is the frame under AES-256-GCM, with the
// per-direction sequence number as nonce and as additional data. A frame
// injected, replayed, reordered or dropped by anything between the two ends
// fails to open, and nothing between them can read one.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

// TagSize is the trailer every sealed message carries.
const TagSize = 16

// minMessage is a frame's 4-byte length prefix plus the tag.
const minMessage = 4 + TagSize

// ErrBadMAC means the message is not the next one the other end sealed.
var ErrBadMAC = errors.New("seal: bad MAC")

// Stream is one direction of a session. It is not safe for concurrent use:
// sealing belongs to the one goroutine that writes the socket, in wire order,
// and opening to the one that reads it. Each sequence number seals exactly
// one message, so a nonce is never used twice under a key.
type Stream struct {
	aead cipher.AEAD
	seq  uint64
}

// NewStream starts a direction at sequence 0 under a 32-byte key.
func NewStream(key []byte) *Stream {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic("seal: " + err.Error())
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("seal: " + err.Error())
	}
	return &Stream{aead: aead}
}

// Seal returns frame encrypted, with its tag, and advances the sequence.
func (s *Stream) Seal(frame []byte) []byte {
	nonce, seq := s.nonce()
	s.seq++
	return s.aead.Seal(nil, nonce, frame, seq)
}

// Open checks msg at the expected sequence and returns the frame. The
// sequence advances only on success; a failure ends the session anyway.
func (s *Stream) Open(msg []byte) ([]byte, error) {
	if len(msg) < minMessage {
		return nil, ErrBadMAC
	}
	nonce, seq := s.nonce()
	frame, err := s.aead.Open(nil, nonce, msg, seq)
	if err != nil {
		return nil, ErrBadMAC
	}
	s.seq++
	return frame, nil
}

// nonce is four zero bytes and the sequence number; the sequence number
// alone is the additional data.
func (s *Stream) nonce() (nonce, seq []byte) {
	nonce = make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], s.seq)
	return nonce, nonce[4:]
}
