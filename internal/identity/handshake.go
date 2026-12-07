package identity

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Protocol is the handshake's version, and with it its one set of
// algorithms: both sides sign it, so there is nothing to downgrade.
const Protocol = 4

const domain = "hkr-connector/v4"

// Nonce is 32 random bytes in lowercase hex.
func Nonce() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Transcript is everything a handshake agrees on, each value as the exact
// text sent on the wire, so neither end ever re-encodes them.
type Transcript struct {
	ConnectorID     string
	ClientNonce     string // lowercase hex
	ServerNonce     string // lowercase hex
	ClientEph       string // standard base64, padded, as are the rest
	ServerEph       string
	ClientPublicKey string
	ServerPublicKey string
}

func (t Transcript) String() string {
	return strings.Join([]string{
		t.ConnectorID, t.ClientNonce, t.ServerNonce, t.ClientEph, t.ServerEph, t.ClientPublicKey, t.ServerPublicKey,
	}, "|")
}

// Message is the transcript for one purpose: what "server" or "client"
// signs, or what "keys" are salted with.
func (t Transcript) Message(purpose string) []byte {
	return []byte(domain + "|" + purpose + "|" + t.String())
}

// Ephemeral is the connector's half of one connection's key agreement,
// X25519 and ML-KEM-768 together.
type Ephemeral struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

// NewEphemeral is a fresh one.
func NewEphemeral() (Ephemeral, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Ephemeral{}, err
	}
	kem, err := mlkem.GenerateKey768()
	return Ephemeral{x, kem}, err
}

// Public is the half that goes on the wire.
func (e Ephemeral) Public() string {
	return base64.StdEncoding.EncodeToString(slices.Concat(e.x25519.PublicKey().Bytes(), e.mlkem.EncapsulationKey().Bytes()))
}

const x25519Size = 32

// Secret is what e and HKr's answer agree on: the ML-KEM secret, then the
// X25519 one. A low-order X25519 key is refused.
func (e Ephemeral) Secret(serverEph string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(serverEph)
	if err != nil {
		return nil, fmt.Errorf("handshake: HKr's ephemeral key: %w", err)
	}
	if len(raw) != x25519Size+mlkem.CiphertextSize768 {
		return nil, errors.New("handshake: HKr's ephemeral key has the wrong length")
	}
	peer, err := ecdh.X25519().NewPublicKey(raw[:x25519Size])
	if err != nil {
		return nil, fmt.Errorf("handshake: HKr's ephemeral key: %w", err)
	}
	classical, err := e.x25519.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("handshake: key agreement: %w", err)
	}
	quantum, err := e.mlkem.Decapsulate(raw[x25519Size:])
	if err != nil {
		return nil, fmt.Errorf("handshake: key agreement: %w", err)
	}
	return slices.Concat(quantum, classical), nil
}

// SessionKeys authenticate the frames after the handshake, one key per
// direction so a frame can never be reflected back to its sender.
type SessionKeys struct {
	ClientToServer []byte
	ServerToClient []byte
}

// Keys are the session keys secret gives in this handshake, and no other.
func (t Transcript) Keys(secret []byte) (SessionKeys, error) {
	salt := sha256.Sum256(t.Message("keys"))
	okm, err := hkdf.Key(sha256.New, secret, salt[:], domain+" keys", 64)
	if err != nil {
		return SessionKeys{}, err
	}
	return SessionKeys{ClientToServer: okm[:32], ServerToClient: okm[32:]}, nil
}
