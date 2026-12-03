package identity

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
)

// Key is one side's private identity: an Ed25519 key and an ML-DSA-44 one.
// Both sign everything, so forging it takes breaking both.
type Key struct {
	ed25519 ed25519.PrivateKey
	mldsa   *mldsa.PrivateKey
}

const seedsSize = ed25519.SeedSize + mldsa.PrivateKeySize

// NewKey is a fresh identity.
func NewKey() (Key, error) {
	seeds := make([]byte, seedsSize)
	_, _ = rand.Read(seeds)
	return KeyFromSeeds(seeds)
}

// KeyFromSeeds is the identity Seeds gave.
func KeyFromSeeds(seeds []byte) (Key, error) {
	if len(seeds) != seedsSize {
		return Key{}, errors.New("not a pair of key seeds")
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seeds[ed25519.SeedSize:])
	if err != nil {
		return Key{}, err
	}
	return Key{ed25519.NewKeyFromSeed(seeds[:ed25519.SeedSize]), pq}, nil
}

// Seeds are the Ed25519 seed, then the ML-DSA one.
func (k Key) Seeds() []byte { return slices.Concat(k.ed25519.Seed(), k.mldsa.Bytes()) }

// Public is what the other side pins.
func (k Key) Public() PublicKey {
	return slices.Concat(PublicKey(k.ed25519.Public().(ed25519.PublicKey)), k.mldsa.PublicKey().Bytes())
}

// Sign is both signatures of message, as they go on the wire.
func (k Key) Sign(message []byte) (string, error) {
	pq, err := k.mldsa.Sign(nil, message, &mldsa.Options{})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(slices.Concat(ed25519.Sign(k.ed25519, message), pq)), nil
}

// PublicKey is an Ed25519 public key, then an ML-DSA-44 one.
type PublicKey []byte

const (
	publicKeySize = ed25519.PublicKeySize + mldsa.MLDSA44PublicKeySize
	signatureSize = ed25519.SignatureSize + mldsa.MLDSA44SignatureSize
)

// String is the key as it goes on the wire.
func (p PublicKey) String() string { return base64.StdEncoding.EncodeToString(p) }

// Verify reports whether both of sig's signatures of message are p's.
func (p PublicKey) Verify(message []byte, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(p) != publicKeySize || len(raw) != signatureSize {
		return false
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA44(), p[ed25519.PublicKeySize:])
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(p[:ed25519.PublicKeySize]), message, raw[:ed25519.SignatureSize]) &&
		mldsa.Verify(pq, message, raw[ed25519.SignatureSize:], nil) == nil
}
