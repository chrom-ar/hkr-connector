// Package identitytest is HKr's half of the key agreement, for tests.
package identitytest

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"slices"
	"testing"
)

// Answer is HKr's ephemeral value for a connector's, and the secret they
// agree on.
func Answer(t testing.TB, clientEph string) (serverEph string, secret []byte) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(clientEph)
	if err != nil || len(raw) != 32+mlkem.EncapsulationKeySize768 {
		t.Errorf("client_eph is %d bytes (%v)", len(raw), err)
		return "", nil
	}
	theirs, err := ecdh.X25519().NewPublicKey(raw[:32])
	if err != nil {
		t.Error(err)
		return "", nil
	}
	kem, err := mlkem.NewEncapsulationKey768(raw[32:])
	if err != nil {
		t.Error(err)
		return "", nil
	}
	own, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Error(err)
		return "", nil
	}
	classical, err := own.ECDH(theirs)
	if err != nil {
		t.Error(err)
		return "", nil
	}
	quantum, ciphertext := kem.Encapsulate()
	return base64.StdEncoding.EncodeToString(slices.Concat(own.PublicKey().Bytes(), ciphertext)), slices.Concat(quantum, classical)
}
