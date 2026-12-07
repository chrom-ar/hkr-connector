package identity

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// builtInKeys are the HKr keys this release trusts, one base64 key a line:
// the current one, and the next while HKr rotates.
//
//go:embed hkr-keys.txt
var builtInKeys string

// HKrKeys are the keys this release trusts.
func HKrKeys() []PublicKey {
	keys, err := parseKeys(builtInKeys)
	if err != nil {
		panic("identity: " + err.Error())
	}
	return keys
}

func parseKeys(text string) ([]PublicKey, error) {
	var keys []PublicKey
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(raw) != publicKeySize {
			return nil, fmt.Errorf("not an HKr key: %.20q…", line)
		}
		keys = append(keys, raw)
	}
	return keys, nil
}

// Fingerprint is the SHA-256 of the whole key, in hex, as HKr shows it.
func Fingerprint(p PublicKey) string {
	sum := sha256.Sum256(p)
	return hex.EncodeToString(sum[:])
}

// Trust is which HKr keys an enrollment accepts.
type Trust struct {
	Keys []PublicKey
	// Named is the fingerprint of one more key the operator trusts, for
	// another HKr than the one the release knows; "" for none.
	Named string
}

// accepts reports whether p may be pinned, and whether only because the
// operator named it.
func (t Trust) accepts(p PublicKey) (named bool, err error) {
	if t.Named != "" && strings.EqualFold(t.Named, Fingerprint(p)) {
		return true, nil
	}
	if trusted(t.Keys, p) {
		return false, nil
	}
	return false, fmt.Errorf("HKr answered with key %s, which this connector does not trust (it trusts %s). "+
		"If this is the HKr you mean to use, check that fingerprint with its operators, then enroll with --hkr-key-sha256 %s",
		Fingerprint(p), fingerprints(t.Keys, t.Named), Fingerprint(p))
}

// Trusted checks the pinned key against the keys this release trusts, so a
// release can withdraw one. A key the operator named stays theirs to trust.
func (s State) Trusted(keys []PublicKey) error {
	if s.HKrKeyNamed || trusted(keys, s.ServerPublicKey) {
		return nil
	}
	return fmt.Errorf("the HKr key this connector pinned, %s, is no longer trusted by this release (it trusts %s); enroll again",
		Fingerprint(s.ServerPublicKey), fingerprints(keys, ""))
}

func trusted(keys []PublicKey, p PublicKey) bool {
	return slices.ContainsFunc(keys, func(k PublicKey) bool { return slices.Equal(k, p) })
}

func fingerprints(keys []PublicKey, named string) string {
	var out []string
	for _, k := range keys {
		out = append(out, Fingerprint(k))
	}
	if named != "" {
		out = append(out, strings.ToLower(named))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}
