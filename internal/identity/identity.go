// Package identity is who a connector is: the Ed25519 key it generated at
// enrollment, the id HKr gave it, and HKr's own public key, pinned then and
// checked on every connection. Neither side's signature can stand in for
// the other's: each signs its role into the message. The handshake also
// agrees on per-connection keys that authenticate every later frame.
package identity

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// The files Enroll writes in the state directory.
const (
	KeyFile   = "key"
	StateFile = "connector.json"
	version   = "hkr-connector/v2"
)

// Engagement is the network this connector was enrolled to test.
type Engagement struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	RootDomain    string   `json:"root_domain"`
	LanExclusions []string `json:"lan_exclusions"`
}

// State is what enrollment leaves on disk besides the key.
type State struct {
	ConnectorID     string     `json:"connector_id"`
	ServerPublicKey []byte     `json:"server_public_key"`
	SocketURL       string     `json:"socket_url"`
	Engagement      Engagement `json:"engagement"`
}

// Fingerprint is the pinned server key, short, for `status`.
func (s State) Fingerprint() string {
	return hex.EncodeToString(s.ServerPublicKey)[:16]
}

// Enroll trades a one-time token for an identity and writes it to dir.
func Enroll(ctx context.Context, baseURL, token, hostname, ver, dir string, client *http.Client) (State, error) {
	if err := secure(baseURL); err != nil {
		return State{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return State{}, err
	}
	body, _ := json.Marshal(map[string]string{
		"token":      token,
		"public_key": base64.StdEncoding.EncodeToString(pub),
		"hostname":   hostname,
		"version":    ver,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/connector/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return State{}, fmt.Errorf("enroll: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return State{}, fmt.Errorf("enroll: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return State{}, fmt.Errorf("enroll refused (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var answer struct {
		ConnectorID     string     `json:"connector_id"`
		ServerPublicKey string     `json:"server_public_key"`
		SocketURL       string     `json:"socket_url"`
		Engagement      Engagement `json:"engagement"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return State{}, fmt.Errorf("enroll: %w", err)
	}
	pin, err := base64.StdEncoding.DecodeString(answer.ServerPublicKey)
	if err != nil || len(pin) != ed25519.PublicKeySize || answer.ConnectorID == "" {
		return State{}, errors.New("enroll: HKr's answer has no usable identity")
	}

	state := State{answer.ConnectorID, pin, answer.SocketURL, answer.Engagement}
	if err := save(dir, state, priv); err != nil {
		return State{}, err
	}
	return state, nil
}

// secure refuses plain HTTP, except to this machine (development).
func secure(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && (u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())) {
		return nil
	}
	return fmt.Errorf("enroll over https only, not %q", raw)
}

func save(dir string, state State, key ed25519.PrivateKey) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := SaveState(dir, state); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, KeyFile), key.Seed(), 0o600)
}

// SaveState replaces the state on disk, all at once: a crash leaves the old
// state or the new one, never a torn file.
func SaveState(dir string, state State) error {
	raw, _ := json.MarshalIndent(state, "", "  ")
	tmp, err := os.CreateTemp(dir, StateFile+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, StateFile))
}

// Load reads what Enroll wrote.
func Load(dir string) (State, ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Join(dir, StateFile))
	if err != nil {
		return State{}, nil, fmt.Errorf("not enrolled: %w", err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, nil, err
	}
	seed, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil || len(seed) != ed25519.SeedSize {
		return State{}, nil, errors.New("the connector's key is missing or damaged; enroll again")
	}
	return state, ed25519.NewKeyFromSeed(seed), nil
}

// Nonce is 32 random bytes in lowercase hex.
func Nonce() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Transcript is everything both signatures cover: the identities, both
// nonces and both ephemeral X25519 keys, each as the exact text sent on the
// wire, so neither end ever re-encodes them.
type Transcript struct {
	ConnectorID string
	ClientNonce string // lowercase hex
	ServerNonce string // lowercase hex
	ClientEph   string // standard base64, padded
	ServerEph   string // standard base64, padded
}

// Message is what role ("server" or "client") signs.
func (t Transcript) Message(role string) []byte {
	return []byte(strings.Join([]string{version, role, t.ConnectorID, t.ClientNonce, t.ServerNonce, t.ClientEph, t.ServerEph}, "|"))
}

// VerifyServer checks HKr's challenge against the pinned key.
func VerifyServer(pin ed25519.PublicKey, t Transcript, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(pin) != ed25519.PublicKeySize || !ed25519.Verify(pin, t.Message("server"), sig) {
		return errors.New("HKr's signature does not match the pinned key; refusing to connect")
	}
	return nil
}

// SignClient answers HKr's challenge.
func SignClient(key ed25519.PrivateKey, t Transcript) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, t.Message("client")))
}

// NewEphemeral is a fresh X25519 key for one connection.
func NewEphemeral() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// EncodeEphemeral is how an ephemeral public key goes on the wire.
func EncodeEphemeral(k *ecdh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(k.Bytes())
}

// SessionKeys authenticate the frames after the handshake, one key per
// direction so a frame can never be reflected back to its sender.
type SessionKeys struct {
	ClientToServer []byte
	ServerToClient []byte
}

const keyInfo = "hkr-connector/v2 keys"

// Keys agrees on the session keys from own and the peer's ephemeral key in
// t. A low-order peer key, whose shared secret would be all zeros, is
// refused.
func (t Transcript) Keys(own *ecdh.PrivateKey, peerEph string) (SessionKeys, error) {
	raw, err := base64.StdEncoding.DecodeString(peerEph)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("handshake: ephemeral key: %w", err)
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("handshake: ephemeral key: %w", err)
	}
	secret, err := own.ECDH(peer)
	if err != nil {
		return SessionKeys{}, fmt.Errorf("handshake: key agreement: %w", err)
	}
	salt, err := t.salt()
	if err != nil {
		return SessionKeys{}, err
	}
	okm, err := hkdf.Key(sha256.New, secret, salt, keyInfo, 64)
	if err != nil {
		return SessionKeys{}, err
	}
	return SessionKeys{ClientToServer: okm[:32], ServerToClient: okm[32:]}, nil
}

// salt is the decoded nonce bytes, the client's then the server's.
func (t Transcript) salt() ([]byte, error) {
	client, err := hex.DecodeString(t.ClientNonce)
	if err != nil {
		return nil, fmt.Errorf("handshake: client nonce: %w", err)
	}
	server, err := hex.DecodeString(t.ServerNonce)
	if err != nil {
		return nil, fmt.Errorf("handshake: server nonce: %w", err)
	}
	return append(client, server...), nil
}
