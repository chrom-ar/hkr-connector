// Package identity is who a connector is: the Ed25519 key it generated at
// enrollment, the id HKr gave it, and HKr's own public key, pinned then and
// checked on every connection. Neither side's signature can stand in for
// the other's: each signs its role into the message.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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

const (
	KeyFile   = "key"
	StateFile = "connector.json"
	version   = "hkr-connector/v1"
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
func Enroll(baseURL, token, hostname, ver, dir string, client *http.Client) (State, error) {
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
	resp, err := client.Post(strings.TrimRight(baseURL, "/")+"/api/connector/v1/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return State{}, fmt.Errorf("enroll: %w", err)
	}
	defer resp.Body.Close()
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
	raw, _ := json.MarshalIndent(state, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, StateFile), raw, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, KeyFile), key.Seed(), 0o600)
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

func message(role, connectorID, clientNonce, serverNonce string) []byte {
	return []byte(strings.Join([]string{version, role, connectorID, clientNonce, serverNonce}, "|"))
}

// VerifyServer checks HKr's challenge against the pinned key.
func VerifyServer(pin ed25519.PublicKey, connectorID, clientNonce, serverNonce, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(pin) != ed25519.PublicKeySize ||
		!ed25519.Verify(pin, message("server", connectorID, clientNonce, serverNonce), sig) {
		return errors.New("HKr's signature does not match the pinned key; refusing to connect")
	}
	return nil
}

// SignClient answers HKr's challenge.
func SignClient(key ed25519.PrivateKey, connectorID, clientNonce, serverNonce string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, message("client", connectorID, clientNonce, serverNonce)))
}
