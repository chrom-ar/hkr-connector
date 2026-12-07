// Package identity is who a connector is: the keys it generated at
// enrollment, the id HKr gave it, and HKr's own public key, pinned then and
// checked on every connection. Neither side's signature can stand in for
// the other's: each signs its role into the message. The handshake also
// agrees on per-connection keys that authenticate every later frame.
package identity

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"unicode"
)

// The files Enroll writes in the state directory.
const (
	KeyFile   = "key"
	StateFile = "connector.json"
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
	ServerPublicKey PublicKey  `json:"server_public_key"`
	SocketURL       string     `json:"socket_url"`
	Engagement      Engagement `json:"engagement"`
	// HKrKeyNamed is the operator having named the pinned key at
	// enrollment, rather than the release trusting it.
	HKrKeyNamed bool `json:"hkr_key_named,omitempty"`
}

// Request is what enrolling takes.
type Request struct {
	URL      string // HKr's address
	Token    string // the one-time token HKr showed
	Hostname string
	Version  string
	Trust    Trust
}

// Enroll trades a one-time token for an identity and writes it to dir. It
// pins HKr's key only if the request trusts it.
func Enroll(ctx context.Context, r Request, dir string, client *http.Client) (State, error) {
	if err := secure(r.URL); err != nil {
		return State{}, err
	}
	key, err := NewKey()
	if err != nil {
		return State{}, err
	}
	body, _ := json.Marshal(map[string]string{
		"token":      r.Token,
		"public_key": key.Public().String(),
		"hostname":   r.Hostname,
		"version":    r.Version,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(r.URL, "/")+"/api/connector/v1/enroll", bytes.NewReader(body))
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
		return State{}, fmt.Errorf("enroll refused (%d): %s", resp.StatusCode, printable(raw, 300))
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
	if err != nil || len(pin) != publicKeySize || answer.ConnectorID == "" {
		return State{}, errors.New("enroll: HKr's answer has no usable identity")
	}

	named, err := r.Trust.accepts(pin)
	if err != nil {
		return State{}, err
	}
	state := State{ConnectorID: answer.ConnectorID, ServerPublicKey: pin, SocketURL: answer.SocketURL, Engagement: answer.Engagement, HKrKeyNamed: named}
	if err := save(dir, state, key); err != nil {
		return State{}, err
	}
	return state, nil
}

// printable is what an unauthenticated answer may show on root's terminal:
// no control characters, at most max bytes.
func printable(raw []byte, max int) string {
	s := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsPrint(r):
			return r
		}
		return -1
	}, string(raw))
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "") + "…"
	}
	return s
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

func save(dir string, state State, key Key) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := SaveState(dir, state); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, KeyFile), key.Seeds(), 0o600)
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
func Load(dir string) (State, Key, error) {
	raw, err := os.ReadFile(filepath.Join(dir, StateFile))
	if err != nil {
		return State{}, Key{}, fmt.Errorf("not enrolled: %w", err)
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return State{}, Key{}, err
	}
	if len(state.ServerPublicKey) != publicKeySize {
		return State{}, Key{}, errors.New("enrolled by an older connector, whose keys HKr no longer accepts; enroll again")
	}
	seeds, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return State{}, Key{}, errors.New("the connector's key is missing; enroll again")
	}
	key, err := KeyFromSeeds(seeds)
	if err != nil {
		return State{}, Key{}, errors.New("the connector's key is damaged; enroll again")
	}
	return state, key, nil
}
