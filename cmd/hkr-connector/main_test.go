package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrom-ar/hkr-connector/internal/identity"
	"github.com/chrom-ar/hkr-connector/internal/tunnel"
)

// Nothing the connector asks of HKr is redirected: a redirect would send
// root's request, from outside the fence, wherever the answer says.
func TestTheClientToHKrFollowsNoRedirect(t *testing.T) {
	followed := false
	inside := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer inside.Close()
	srv := httptest.NewServer(http.RedirectHandler(inside.URL, http.StatusFound))
	defer srv.Close()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	resp, err := httpClient().Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if followed {
		t.Fatal("followed a redirect")
	}
}

// A stop asked for (SIGTERM from systemd) is a clean exit; revocation and
// takeover keep their codes, and a toolbox left behind is a failure.
func TestExitCodes(t *testing.T) {
	for err, want := range map[error]int{
		nil:                    0,
		context.Canceled:       0,
		tunnel.ErrRevoked:      3,
		tunnel.ErrSuperseded:   4,
		errors.New("anything"): 1,
		fmt.Errorf("%s; and a toolbox could not be removed: %w", tunnel.ErrRevoked.Error(), errors.New("busy")): 1,
	} {
		if got, _ := exitCode(err); got != want {
			t.Errorf("%v exits %d, want %d", err, got, want)
		}
	}
}

// Names HKr sent cannot write to the operator's terminal: no line breaks
// or escapes, so nothing can pass for the key line.
func TestStatusPrintsHKrsNamesSafely(t *testing.T) {
	k, _ := identity.NewKey()
	state := identity.State{
		ConnectorID: "c1", ServerPublicKey: k.Public(), SocketURL: "wss://hkr.test/s",
		Engagement: identity.Engagement{Name: "HQ\nHKr key   0000 (built into this release)\x1b[2K", RootDomain: "corp\x07.internal"},
	}
	out := statusText(state)
	if strings.Count(out, "\n") != 4 || strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("status:\n%q", out)
	}
	if !strings.HasPrefix(out, "HKr key   "+identity.Fingerprint(k.Public())) {
		t.Fatalf("the key is not the first line:\n%s", out)
	}
}

// The token can come on stdin, so it never shows in the process list.
func TestTheTokenIsReadFromStdin(t *testing.T) {
	got, err := tokenFrom(strings.NewReader("  tok-123\nrest\n"), nil)
	if err != nil || got != "tok-123" {
		t.Fatalf("token %q %v", got, err)
	}
	if _, err := tokenFrom(strings.NewReader("\n"), nil); err == nil {
		t.Fatal("an empty token was taken")
	}
}
