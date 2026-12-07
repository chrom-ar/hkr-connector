package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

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
