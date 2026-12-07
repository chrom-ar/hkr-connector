package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
