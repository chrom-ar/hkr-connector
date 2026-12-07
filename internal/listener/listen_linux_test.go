//go:build linux

package listener

import (
	"net"
	"testing"
)

// anyAddress is where another local process would take the port.
var anyAddress = "0.0.0.0:8787"

func listenAs(t *testing.T, addr string) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(t.Context(), "tcp", addr)
}

// The connector holds the port from its start, before the link address
// exists, so no other process on the host can take it first.
func TestThePortIsHeldBeforeTheLinkExists(t *testing.T) {
	l, err := Listen(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, addr := range []string{anyAddress, Addr} {
		if other, err := listenAs(t, addr); err == nil {
			other.Close()
			t.Fatalf("another process could listen on %s", addr)
		}
	}
}

func TestListenFailsWhenThePortIsTaken(t *testing.T) {
	other, err := listenAs(t, anyAddress)
	if err != nil {
		t.Skip("port 8787 is busy here")
	}
	defer other.Close()
	if l, err := Listen(t.Context()); err == nil {
		l.Close()
		t.Fatal("listened although another process holds the port")
	}
}
