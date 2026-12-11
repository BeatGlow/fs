package smb

import (
	"context"
	gofs "io/fs"
	"net"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

// The helpers here are the in-memory twins of dialOpts, authServer and
// dialHost. Their server has no socket and the client reaches it through
// WithDialer, so a test can run inside a testing/synctest bubble: time is
// fake there, and a timeout test neither waits nor depends on how busy the
// machine is. Call them from inside the bubble, so the server's goroutines
// belong to it.

// pipeDialer is the signature of Options.Dialer.
type pipeDialer = func(ctx context.Context, network, addr string) (net.Conn, error)

// dialPipe is dialOpts over a pipe.
func dialPipe(t *testing.T, sopts smbtest.Options, tree gofs.FS, query string, opts ...fs.OpenOption) (*FS, *smbtest.Server) {
	t.Helper()
	sopts.Shares = map[string]gofs.FS{"share": tree}
	if sopts.Credits == 0 {
		sopts.Credits = 64
	}
	srv, dial := newPipeServer(t, sopts)
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share"+query, append(opts, WithDialer(dial), WithAllowUnsigned())...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

// newPipeServer starts a pipe server that is closed when the test ends.
func newPipeServer(t *testing.T, sopts smbtest.Options) (*smbtest.Server, pipeDialer) {
	t.Helper()
	srv, dial, err := smbtest.NewPipeServer(sopts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, dial
}

// authPipeServer is authServer over a pipe.
func authPipeServer(t *testing.T, mod func(*smbtest.Options)) (*smbtest.Server, pipeDialer) {
	t.Helper()
	return newPipeServer(t, authOptions(mod))
}

// dialHostPipe is dialHost over a pipe.
func dialHostPipe(t *testing.T, srv *smbtest.Server, dial pipeDialer, query string, opts ...fs.OpenOption) *FS {
	t.Helper()
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/"+query, append(opts, WithDialer(dial), WithAllowUnsigned())...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}
