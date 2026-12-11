//go:build integration

package smb

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/BeatGlow/fs"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// These tests run against the Samba container of test/integration/samba-minproto
// (make smb-min-up, or make integration-smb-min for every window) and are
// skipped unless SMB_TEST_ADDR and SMB_TEST_MIN_DIALECT are set:
//
//	SMB_TEST_ADDR         host:port of smbd
//	SMB_TEST_MIN_DIALECT  the container's server min protocol as a dialect
//	SMB_TEST_MAX_DIALECT  its server max protocol as a dialect; default 3.1.1
//
// The server accepts the dialects from min to max. A client offer that has
// none of them must fail with STATUS_NOT_SUPPORTED, and any other offer must
// select the highest dialect in both.

// minDialect returns SMB_TEST_MIN_DIALECT, or skips the test.
func minDialect(t *testing.T) wire.Dialect {
	t.Helper()
	s := os.Getenv("SMB_TEST_MIN_DIALECT")
	if s == "" {
		t.Skip("SMB_TEST_MIN_DIALECT is not set")
	}
	for _, d := range session.AllDialects {
		if d.String() == s {
			return d
		}
	}
	t.Fatalf("SMB_TEST_MIN_DIALECT %q is not a dialect", s)
	return 0
}

// selectedDialect returns the dialect a server that accepts min through max
// picks from offer: the highest one in the window. ok is false when none of
// the offered dialects is in it.
func selectedDialect(offer []wire.Dialect, lo, hi wire.Dialect) (d wire.Dialect, ok bool) {
	for _, o := range offer {
		if o >= lo && o <= hi && o > d {
			d, ok = o, true
		}
	}
	return d, ok
}

// minOffers are the client offers of the matrix. dialects is what the
// client sends; options is how the caller asks for it ("all" and the
// default are not a list of versions).
var minOffers = []struct {
	name     string
	dialects []wire.Dialect
	options  []fs.OpenOption
}{
	{"default", defaultDialects, nil},
	{"all", session.AllDialects, []fs.OpenOption{WithDialects("all")}},
	{"2.0.2", []wire.Dialect{wire.Dialect202}, []fs.OpenOption{WithDialects("2.0.2")}},
	{"2.1", []wire.Dialect{wire.Dialect210}, []fs.OpenOption{WithDialects("2.1")}},
	{"3.0", []wire.Dialect{wire.Dialect300}, []fs.OpenOption{WithDialects("3.0")}},
	{"3.0.2", []wire.Dialect{wire.Dialect302}, []fs.OpenOption{WithDialects("3.0.2")}},
	{"3.1.1", []wire.Dialect{wire.Dialect311}, []fs.OpenOption{WithDialects("3.1.1")}},
	{"2.1 and 3.0", []wire.Dialect{wire.Dialect210, wire.Dialect300}, []fs.OpenOption{WithDialects("2.1", "3.0")}},
}

// refusedNegotiate reports whether err is the server's answer to a NEGOTIATE
// with no dialect in common: STATUS_NOT_SUPPORTED (MS-SMB2 3.3.5.4).
func refusedNegotiate(err error) bool {
	var se *session.StatusError
	return errors.As(err, &se) && se.Command == wire.CmdNegotiate && se.Status == wire.StatusNotSupported
}

// dialRefused reports whether err is how [Dial] returns a refused NEGOTIATE:
// an [*Error] for the command that matches [errors.ErrUnsupported].
func dialRefused(err error) bool {
	var se *Error
	return errors.As(err, &se) && se.Op == wire.CmdNegotiate.String() &&
		se.Status == uint32(wire.StatusNotSupported) && errors.Is(err, errors.ErrUnsupported)
}

// TestIntegrationMinProtocolNegotiate sends each offer to a server with a
// raised min protocol: it selects the highest dialect of the window, and an
// offer outside it is refused, never left hanging.
func TestIntegrationMinProtocolNegotiate(t *testing.T) {
	t.Parallel()
	addr, lo, hi := testAddr(t), minDialect(t), maxDialect(t)
	for _, tt := range minOffers {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			want, ok := selectedDialect(tt.dialects, lo, hi)
			n, err := probe(ctx, addr, "localhost", tt.dialects)
			if !ok {
				if n != nil || !refusedNegotiate(err) {
					t.Fatalf("offer %v to a server of %v..%v = %v, %v; want STATUS_NOT_SUPPORTED", tt.dialects, lo, hi, n, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("offer %v to a server of %v..%v: %v", tt.dialects, lo, hi, err)
			}
			if n.Dialect != want {
				t.Errorf("dialect %v, want %v", n.Dialect, want)
			}
		})
	}
}

// TestIntegrationMinProtocolDial is the same through [Dial]: a client
// offer in the server's window opens the share and lists it on the expected
// dialect, any other fails with the refused NEGOTIATE inside the time limit.
func TestIntegrationMinProtocolDial(t *testing.T) {
	t.Parallel()
	addr, lo, hi := testAddr(t), minDialect(t), maxDialect(t)
	for _, tt := range minOffers {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			want, ok := selectedDialect(tt.dialects, lo, hi)
			f, err := Dial(ctx, "smb://"+addr+"/public?unsigned=true", tt.options...)
			if err == nil {
				defer func() { _ = f.Close() }()
			}
			if !ok {
				if err == nil || !dialRefused(err) {
					t.Fatalf("Dial with offer %v to a server of %v..%v = %v; want STATUS_NOT_SUPPORTED", tt.dialects, lo, hi, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Dial with offer %v to a server of %v..%v: %v", tt.dialects, lo, hi, err)
			}
			if got := f.c.cur.conn.Negotiated().Dialect; got != want {
				t.Errorf("dialect %v, want %v", got, want)
			}
			if _, err := f.ReadDirContext(ctx, "."); err != nil {
				t.Errorf("ReadDir: %v", err)
			}
		})
	}
}
