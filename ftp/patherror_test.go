package ftp

import (
	"context"
	"errors"
	"fmt"
	gofs "io/fs"
	"net"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
	"github.com/BeatGlow/fs/internal/memnet"
)

// TestPathErrorWrapped: an error that merely contains a *PathError, as the
// I/O errors of a custom dialer's connection do, still comes out as a
// *PathError with the ftp operation and name.
func TestPathErrorWrapped(t *testing.T) {
	t.Parallel()
	inner := &gofs.PathError{Op: "read", Path: "pipe", Err: errors.New("boom")}
	own := &gofs.PathError{Op: "stat", Path: "x", Err: errors.New("kept")}
	tests := []struct {
		name     string
		err      error
		wantOp   string
		wantPath string
		wantIs   error
	}{
		{name: "wrapped PathError", err: fmt.Errorf("%w: %w", ctrl.ErrBroken, inner), wantOp: "open", wantPath: "f", wantIs: ctrl.ErrBroken},
		{name: "joined PathError", err: errors.Join(errors.New("a"), inner), wantOp: "open", wantPath: "f", wantIs: inner},
		{name: "own PathError is final", err: own, wantOp: "stat", wantPath: "x", wantIs: own},
		{name: "plain error", err: errors.New("x"), wantOp: "open", wantPath: "f"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &core{}
			got := c.pathError("open", "f", tc.err)
			pe, ok := got.(*gofs.PathError) //nolint:errorlint // the type is the point
			if !ok {
				t.Fatalf("pathError = %T, want *fs.PathError", got)
			}
			if pe.Op != tc.wantOp || pe.Path != tc.wantPath {
				t.Errorf("Op, Path = %q, %q; want %q, %q", pe.Op, pe.Path, tc.wantOp, tc.wantPath)
			}
			if tc.wantIs != nil && !errors.Is(got, tc.wantIs) {
				t.Errorf("error %v does not match %v", got, tc.wantIs)
			}
		})
	}
}

// pathConn maps the errors of Read to *fs.PathError, as a connection over
// an os.File or a pipe would report them.
type pathConn struct{ net.Conn }

func (c pathConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && n == 0 {
		err = &gofs.PathError{Op: "read", Path: "pipe", Err: err}
	}
	return n, err
}

// TestDialWrappedPathError: a server that never answers the root stat, seen
// through a dialer whose read errors are *fs.PathError, makes Dial fail
// with an error instead of panicking.
func TestDialWrappedPathError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := fstest.MapFS{"d/f": {Data: []byte("x"), Mode: 0o644, ModTime: modTime}}
		n := &memnet.Network{}
		srv := start(t, m, &ftptest.Options{
			Net: n,
			Fault: func(cmd, _ string) *ftptest.Fault {
				switch cmd {
				case "MLST", "STAT", "CWD", "SIZE", "LIST", "PWD":
					return &ftptest.Fault{} // never answers
				}
				return nil
			},
		})
		dial := WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := n.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return pathConn{c}, nil
		})
		f, err := Dial(context.Background(), urlFor(srv, "ftp", "/d", ""), dial,
			WithTimeouts(0, 500*time.Millisecond, time.Second, -1))
		if err == nil {
			_ = f.Close()
			t.Fatal("Dial succeeded against a server that never answers")
		}
	})
}
