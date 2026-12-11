package ftp

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// hangUpSizeAfterRetr drops the control connection when SIZE comes after a
// RETR, as a peer that cut the transfer and then the session.
func hangUpSizeAfterRetr() func(cmd, arg string) *ftptest.Fault {
	var retr atomic.Bool
	return func(cmd, _ string) *ftptest.Fault {
		switch cmd {
		case "RETR":
			retr.Store(true)
		case "SIZE":
			if retr.Load() {
				return &ftptest.Fault{Hangup: true}
			}
		}
		return nil
	}
}

// TestCutTransferNeedsSizeCheck: a transfer that ends short and is
// confirmed with 226 is an error when the size came from a LIST line, and
// also when SIZE, asked to settle an approximate size, fails because the
// connection is gone.
func TestCutTransferNeedsSizeCheck(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		srv  func() *ftptest.Options
	}{
		{name: "LIST size, SIZE says longer", srv: func() *ftptest.Options { return &ftptest.Options{ShortAfter: 60 << 10, NoMLSD: true} }},
		{name: "size fact, SIZE hangs up", srv: func() *ftptest.Options { return &ftptest.Options{ShortAfter: 60 << 10, Fault: hangUpSizeAfterRetr()} }},
		{name: "LIST size, SIZE hangs up", srv: func() *ftptest.Options {
			return &ftptest.Options{ShortAfter: 60 << 10, NoMLSD: true, Fault: hangUpSizeAfterRetr()}
		}},
	}
	reads := []struct {
		name string
		opts []fs.OpenOption
		read func(f *FS) error
	}{
		{name: "ReadFile", read: func(f *FS) error { _, err := f.ReadFile("f"); return err }},
		{name: "small file", read: func(f *FS) error { _, err := readAllFrom(f, "f"); return err }},
		{name: "stream Read", opts: []fs.OpenOption{WithReads(0, -1)}, read: func(f *FS) error {
			_, err := readAllFrom(f, "f")
			return err
		}},
	}
	for _, tc := range tests {
		for _, rd := range reads {
			t.Run(tc.name+"/"+rd.name, func(t *testing.T) {
				t.Parallel()
				srv := start(t, truncTree(), tc.srv())
				f := dialTo(t, srv, "/", rd.opts...)
				if err := rd.read(f); !errors.Is(err, ErrTruncated) {
					t.Errorf("error = %v, want ErrTruncated", err)
				}
			})
		}
	}
}

// TestWholeTransferNeedsNoSizeCheck: when the length matches the LIST size,
// SIZE is not asked, so a server that hangs up on SIZE changes nothing.
func TestWholeTransferNeedsNoSizeCheck(t *testing.T) {
	t.Parallel()
	srv := start(t, truncTree(), &ftptest.Options{NoMLSD: true, Fault: hangUpSizeAfterRetr()})
	f := dialTo(t, srv, "/")
	got, err := f.ReadFile("f")
	if err != nil || len(got) != truncSize {
		t.Fatalf("ReadFile = %d bytes, %v; want %d bytes", len(got), err, truncSize)
	}
}
