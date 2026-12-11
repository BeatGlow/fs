package ftp

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"testing"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// replyTo answers cmd with reply and leaves other commands alone.
func replyTo(cmd, reply string) func(string, string) *ftptest.Fault {
	return func(c, _ string) *ftptest.Fault {
		if c == cmd {
			return &ftptest.Fault{Reply: reply}
		}
		return nil
	}
}

// TestFeatureProbing: the fast commands are tried whether or not FEAT
// lists them, and a refusal is remembered across connections, so each is
// asked at most once.
func TestFeatureProbing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts ftptest.Options

		// at most this many of each command in the whole run
		maxCount map[string]int

		// at least one of each
		used []string

		// every TLS data connection resumed the control session
		resumed bool
	}{
		{name: "no FEAT, MLSD and MLST still used", opts: ftptest.Options{NoFEAT: true},
			used: []string{"MLSD", "MLST", "EPSV"}, maxCount: map[string]int{"LIST": 0}},
		{name: "MLSD and MLST refused", opts: ftptest.Options{NoMLSD: true},
			used: []string{"LIST"}, maxCount: map[string]int{"MLSD": 1, "MLST": 1}},
		{name: "SIZE refused", opts: ftptest.Options{NoMLSD: true, NoSIZE: true},
			maxCount: map[string]int{"MLSD": 1, "MLST": 1, "SIZE": 1}},
		{name: "EPSV refused", opts: ftptest.Options{NoEPSV: true},
			used: []string{"PASV"}, maxCount: map[string]int{"EPSV": 1}},
		{name: "unlisted MLST answers 550", opts: ftptest.Options{NoFEAT: true, Fault: replyTo("MLST", "550 Unknown command")},
			used: []string{"MLST", "MLSD"}},
		{name: "MLSD refused over TLS with session reuse", opts: ftptest.Options{NoMLSD: true, TLS: ftptest.TLSExplicit, RequireReuse: true},
			used: []string{"LIST"}, maxCount: map[string]int{"MLSD": 1}, resumed: true},
		{name: "unlisted MLSD answers 501", opts: ftptest.Options{NoFEAT: true, Fault: replyTo("MLSD", "501 What?")},
			used: []string{"MLSD", "LIST"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &tc.opts)
			// smallfile=1 keeps streams open, so the reads below need
			// several connections.
			f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", "smallfile=1&maxconns=3"), WithTLSConfig(tlsFor(srv)))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			for _, dir := range []string{".", "music", "music/sub", "many"} {
				if _, err := f.ReadDir(dir); err != nil {
					t.Fatalf("ReadDir(%q): %v", dir, err)
				}
			}
			var open []fs.File
			for _, name := range []string{"big.bin", "medium.bin", "hello.txt"} {
				h, err := f.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				open = append(open, h)
				if _, err := h.Read(make([]byte, 4)); err != nil && !errors.Is(err, io.EOF) {
					t.Fatalf("Read(%q): %v", name, err)
				}
			}
			for _, h := range open {
				_ = h.Close()
			}
			// A fresh FS view keeps no listing cache, so Stat asks.
			for _, name := range []string{"hello.txt", "music/a.flac", "music/sub/c.mp3", "music"} {
				sub, err := f.Sub(".")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := fs.Stat(sub, name); err != nil {
					t.Errorf("Stat(%q): %v", name, err)
				}
			}
			if _, err := fs.Stat(f, "nope"); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Stat(nope) = %v, want ErrNotExist", err)
			}
			if srv.Logins() < 2 {
				t.Errorf("%d logins; the test needs several connections", srv.Logins())
			}
			if total, resumed := srv.DataConns(); tc.resumed && (total == 0 || resumed != total) {
				t.Errorf("%d of %d TLS data connections resumed the session, want all", resumed, total)
			}
			for cmd, n := range tc.maxCount {
				if got := srv.Count(cmd); got > n {
					t.Errorf("%s sent %d times, want at most %d", cmd, got, n)
				}
			}
			for _, cmd := range tc.used {
				if srv.Count(cmd) == 0 {
					t.Errorf("%s never sent", cmd)
				}
			}
		})
	}
}
