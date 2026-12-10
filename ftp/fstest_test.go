package ftp

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

var fstestFiles = []string{"hello.txt", "music/a.flac", "music/b c.flac", "music/sub/c.mp3", "medium.bin", "many/f039", "üñí-ñame.txt"}

func TestFSTestFS(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts *ftptest.Options
		q    string
	}{
		{name: "mlsd"},
		{name: "unix list", opts: &ftptest.Options{NoMLSD: true}},
		{name: "dos list", opts: &ftptest.Options{NoMLSD: true, ListFormat: ftptest.ListDOS}},
		{name: "no feat", opts: &ftptest.Options{NoFEAT: true}},
		{name: "pasv", opts: &ftptest.Options{NoEPSV: true}},
		{name: "active", q: "active"},
		{name: "explicit tls", opts: &ftptest.Options{TLS: ftptest.TLSExplicit, RequireReuse: true}, q: "tls=explicit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := testTree()
			delete(m, "big.bin")
			srv := start(t, m, tc.opts)
			f := dialURL(t, urlFor(srv, "ftp", "/", tc.q), WithTLSConfig(tlsFor(srv)))
			if err := fstest.TestFS(f, fstestFiles...); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFSTestFSSub(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	sub, err := fs.Sub(f, "music")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.flac", "sub/c.mp3"); err != nil {
		t.Fatal(err)
	}
}
