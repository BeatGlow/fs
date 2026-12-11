package ftp

import (
	"context"
	"crypto/tls"
	"fmt"
	gofs "io/fs"
	"math/rand/v2"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// content returns n deterministic pseudo-random bytes.
func content(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, seed)) //nolint:gosec // deterministic test data
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32()) //nolint:gosec // truncation intended
	}
	return b
}

var modTime = time.Date(2024, 3, 10, 12, 34, 56, 0, time.UTC)

// testTree is the tree most tests serve.
func testTree() fstest.MapFS {
	m := fstest.MapFS{
		"hello.txt":        {Data: []byte("hello, world\n"), Mode: 0o644, ModTime: modTime},
		"empty":            {Mode: 0o644, ModTime: modTime},
		"big.bin":          {Data: content(1, 3<<20+12345), Mode: 0o644, ModTime: modTime},
		"medium.bin":       {Data: content(2, 40_000), Mode: 0o644, ModTime: modTime},
		"music":            {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
		"music/a.flac":     {Data: []byte("aaaa"), Mode: 0o644, ModTime: modTime},
		"music/b c.flac":   {Data: []byte("bb"), Mode: 0o644, ModTime: modTime},
		"music/-la":        {Data: []byte("dash"), Mode: 0o644, ModTime: modTime},
		"music/sub":        {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
		"music/sub/c.mp3":  {Data: []byte("c"), Mode: 0o644, ModTime: modTime},
		"üñí-ñame.txt":     {Data: []byte("unicode"), Mode: 0o644, ModTime: modTime},
		"quote\"dir":       {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
		"quote\"dir/x.txt": {Data: []byte("x"), Mode: 0o644, ModTime: modTime},
	}
	for i := range 40 {
		m[fmt.Sprintf("many/f%03d", i)] = &fstest.MapFile{Data: []byte{byte(i)}, Mode: 0o644, ModTime: modTime}
	}
	return m
}

// start serves root.
func start(t testing.TB, root gofs.FS, o *ftptest.Options) *ftptest.Server {
	t.Helper()
	return ftptest.NewServer(t, root, o)
}

// urlFor returns the URL of srv with root path p and query q.
func urlFor(srv *ftptest.Server, scheme, p, q string) string {
	u := url.URL{Scheme: scheme, Host: srv.Addr, Path: p, RawQuery: q}
	return u.String()
}

// dialTo connects anonymously to srv and registers Close with t.Cleanup.
func dialTo(t testing.TB, srv *ftptest.Server, p string, opts ...fs.OpenOption) *FS {
	t.Helper()
	return dialURL(t, urlFor(srv, "ftp", p, ""), opts...)
}

func dialURL(t testing.TB, u string, opts ...fs.OpenOption) *FS {
	t.Helper()
	f, err := Dial(context.Background(), u, opts...)
	if err != nil {
		t.Fatalf("Dial(%q): %v", u, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// tlsFor returns a TLS configuration that trusts srv, or nil.
func tlsFor(srv *ftptest.Server) *tls.Config {
	if srv.RootCAs == nil {
		return nil
	}
	return &tls.Config{RootCAs: srv.RootCAs, MinVersion: tls.VersionTLS12}
}

func replyOf(code int, lines ...string) ctrl.Reply { return ctrl.Reply{Code: code, Lines: lines} }
