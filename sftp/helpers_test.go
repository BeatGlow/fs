package sftp

import (
	"context"
	"fmt"
	gofs "io/fs"
	"math/rand/v2"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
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

var modTime = time.Unix(1_700_000_000, 0)

// testTree is the tree most tests serve. The server's root is the MapFS
// root; "jail" is a directory inside it whose links try to escape.
func testTree() fstest.MapFS {
	m := fstest.MapFS{
		"hello.txt":       {Data: []byte("hello, world\n"), Mode: 0o644, ModTime: modTime},
		"empty":           {Mode: 0o600, ModTime: modTime},
		"big.bin":         {Data: content(1, 1<<20+12345), Mode: 0o644, ModTime: modTime},
		"music":           {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
		"music/a.flac":    {Data: []byte("aaaa"), Mode: 0o644, ModTime: modTime},
		"music/b.flac":    {Data: []byte("bb"), Mode: 0o644, ModTime: modTime},
		"music/sub":       {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
		"music/sub/c.mp3": {Data: []byte("c"), Mode: 0o644, ModTime: modTime},
		"üñí-ñame.txt":    {Data: []byte("unicode"), Mode: 0o644, ModTime: modTime},
		"link":            {Data: []byte("hello.txt"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"dirlink":         {Data: []byte("music"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"secret.txt":      {Data: []byte("outside the jail"), Mode: 0o644, ModTime: modTime},
		"jail":            {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
		"jail/in.txt":     {Data: []byte("inside"), Mode: 0o644, ModTime: modTime},
		"jail/up":         {Data: []byte("../secret.txt"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/abs":        {Data: []byte("/secret.txt"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/absin":      {Data: []byte("/jail/in.txt"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/relin":      {Data: []byte("in.txt"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/dotdot":     {Data: []byte("sub/../../secret.txt"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/loop1":      {Data: []byte("loop2"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/loop2":      {Data: []byte("loop1"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"jail/sub":        {Mode: gofs.ModeDir | 0o755, ModTime: modTime},
	}
	for i := range 40 {
		m[fmt.Sprintf("many/f%03d", i)] = &fstest.MapFile{Data: []byte{byte(i)}, Mode: 0o644, ModTime: modTime}
	}
	return m
}

// start serves root and returns the server.
func start(t testing.TB, root gofs.FS, so *sftptest.Options) *sftptest.Server {
	t.Helper()
	return sftptest.NewServer(t, root, so)
}

// urlFor returns the sftp URL of srv with the default credentials and root
// path p.
func urlFor(srv *sftptest.Server, p string) string {
	u := url.URL{Scheme: "sftp", User: url.UserPassword(sftptest.DefaultUser, sftptest.DefaultPassword), Host: srv.Addr(), Path: p}
	return u.String()
}

// dialTo connects to srv with the insecure host key policy and no agent,
// which most tests do not care about, and registers Close with t.Cleanup.
func dialTo(t testing.TB, srv *sftptest.Server, p string, opts ...fs.OpenOption) *FS {
	t.Helper()
	all := append([]fs.OpenOption{WithInsecureHostKey(), WithAgent(AgentOff)}, opts...)
	f, err := Dial(context.Background(), urlFor(srv, p), all...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// fsTestTree is testTree without the big file and the symbolic links that
// loop or escape, which fstest.TestFS cannot open.
func fsTestTree() fstest.MapFS {
	m := testTree()
	delete(m, "big.bin")
	for _, n := range []string{"jail/loop1", "jail/loop2", "jail/up", "jail/abs", "jail/dotdot"} {
		delete(m, n)
	}
	m["medium.bin"] = &fstest.MapFile{Data: content(2, 40_000), Mode: 0o644, ModTime: modTime}
	return m
}
