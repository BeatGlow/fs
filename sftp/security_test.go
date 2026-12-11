package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	gofs "io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// TestURLCannotWeakenHostKey checks that no query parameter picks the
// known_hosts file or accepts unknown keys: the seeded file holds another key
// than the server's, and the dial must fail without touching the disk.
func TestURLCannotWeakenHostKey(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	other, _ := newKey(t)
	seeded := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(seeded, []byte(knownLine(srv, other.PublicKey())), 0o600); err != nil {
		t.Fatal(err)
	}
	newDir := filepath.Join(t.TempDir(), "created")
	tests := []struct {
		name  string
		query string
		opts  []fs.OpenOption
		want  string // error text; empty means ErrHostKey
	}{
		{"knownhosts", "?knownhosts=/dev/null&hostkey=accept-new", nil, "knownhosts"},
		{"knownhosts alone", "?knownhosts=" + url.QueryEscape(filepath.Join(newDir, "kh")), nil, "knownhosts"},
		{"keyfile", "?keyfile=" + url.QueryEscape(seeded), nil, "keyfile"},
		{"accept-new", "?hostkey=accept-new", []fs.OpenOption{WithKnownHosts(seeded)}, "cannot be set from the URL"},
		{"strict", "?hostkey=strict", []fs.OpenOption{WithKnownHosts(seeded)}, ""},
		{"default", "", []fs.OpenOption{WithKnownHosts(seeded)}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := append([]fs.OpenOption{WithAgent(AgentOff)}, tt.opts...)
			f, err := Dial(context.Background(), urlFor(srv, "/")+tt.query, opts...)
			if err == nil {
				_ = f.Close()
				t.Fatal("Dial succeeded")
			}
			if tt.want == "" {
				if !errors.Is(err, ErrHostKey) {
					t.Fatalf("err = %v, want ErrHostKey", err)
				}
				return
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
	if _, err := os.Stat(newDir); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("a directory was created: %v", err)
	}
}

func TestMaxEntries(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil) // "many" holds 40 entries
	tests := []struct {
		name string
		max  int
		want bool // the listing fails
	}{
		{"exactly the limit", 40, false},
		{"one over", 39, true},
		{"default", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := dialTo(t, srv, "/", WithMaxEntries(tt.max))
			ents, err := f.ReadDir("many")
			if tt.want {
				if !errors.Is(err, ErrTooManyEntries) || !errors.Is(err, gofs.ErrInvalid) {
					t.Fatalf("err = %v, want ErrTooManyEntries", err)
				}
				return
			}
			if err != nil || len(ents) != 40 {
				t.Fatalf("ReadDir = %d entries, %v", len(ents), err)
			}
		})
	}
}

func TestMaxEntriesOption(t *testing.T) {
	t.Parallel()
	o := Options{User: "u", MaxEntries: -1}
	if _, err := o.resolved(); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("negative: err = %v", err)
	}
	o.MaxEntries = 0
	if r, err := o.resolved(); err != nil || r.MaxEntries != DefaultMaxEntries {
		t.Fatalf("default: %d, %v", r.MaxEntries, err)
	}
	if got := apply(WithMaxEntries(5), WithMaxEntries(0)).MaxEntries; got != 5 {
		t.Fatalf("zero changed the field: %d", got)
	}
	if got := o.sessionConfig("h:22", "h"); got.Client.MaxDirEntries != 0 {
		t.Fatalf("unresolved options leaked a limit: %d", got.Client.MaxDirEntries)
	}
	o.MaxEntries = 7
	if got := o.sessionConfig("h:22", "h"); got.Client.MaxDirEntries != 7 {
		t.Fatalf("MaxDirEntries = %d, want 7", got.Client.MaxDirEntries)
	}
}

// underFS reports every regular file as zero bytes long in STAT, LSTAT and
// OPEN replies, like a server that lies about the size, while serving the
// real content.
type underFS struct{ gofs.FS }

func (u underFS) Stat(name string) (gofs.FileInfo, error) {
	fi, err := gofs.Stat(u.FS, name)
	if err != nil || fi.IsDir() {
		return fi, err
	}
	return underInfo{fi}, nil
}

type underInfo struct{ gofs.FileInfo }

func (underInfo) Size() int64 { return 0 }

func TestReadFileUnderReportedSize(t *testing.T) {
	t.Parallel()
	const limit = 50
	tests := []struct {
		name string
		size int
		want bool // fails with ErrFileTooLarge
	}{
		{"below the limit", limit - 1, false},
		{"at the limit", limit, false},
		{"one over", limit + 1, true},
		{"far over", 5000, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := bytes.Repeat([]byte{7}, tt.size)
			srv := start(t, underFS{fstest.MapFS{"x": {Data: data, Mode: 0o644}}}, nil)
			f := dialTo(t, srv, "/", WithMaxReadFile(limit))
			got, err := f.ReadFile("x")
			if tt.want {
				if !errors.Is(err, fs.ErrFileTooLarge) || len(got) != 0 {
					t.Fatalf("ReadFile = %d bytes, %v; want ErrFileTooLarge", len(got), err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("ReadFile = %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestReopenAfterLinkSwap(t *testing.T) {
	t.Parallel()
	same := func(data string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(data), Mode: 0o644, ModTime: modTime}
	}
	dir := &fstest.MapFile{Mode: gofs.ModeDir | 0o755, ModTime: modTime}
	inside := fstest.MapFS{
		"jail":           dir,
		"jail/sub":       dir,
		"jail/sub/a.txt": same("inside-data"),
		"outside":        dir,
		"outside/a.txt":  same("OUTSIDE-DATA"),
	}
	swapped := fstest.MapFS{
		"jail":          dir,
		"jail/sub":      {Data: []byte("/outside"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"outside":       dir,
		"outside/a.txt": same("OUTSIDE-DATA"),
	}

	sw := newSwapFS(inside)
	srv := start(t, sw, nil)
	f := dialTo(t, srv, "/jail")
	file, err := f.Open("sub/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	buf := make([]byte, 6)
	if _, err := file.(io.ReaderAt).ReadAt(buf, 0); err != nil || string(buf) != "inside" {
		t.Fatalf("first read = %q, %v", buf, err)
	}
	sw.set(swapped)
	srv.DropConnections()
	n, err := file.(io.ReaderAt).ReadAt(buf, 0)
	if !errors.Is(err, ErrChanged) || !errors.Is(err, fs.ErrChanged) {
		t.Fatalf("ReadAt after swap = %d, %v; want ErrChanged", n, err)
	}
	if bytes.Contains(buf, []byte("OUTSIDE")) {
		t.Fatalf("read data from outside the root: %q", buf)
	}
}

func TestReopenChecksRealPath(t *testing.T) {
	t.Parallel()
	// The link stays inside the root but now points at another file of the
	// same size and time.
	same := func(data string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(data), Mode: 0o644, ModTime: modTime}
	}
	link := func(to string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(to), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime}
	}
	sw := newSwapFS(fstest.MapFS{"cur": link("a"), "a": same("aaaa"), "b": same("bbbb")})
	srv := start(t, sw, nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("cur")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	sw.set(fstest.MapFS{"cur": link("b"), "a": same("aaaa"), "b": same("bbbb")})
	srv.DropConnections()
	buf := make([]byte, 4)
	if _, err := file.(io.ReaderAt).ReadAt(buf, 0); !errors.Is(err, ErrChanged) {
		t.Fatalf("ReadAt = %q, %v; want ErrChanged", buf, err)
	}
}

func TestValidRoot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		root string
		ok   bool
	}{
		{"/", true},
		{"/music", true},
		{"/a/b", true},
		{"", false},
		{"music", false},
		{".", false},
		{"/a/../b", false},
		{"/a/", false},
		{"//a", false},
		{"/a/./b", false},
	}
	for _, tt := range tests {
		if got := validRoot(tt.root); got != tt.ok {
			t.Errorf("validRoot(%q) = %v, want %v", tt.root, got, tt.ok)
		}
	}
}

// relativeRootRW rewrites the one-entry NAME reply of REALPATH so the server
// answers with a relative path.
type relativeRootRW struct{ io.ReadWriteCloser }

func (r relativeRootRW) Write(p []byte) (int, error) {
	const typeName = 104
	if len(p) >= 13 && p[4] == typeName && binary.BigEndian.Uint32(p[9:13]) == 1 {
		name := []byte("relative/root")
		var b []byte
		b = append(b, typeName)
		b = append(b, p[5:9]...) // request id
		b = binary.BigEndian.AppendUint32(b, 1)
		for range 2 { // filename and longname
			b = binary.BigEndian.AppendUint32(b, uint32(len(name))) //nolint:gosec // short test string
			b = append(b, name...)
		}
		b = binary.BigEndian.AppendUint32(b, 0)                   // no attributes
		out := binary.BigEndian.AppendUint32(nil, uint32(len(b))) //nolint:gosec // short test frame
		if _, err := r.ReadWriteCloser.Write(append(out, b...)); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return r.ReadWriteCloser.Write(p)
}

// startRelativeRootServer serves SFTP over SSH without authentication, with
// REALPATH answering a relative path.
func startRelativeRootServer(t *testing.T) string {
	t.Helper()
	signer, _ := newKey(t)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	backend := sftptest.NewBackend(testTree(), nil)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range creqs {
							_ = r.Reply(r.Type == "subsystem", nil)
							if r.Type == "subsystem" {
								go func() { _ = backend.Serve(relativeRootRW{ch}) }()
							}
						}
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDialRejectsRelativeRoot(t *testing.T) {
	t.Parallel()
	addr := startRelativeRootServer(t)
	_, err := Dial(context.Background(), "sftp://user:pass@"+addr+"/", WithInsecureHostKey(), WithAgent(AgentOff))
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol", err)
	}
}

func TestReopenChecksFileType(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		mode gofs.FileMode
	}{
		{"fifo", gofs.ModeNamedPipe | 0o644},
		{"directory", gofs.ModeDir | 0o755},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			sw := newSwapFS(fstest.MapFS{"x": {Data: []byte("data"), Mode: 0o644, ModTime: modTime}})
			srv := start(t, sw, nil)
			f := dialTo(t, srv, "/")
			file, err := f.Open("x")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			sw.set(fstest.MapFS{"x": {Mode: tt.mode, ModTime: modTime}})
			srv.DropConnections()
			opens := srv.Stats().Requests[wire.TypeOpen]
			buf := make([]byte, 4)
			if _, err := file.(io.ReaderAt).ReadAt(buf, 0); !errors.Is(err, ErrChanged) {
				t.Fatalf("ReadAt = %v, want ErrChanged", err)
			}
			if got := srv.Stats().Requests[wire.TypeOpen]; got != opens {
				t.Fatalf("OPEN sent after the type changed: %d -> %d", opens, got)
			}
		})
	}
}

func TestReadDirChecksPath(t *testing.T) {
	t.Parallel()
	dir := &fstest.MapFile{Mode: gofs.ModeDir | 0o755, ModTime: modTime}
	file := &fstest.MapFile{Data: []byte("x"), Mode: 0o644, ModTime: modTime}
	sw := newSwapFS(fstest.MapFS{"jail": dir, "jail/p": dir, "jail/p/d": dir, "jail/p/d/f": file, "outside": dir, "outside/d": dir, "outside/d/secret": file})
	srv := start(t, sw, nil)
	f := dialTo(t, srv, "/jail")
	d, err := f.Open("p/d")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	sw.set(fstest.MapFS{
		"jail":    dir,
		"jail/p":  {Data: []byte("/outside"), Mode: gofs.ModeSymlink | 0o777, ModTime: modTime},
		"outside": dir, "outside/d": dir, "outside/d/secret": file,
	})
	before := srv.Stats().Requests[wire.TypeOpenDir]
	ents, err := d.(gofs.ReadDirFile).ReadDir(-1)
	if !errors.Is(err, ErrChanged) || len(ents) != 0 {
		t.Fatalf("ReadDir = %d entries, %v; want ErrChanged", len(ents), err)
	}
	if got := srv.Stats().Requests[wire.TypeOpenDir]; got != before {
		t.Fatalf("OPENDIR sent after the swap: %d -> %d", before, got)
	}
}
