package sftp

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"math"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

func TestType(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	if f.Type() != "sftp" {
		t.Fatalf("Type = %q", f.Type())
	}
}

func TestStat(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	tests := []struct {
		name string
		want string // base name
		size int64
		dir  bool
		err  error
	}{
		{name: ".", want: ".", dir: true},
		{name: "hello.txt", want: "hello.txt", size: 13},
		{name: "empty", want: "empty"},
		{name: "music", want: "music", dir: true},
		{name: "music/sub/c.mp3", want: "c.mp3", size: 1},
		{name: "üñí-ñame.txt", want: "üñí-ñame.txt", size: 7},
		{name: "link", want: "link", size: 13}, // follows the link
		{name: "dirlink", want: "dirlink", dir: true},
		{name: "dirlink/a.flac", want: "a.flac", size: 4},
		{name: "nope", err: gofs.ErrNotExist},
		{name: "hello.txt/x", err: gofs.ErrNotExist},
		{name: "../x", err: gofs.ErrInvalid},
		{name: "/abs", err: gofs.ErrInvalid},
		{name: "a//b", err: gofs.ErrInvalid},
		{name: "", err: gofs.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi, err := f.Stat(tt.name)
			if tt.err != nil {
				var pe *gofs.PathError
				if !errors.Is(err, tt.err) || !errors.As(err, &pe) || pe.Op != "stat" || pe.Path != tt.name {
					t.Fatalf("err = %#v, want PathError matching %v", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fi.Name() != tt.want || fi.Size() != tt.size || fi.IsDir() != tt.dir {
				t.Fatalf("got name %q size %d dir %v", fi.Name(), fi.Size(), fi.IsDir())
			}
		})
	}
}

func TestFileInfoAttributes(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	fi, err := f.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o644 || !fi.ModTime().Equal(modTime) {
		t.Fatalf("mode %v, mtime %v", fi.Mode(), fi.ModTime())
	}
	a, ok := fi.Sys().(*Attr)
	if !ok || a.UID != 1000 || a.GID != 100 || a.Perm&0o777 != 0o644 || !a.MTime.Equal(modTime) || !a.ATime.Equal(modTime) {
		t.Fatalf("Sys = %#v", fi.Sys())
	}
	ii, ok := fi.(fs.IdentityInfo)
	if !ok {
		t.Fatal("FileInfo is not an IdentityInfo")
	}
	if ii.FileID() != "" {
		t.Fatalf("FileID = %q", ii.FileID())
	}
	if id, ok := fs.FileID(fi); ok || id != "" {
		t.Fatalf("fs.FileID = %q, %v", id, ok)
	}
	v := ii.Version()
	if v == "" || fs.Version(fi) != v {
		t.Fatalf("Version = %q", v)
	}
	other, _ := f.Stat("music/a.flac")
	if fs.Version(other) == v {
		t.Fatal("different files share a version")
	}
	if !strings.Contains(fi.(interface{ String() string }).String(), "hello.txt") {
		t.Fatal("String does not name the file")
	}
	typed, err := f.StatTyped("hello.txt")
	if err != nil || typed.FSType() != "sftp" || typed.Size() != 13 {
		t.Fatalf("StatTyped = %v, %v", typed, err)
	}
	if _, err := f.StatTyped("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("StatTyped nope = %v", err)
	}
	if ti, err := fs.StatTyped(f, "music"); err != nil || ti.FSType() != "sftp" || !ti.IsDir() {
		t.Fatalf("fs.StatTyped = %v, %v", ti, err)
	}
}

func TestModeOf(t *testing.T) {
	t.Parallel()
	perm := wire.AttrPermissions
	tests := []struct {
		name string
		a    wire.Attrs
		want gofs.FileMode
	}{
		{"no permissions", wire.Attrs{}, 0o444},
		{"regular", wire.Attrs{Flags: perm, Perm: wire.ModeRegular | 0o640}, 0o640},
		{"untyped", wire.Attrs{Flags: perm, Perm: 0o600}, 0o600},
		{"dir", wire.Attrs{Flags: perm, Perm: wire.ModeDir | 0o755}, gofs.ModeDir | 0o755},
		{"symlink", wire.Attrs{Flags: perm, Perm: wire.ModeSymlink | 0o777}, gofs.ModeSymlink | 0o777},
		{"fifo", wire.Attrs{Flags: perm, Perm: wire.ModeFIFO | 0o600}, gofs.ModeNamedPipe | 0o600},
		{"socket", wire.Attrs{Flags: perm, Perm: wire.ModeSocket | 0o600}, gofs.ModeSocket | 0o600},
		{"char", wire.Attrs{Flags: perm, Perm: wire.ModeChar | 0o600}, gofs.ModeDevice | gofs.ModeCharDevice | 0o600},
		{"block", wire.Attrs{Flags: perm, Perm: wire.ModeBlock | 0o600}, gofs.ModeDevice | 0o600},
		{"setuid setgid sticky", wire.Attrs{Flags: perm, Perm: wire.ModeRegular | 0o7755}, gofs.ModeSetuid | gofs.ModeSetgid | gofs.ModeSticky | 0o755},
		{"unknown type", wire.Attrs{Flags: perm, Perm: 0o170000 | 0o600}, gofs.ModeIrregular | 0o600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := modeOf(tt.a); got != tt.want {
				t.Fatalf("modeOf = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewInfoMissingAttributes(t *testing.T) {
	t.Parallel()
	fi := newInfo("x", wire.Attrs{})
	if fi.Size() != 0 || !fi.ModTime().IsZero() || fi.Mode() != 0o444 || fi.IsDir() {
		t.Fatalf("info = %v", fi)
	}
	a := fi.Sys().(*Attr)
	if !a.MTime.IsZero() || a.Flags != 0 {
		t.Fatalf("Sys = %+v", a)
	}
	e := dirEntry{info: fi}
	if got, _ := e.Info(); got != fi || e.Name() != "x" || e.IsDir() || e.Type() != 0 || e.String() == "" {
		t.Fatalf("entry = %v", e)
	}
}

func TestReadDir(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	es, err := f.ReadDir("music")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != "a.flac,b.flac,sub" {
		t.Fatalf("entries = %v", got)
	}
	if !es[2].IsDir() || es[0].IsDir() || es[0].Type() != 0 {
		t.Fatalf("types wrong: %v", es)
	}
	fi, err := es[0].Info()
	if err != nil || fi.Size() != 4 || fi.Name() != "a.flac" {
		t.Fatalf("Info = %v, %v", fi, err)
	}

	many, err := f.ReadDir("many") // several READDIR pages
	if err != nil || len(many) != 40 {
		t.Fatalf("many: %d entries, %v", len(many), err)
	}
	for i := 1; i < len(many); i++ {
		if many[i-1].Name() >= many[i].Name() {
			t.Fatalf("not sorted at %d", i)
		}
	}
	top, err := f.ReadDir(".")
	if err != nil || len(top) < 10 {
		t.Fatalf("root: %d entries, %v", len(top), err)
	}
	// A link in a listing reports its own type; Stat shows the target.
	for _, e := range top {
		if e.Name() == "link" && e.Type()&gofs.ModeSymlink == 0 {
			t.Fatalf("link entry type = %v", e.Type())
		}
	}
	via, err := f.ReadDir("dirlink")
	if err != nil || len(via) != 3 {
		t.Fatalf("ReadDir through a link: %v, %v", via, err)
	}

	for _, bad := range []struct {
		name string
		want error
	}{{"nope", gofs.ErrNotExist}, {"hello.txt", gofs.ErrNotExist}, {"../x", gofs.ErrInvalid}} {
		if _, err := f.ReadDir(bad.name); !errors.Is(err, bad.want) {
			t.Errorf("ReadDir(%q) = %v, want %v", bad.name, err, bad.want)
		}
	}
}

func TestReadDirAttributeFallback(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &sftptest.Options{NoAttrs: true})
	f := dialTo(t, srv, "/")
	before := srv.Stats().Requests[wire.TypeLStat]
	es, err := f.ReadDir("music")
	if err != nil || len(es) != 3 {
		t.Fatalf("ReadDir = %v, %v", es, err)
	}
	if got := srv.Stats().Requests[wire.TypeLStat] - before; got != 1+3 { // the directory, then each entry
		t.Fatalf("LSTAT requests = %d, want 4", got)
	}
	fi, err := es[0].Info()
	if err != nil || fi.Size() != 4 || !es[2].IsDir() {
		t.Fatalf("entry info = %v, %v", fi, err)
	}
	// A failing LSTAT fails the listing.
	srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/music/b.flac", HasStatus: true, Status: wire.StatusPermissionDenied})
	if _, err := f.ReadDir("music"); !errors.Is(err, gofs.ErrPermission) {
		t.Fatalf("err = %v, want permission denied", err)
	}
}

func TestReadDirHostileNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a/b", "..", "", "x\x00y"} {
		srv := start(t, testTree(), nil)
		f := dialTo(t, srv, "/")
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeName, Names: []string{name}})
		if name == ".." {
			// ".." is dropped like any other dot entry, so the listing is
			// merely short.
			if _, err := f.ReadDir("music"); err != nil {
				t.Errorf("name %q: %v", name, err)
			}
			continue
		}
		if _, err := f.ReadDir("music"); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	srv.Faults().Add(sftptest.Fault{Op: wire.TypeName, Names: []string{"ok", "\xff\xfe"}})
	es, err := f.ReadDir("music")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.Name() == "\xff\xfe" {
			t.Fatal("entry with an invalid UTF-8 name was listed")
		}
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	for name, want := range map[string][]byte{
		"hello.txt":       []byte("hello, world\n"),
		"empty":           {},
		"link":            []byte("hello.txt"[:0] + "hello, world\n"),
		"üñí-ñame.txt":    []byte("unicode"),
		"big.bin":         content(1, 1<<20+12345),
		"music/sub/c.mp3": []byte("c"),
	} {
		got, err := f.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("ReadFile(%q): %d bytes, %v; want %d", name, len(got), err, len(want))
		}
	}
	for _, bad := range []struct {
		name string
		want error
	}{{"nope", gofs.ErrNotExist}, {"../x", gofs.ErrInvalid}, {"music", nil}} {
		_, err := f.ReadFile(bad.name)
		if err == nil || (bad.want != nil && !errors.Is(err, bad.want)) {
			t.Errorf("ReadFile(%q) = %v", bad.name, err)
		}
	}
}

func TestReadFileLimit(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/", WithMaxReadFile(10))
	if _, err := f.ReadFile("hello.txt"); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if b, err := f.ReadFile("music/a.flac"); err != nil || string(b) != "aaaa" {
		t.Fatalf("small file: %q, %v", b, err)
	}
	// A file that grows past the limit after Stat is also refused: the
	// server reports size 0 for it.
	srv := start(t, fstest.MapFS{"x": {Data: bytes.Repeat([]byte{1}, 100), Mode: 0o644}}, nil)
	srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/x", HasStatus: false})
	g := dialTo(t, srv, "/", WithMaxReadFile(50))
	if _, err := g.ReadFile("x"); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

// hugeFS reports every regular file as math.MaxInt64 bytes long, like a
// hostile server, while serving its real content.
type hugeFS struct{ gofs.FS }

func (h hugeFS) Open(name string) (gofs.File, error) {
	f, err := h.FS.Open(name)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || fi.IsDir() {
		return f, err
	}
	return hugeFile{f}, nil
}

type hugeFile struct{ gofs.File }

func (f hugeFile) Stat() (gofs.FileInfo, error) {
	fi, err := f.File.Stat()
	return hugeInfo{fi}, err
}

// ReadAt reports io.EOF past the real end, as a file server would;
// fstest.MapFS answers ErrInvalid there.
func (f hugeFile) ReadAt(p []byte, off int64) (int, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return 0, err
	}
	if off >= fi.Size() {
		return 0, io.EOF
	}
	return f.File.(io.ReaderAt).ReadAt(p, off)
}

type hugeInfo struct{ gofs.FileInfo }

func (hugeInfo) Size() int64 { return math.MaxInt64 }

func TestReadFileClaimedSize(t *testing.T) {
	t.Parallel()
	// With no limit, a claimed size of MaxInt64 must neither overflow the
	// buffer size nor be allocated up front.
	f := dialTo(t, start(t, hugeFS{testTree()}, nil), "/", WithMaxReadFile(math.MaxInt64))
	b, err := f.ReadFile("music/a.flac")
	if err != nil || string(b) != "aaaa" {
		t.Fatalf("ReadFile = %q, %v; want the real content", b, err)
	}
	if cap(b) > readFilePrealloc {
		t.Errorf("cap = %d, want at most %d", cap(b), readFilePrealloc)
	}
}

func TestOpenFile(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	file, err := f.Open("music/a.flac")
	if err != nil {
		t.Fatal(err)
	}
	pf, ok := file.(fs.File)
	if !ok {
		t.Fatalf("Open returned %T, not a fs.File", file)
	}
	fi, err := pf.Stat()
	if err != nil || fi.Name() != "a.flac" || fi.Size() != 4 {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	if s, ok := file.(interface{ PreferredReadSize() int }); !ok || s.PreferredReadSize() != DefaultReadAhead {
		t.Fatalf("PreferredReadSize missing or %v", s)
	}
	b := make([]byte, 2)
	if n, err := file.Read(b); n != 2 || err != nil || string(b) != "aa" {
		t.Fatalf("Read = %d, %v", n, err)
	}
	if n, err := file.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty Read = %d, %v", n, err)
	}
	if n, err := file.Read(b); n != 2 || err != nil {
		t.Fatalf("second Read = %d, %v", n, err)
	}
	if n, err := file.Read(b); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read at end = %d, %v", n, err)
	}
	// ReadAt keeps the offset.
	ra := file.(io.ReaderAt)
	if n, err := ra.ReadAt(b, 1); n != 2 || err != nil || string(b) != "aa" {
		t.Fatalf("ReadAt = %d, %v", n, err)
	}
	if n, err := ra.ReadAt(make([]byte, 10), 2); n != 2 || err != io.EOF {
		t.Fatalf("ReadAt past end = %d, %v", n, err)
	}
	if n, err := ra.ReadAt(b, 100); n != 0 || err != io.EOF {
		t.Fatalf("ReadAt beyond = %d, %v", n, err)
	}
	if _, err := ra.ReadAt(b, -1); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("negative offset: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Fatalf("second Close = %v", err)
	}
	if _, err := file.Read(b); !errors.Is(err, gofs.ErrClosed) {
		t.Fatalf("Read after Close = %v", err)
	}
	if _, err := file.Stat(); !errors.Is(err, gofs.ErrClosed) {
		t.Fatalf("Stat after Close = %v", err)
	}
	if _, err := ra.ReadAt(b, 0); !errors.Is(err, gofs.ErrClosed) {
		t.Fatalf("ReadAt after Close = %v", err)
	}
	if _, err := file.(io.Seeker).Seek(0, 0); !errors.Is(err, gofs.ErrClosed) {
		t.Fatalf("Seek after Close = %v", err)
	}
}

func TestSeek(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/", WithReadAhead(8))
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	want := content(1, 1<<20+12345)
	sk := file.(io.Seeker)
	size := int64(len(want))
	tests := []struct {
		off    int64
		whence int
		pos    int64
		err    bool
	}{
		{100, io.SeekStart, 100, false},
		{50, io.SeekCurrent, 150, false},
		{-10, io.SeekEnd, size - 10, false},
		{0, io.SeekEnd, size, false},
		{-1, io.SeekStart, 0, true},
		{0, 9, 0, true},
		{1<<62 + 1, io.SeekStart, 1<<62 + 1, false},
		{1 << 62, io.SeekCurrent, 0, true},
	}
	for _, tt := range tests {
		pos, err := sk.Seek(tt.off, tt.whence)
		if tt.err != (err != nil) || (!tt.err && pos != tt.pos) {
			t.Errorf("Seek(%d, %d) = %d, %v", tt.off, tt.whence, pos, err)
		}
		if tt.err && !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("Seek(%d, %d) error %v does not match ErrInvalid", tt.off, tt.whence, err)
		}
	}
	// Reads after seeks see the right bytes, through the read-ahead buffer.
	for _, off := range []int64{0, 7, 8, 1000, size - 20} {
		if _, err := sk.Seek(off, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 5)
		if _, err := io.ReadFull(file, got); err != nil || !bytes.Equal(got, want[off:off+5]) {
			t.Fatalf("after Seek(%d): %v, %v", off, got, err)
		}
	}
}

func TestSequentialReadWindows(t *testing.T) {
	t.Parallel()
	want := content(1, 1<<20+12345)
	for _, ahead := range []int64{-1, 1, 100, 4096, DefaultReadAhead, 8 << 20} {
		srv := start(t, testTree(), nil)
		f := dialTo(t, srv, "/", WithReadAhead(ahead))
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(struct{ io.Reader }{file}) // small buffer growth: reads of 512 bytes and up
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("readahead %d: %d bytes, %v", ahead, len(got), err)
		}
		_ = file.Close()
	}
}

func TestReadAheadFewRequests(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	before := srv.Stats().Requests[wire.TypeRead]
	buf := make([]byte, 4096)
	for range 100 { // 400 KiB in small reads
		if _, err := io.ReadFull(file, buf); err != nil {
			t.Fatal(err)
		}
	}
	// One 1 MiB window of 256 KiB requests serves all of it.
	if got := srv.Stats().Requests[wire.TypeRead] - before; got > 4 {
		t.Fatalf("%d READ requests for 400 KiB of small reads, want at most 4", got)
	}
}

func TestDirectoryFile(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	d, err := f.Open("many")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	rd, ok := d.(gofs.ReadDirFile)
	if !ok {
		t.Fatalf("%T is not a ReadDirFile", d)
	}
	fi, err := d.Stat()
	if err != nil || !fi.IsDir() || fi.Name() != "many" {
		t.Fatalf("Stat = %v, %v", fi, err)
	}
	first, err := rd.ReadDir(15)
	if err != nil || len(first) != 15 {
		t.Fatalf("ReadDir(15) = %d, %v", len(first), err)
	}
	rest, err := rd.ReadDir(-1)
	if err != nil || len(rest) != 25 || rest[0].Name() != "f015" {
		t.Fatalf("ReadDir(-1) = %d, %v", len(rest), err)
	}
	if more, err := rd.ReadDir(5); more != nil || !errors.Is(err, io.EOF) {
		t.Fatalf("ReadDir(5) at end = %v, %v", more, err)
	}
	if more, err := rd.ReadDir(-1); len(more) != 0 || err != nil {
		t.Fatalf("ReadDir(-1) at end = %v, %v", more, err)
	}
	if _, err := d.Read(make([]byte, 1)); err == nil {
		t.Fatal("Read on a directory succeeded")
	}
	if _, err := d.(io.ReaderAt).ReadAt(make([]byte, 1), 0); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("ReadAt on a directory = %v", err)
	}
	if _, err := d.(io.Seeker).Seek(0, 0); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("Seek on a directory = %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.(gofs.ReadDirFile).ReadDir(1); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("ReadDir on a file = %v", err)
	}
	if _, err := file.(fs.File).ReadDirContext(canceled(), 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadDirContext with canceled ctx on a file = %v", err)
	}
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	m := testTree()
	m["fifo"] = &fstest.MapFile{Mode: gofs.ModeNamedPipe | 0o644}
	f := dialTo(t, start(t, m, nil), "/")
	if _, err := f.Open("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := f.Open("../x"); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	if _, err := f.Open("fifo"); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("fifo: %v", err)
	}
	fi, err := f.Stat("fifo")
	if err != nil || fi.Mode()&gofs.ModeNamedPipe == 0 {
		t.Fatalf("Stat fifo = %v, %v", fi, err)
	}
	// A failed Open frees its slot.
	for range 3 * DefaultMaxOpenFiles {
		if _, err := f.Open("nope"); err == nil {
			t.Fatal("Open succeeded")
		}
	}
	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatalf("slots leaked: %v", err)
	}
	_ = file.Close()
}

func TestServerErrorsMapToFSErrors(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	tests := []struct {
		name   string
		status wire.Status
		is     error
	}{
		{"permission", wire.StatusPermissionDenied, gofs.ErrPermission},
		{"no such file", wire.StatusNoSuchFile, gofs.ErrNotExist},
		{"unsupported", wire.StatusOpUnsupported, gofs.ErrInvalid},
		{"failure", wire.StatusFailure, nil},
	}
	for _, tt := range tests {
		srv.Faults().Reset()
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", HasStatus: true, Status: tt.status})
		_, err := f.Stat("hello.txt")
		var pe *gofs.PathError
		var se *Error
		if !errors.As(err, &pe) || !errors.As(err, &se) || se.Code != uint32(tt.status) || se.Op != "lstat" {
			t.Fatalf("%s: err = %#v", tt.name, err)
		}
		if tt.is != nil && !errors.Is(err, tt.is) {
			t.Errorf("%s: %v does not match %v", tt.name, err, tt.is)
		}
		if tt.is == nil && (errors.Is(err, gofs.ErrNotExist) || errors.Is(err, gofs.ErrPermission) || errors.Is(err, gofs.ErrInvalid)) {
			t.Errorf("%s: %v matches a fs sentinel", tt.name, err)
		}
		if !strings.Contains(se.Error(), "lstat") {
			t.Errorf("Error() = %q", se.Error())
		}
	}
	if !(&Error{Code: CodeOpUnsupported}).Is(errors.ErrUnsupported) || (&Error{Code: CodeFailure}).Is(errors.ErrUnsupported) {
		t.Error("Is(errors.ErrUnsupported) wrong")
	}
	if got := (&Error{Op: "x", Code: CodeFailure, Message: "bad\nthing"}).Error(); !strings.Contains(got, `"bad\nthing"`) {
		t.Errorf("message is not quoted: %q", got)
	}
}

func TestSub(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	sub, err := f.Sub("music")
	if err != nil {
		t.Fatal(err)
	}
	s := sub.(*FS)
	if s.Type() != "sftp" {
		t.Fatalf("Type = %q", s.Type())
	}
	if b, err := gofs.ReadFile(s, "a.flac"); err != nil || string(b) != "aaaa" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	if fi, err := s.Stat("."); err != nil || fi.Name() != "." || !fi.IsDir() {
		t.Fatalf("Stat . = %v, %v", fi, err)
	}
	if _, err := s.Stat("../hello.txt"); !errors.Is(err, gofs.ErrInvalid) {
		t.Fatalf("escape: %v", err)
	}
	sub2, err := s.Sub("sub")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := gofs.ReadFile(sub2, "c.mp3"); err != nil || string(b) != "c" {
		t.Fatalf("nested: %q, %v", b, err)
	}
	if err := s.Close(); err != nil { // does nothing
		t.Fatal(err)
	}
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatalf("closing a Sub closed the parent: %v", err)
	}
	for _, bad := range []string{"hello.txt", "nope", "../x"} {
		if _, err := f.Sub(bad); err == nil {
			t.Errorf("Sub(%q) succeeded", bad)
		}
	}
	// fs.Sub on the FS goes through the SubFS method.
	if got, err := gofs.Sub(f, "music"); err != nil || got.(*FS).root != "/music" {
		t.Fatalf("fs.Sub = %v, %v", got, err)
	}
}

func TestRootDirectory(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	tests := []struct {
		path, file string
		wantErr    bool
	}{
		{"/music", "a.flac", false},
		{"/music/", "b.flac", false},
		{"/dirlink", "a.flac", false}, // a link in the root path is resolved by REALPATH
		{"/jail", "in.txt", false},
		{"/hello.txt", "", true},
		{"/missing", "", true},
	}
	for _, tt := range tests {
		f, err := Dial(context.Background(), urlFor(srv, tt.path), WithInsecureHostKey(), WithAgent(AgentOff))
		if tt.wantErr {
			if err == nil {
				_ = f.Close()
				t.Errorf("Dial(%q) succeeded", tt.path)
			}
			continue
		}
		if err != nil {
			t.Errorf("Dial(%q): %v", tt.path, err)
			continue
		}
		if _, err := f.Stat(tt.file); err != nil {
			t.Errorf("Dial(%q): Stat(%q): %v", tt.path, tt.file, err)
		}
		_ = f.Close()
	}
}

func TestLoginDirectoryRoots(t *testing.T) {
	t.Parallel()
	// The fake server's login directory is its root, "/".
	srv := start(t, testTree(), nil)
	for _, p := range []string{"", "/~", "/~/", "/~/music"} {
		f, err := Dial(context.Background(), urlFor(srv, p), WithInsecureHostKey(), WithAgent(AgentOff))
		if err != nil {
			t.Errorf("Dial(%q): %v", p, err)
			continue
		}
		want := "/" + strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(p, "/~"), "/"), "/")
		if f.root != want {
			t.Errorf("Dial(%q): root = %q, want %q", p, f.root, want)
		}
		_ = f.Close()
	}
}

func TestMaxOpenFiles(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f := dialPiped(t, srv, "/", WithConnLimits(0, 2))
		a, err := f.Open("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.Open("music/a.flac")
		if err != nil {
			t.Fatal(err)
		}
		// Directories hold no slot.
		d, err := f.OpenContext(context.Background(), "music")
		if err != nil {
			t.Fatalf("directory: %v", err)
		}
		_ = d.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, err := f.OpenContext(ctx, "empty"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("third Open = %v, want a deadline error", err)
		}
		done := make(chan error, 1)
		go func() {
			c, err := f.OpenContext(context.Background(), "empty")
			if err == nil {
				_ = c.Close()
			}
			done <- err
		}()
		// Everything else is idle: the Open is waiting for a slot.
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Open did not wait: %v", err)
		default:
		}
		_ = a.Close()
		if err := <-done; err != nil {
			t.Fatalf("Open after a slot freed: %v", err)
		}
		_ = b.Close()
	})
}

func TestServerHandleLimitLowersMaxOpenFiles(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &sftptest.Options{Limits: &wire.ServerLimits{
		MaxPacket: wire.DefaultMaxPacket, MaxRead: wire.DefaultMaxRead, MaxOpenHandles: 4,
	}})
	f := dialTo(t, srv, "/")
	if got := cap(f.c.slots); got != 3 {
		t.Fatalf("slots = %d, want 3 (server limit 4, one kept for listings)", got)
	}
	var files []gofs.File
	for range 3 {
		file, err := f.Open("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	// Listings still work with every slot taken.
	if _, err := f.ReadDir("music"); err != nil {
		t.Fatalf("ReadDir with all files open: %v", err)
	}
	for _, file := range files {
		_ = file.Close()
	}
}

func TestCloseFS(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := f.Sub("music")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	checks := map[string]func() error{
		"Stat":     func() error { _, err := f.Stat("hello.txt"); return err },
		"ReadDir":  func() error { _, err := f.ReadDir("."); return err },
		"ReadFile": func() error { _, err := f.ReadFile("hello.txt"); return err },
		"Open":     func() error { _, err := f.Open("hello.txt"); return err },
		"Sub":      func() error { _, err := f.Sub("music"); return err },
		"sub Stat": func() error { _, err := sub.(*FS).Stat("a.flac"); return err },
		"file Read": func() error {
			_, err := file.Read(make([]byte, 1))
			return err
		},
		"file ReadAt": func() error {
			_, err := file.(io.ReaderAt).ReadAt(make([]byte, 1), 0)
			return err
		},
		"file Stat": func() error { _, err := file.Stat(); return err },
	}
	for name, fn := range checks {
		if err := fn(); !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("%s after Close = %v, want ErrClosed", name, err)
		}
	}
	if err := file.Close(); err != nil { // must not panic or hang
		t.Logf("file Close after FS Close: %v", err)
	}
}

func TestCloseCancelsInFlightCalls(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f := dialPiped(t, srv, "/")
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Hang: true})
		errc := make(chan error, 1)
		go func() { _, err := f.Stat("hello.txt"); errc <- err }()
		synctest.Wait() // the Stat is out and waiting for the hung reply
		_ = f.Close()
		if err := <-errc; !errors.Is(err, gofs.ErrClosed) {
			t.Fatalf("err = %v, want ErrClosed", err)
		}
	})
}

func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestContextContract(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	pf := file.(fs.File)
	dir, err := f.Open("music")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()

	ctx := canceled()
	ops := map[string]func() error{
		"OpenContext":     func() error { _, err := f.OpenContext(ctx, "hello.txt"); return err },
		"StatContext":     func() error { _, err := f.StatContext(ctx, "hello.txt"); return err },
		"StatTyped":       func() error { _, err := f.StatTypedContext(ctx, "hello.txt"); return err },
		"ReadDirContext":  func() error { _, err := f.ReadDirContext(ctx, "music"); return err },
		"ReadFileContext": func() error { _, err := f.ReadFileContext(ctx, "hello.txt"); return err },
		"ReadContext":     func() error { _, err := pf.ReadContext(ctx, make([]byte, 4)); return err },
		"ReadAtContext":   func() error { _, err := pf.ReadAtContext(ctx, make([]byte, 4), 0); return err },
		"SeekContext":     func() error { _, err := pf.SeekContext(ctx, 0, 0); return err },
		"dir ReadDir":     func() error { _, err := dir.(fs.File).ReadDirContext(ctx, 1); return err },
	}
	for name, op := range ops {
		err := op()
		var pe *gofs.PathError
		if !errors.Is(err, context.Canceled) || !errors.As(err, &pe) {
			t.Errorf("%s with a canceled ctx = %v, want a PathError wrapping context.Canceled", name, err)
		}
	}
	// A nil context means no cancellation.
	if _, err := f.StatContext(nil, "hello.txt"); err != nil { //nolint:staticcheck // the contract allows nil
		t.Errorf("nil ctx: %v", err)
	}
	if n, err := pf.ReadAtContext(nil, make([]byte, 4), 0); n != 4 || err != nil { //nolint:staticcheck // the contract allows nil
		t.Errorf("nil ctx ReadAt: %d, %v", n, err)
	}
}

func TestContextCancelDuringCall(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	synctest.Test(t, func(t *testing.T) {
		f := dialPiped(t, srv, "/")
		srv.Faults().Add(sftptest.Fault{Op: wire.TypeLStat, Path: "/hello.txt", Delay: 5 * time.Second})
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := f.StatContext(ctx, "hello.txt")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want deadline exceeded", err)
		}
		if d := time.Since(start); d != 100*time.Millisecond {
			t.Fatalf("took %v of fake time, want the 100ms deadline", d)
		}
		// The connection is still fine.
		srv.Faults().Reset()
		if _, err := f.Stat("music"); err != nil {
			t.Fatalf("after cancel: %v", err)
		}
	})
}

func TestPlainMethodsViaInterfaces(t *testing.T) {
	t.Parallel()
	f := dialTo(t, start(t, testTree(), nil), "/")
	var fsys fs.FS = f
	if _, ok := fsys.(gofs.StatFS); !ok {
		t.Fatal("not a StatFS")
	}
	if _, ok := fsys.(gofs.ReadDirFS); !ok {
		t.Fatal("not a ReadDirFS")
	}
	if _, ok := fsys.(gofs.ReadFileFS); !ok {
		t.Fatal("not a ReadFileFS")
	}
}
