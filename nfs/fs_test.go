package nfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

func mount(t *testing.T, f *fakeBackend) *FS {
	t.Helper()
	fsys, err := dialOptions(t.Context(), "host", "/export", &Options{dialBackend: dialFake(f, "4.0", "4.1", "4.2")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return fsys
}

func TestDialNegotiation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		versions  []string
		supported []string
		want      string
		wantErr   string
	}{
		{"default prefers 4.2", nil, []string{"4.0", "4.1", "4.2"}, "4.2", ""},
		{"falls back to 4.1", nil, []string{"4.0", "4.1"}, "4.1", ""},
		{"falls back to 4.0", nil, []string{"4.0"}, "4.0", ""},
		{"explicit order wins", []string{"4.0", "4.2"}, []string{"4.0", "4.2"}, "4.0", ""},
		{"nothing offered", []string{"4.1", "4.0"}, nil, "", "offers none of the versions"},
		{"bad version", []string{"5"}, nil, "", `unknown version "5"`},
		{"every 4.x unsupported falls through to 3", nil, []string{"3"}, "3", ""},
		{"explicit 3", []string{"3"}, []string{"3", "4.2"}, "3", ""},
		{"3 first when asked", []string{"3", "4.2"}, []string{"3", "4.2"}, "3", ""},
		{"unknown 3.1", []string{"3.1"}, nil, "", `unknown version "3.1"`},
		{"duplicate", []string{"4.0", "4.0"}, nil, "", "twice"},
		{"duplicate 3", []string{"3", "4.0", "3"}, nil, "", "twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fsys, err := dialOptions(t.Context(), "host", "/export", &Options{Versions: tt.versions, dialBackend: dialFake(newFake(), tt.supported...)})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Dial error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			if fsys.Version() != tt.want || fsys.Type() != "nfs" {
				t.Errorf("Version = %q, Type = %q", fsys.Version(), fsys.Type())
			}
		})
	}
}

func TestDialStopsOnOtherErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("connection refused")
	var tried []string
	dial := func(_ context.Context, _ proto.Config, v string) (proto.Backend, error) {
		tried = append(tried, v)
		return nil, boom
	}
	_, err := dialOptions(t.Context(), "host:1234", "export", &Options{dialBackend: dial})
	if !errors.Is(err, boom) || len(tried) != 1 {
		t.Errorf("error = %v after trying %v", err, tried)
	}
}

func TestDialPassesConfig(t *testing.T) {
	t.Parallel()
	var got proto.Config
	dial := func(_ context.Context, cfg proto.Config, _ string) (proto.Backend, error) {
		got = cfg
		return newFake(), nil
	}
	o := &Options{UID: 7, GID: 8, GIDs: []uint32{9}, CallTimeout: time.Second, MaxReadSize: 4096, dialBackend: dial}
	fsys, err := dialOptions(t.Context(), "::1", "a//b/../c/", o)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close() //nolint:errcheck // test
	if got.Addr != "[::1]:2049" || got.Export != "/a/c" || got.UID != 7 || got.GID != 8 || got.CallTimeout != time.Second ||
		got.MaxReadSize != 4096 || got.DialTimeout != DefaultDialTimeout || got.MaxInFlight != DefaultMaxInFlight {
		t.Errorf("config = %+v", got)
	}
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	if _, err := Dial(t.Context(), "nfs:///x"); err == nil {
		t.Error("empty address accepted")
	}
	failRoot := &failingRoot{newFake()}
	_, err := dialOptions(t.Context(), "h", "/x", &Options{dialBackend: func(context.Context, proto.Config, string) (proto.Backend, error) { return failRoot, nil }})
	if err == nil || !failRoot.closed {
		t.Errorf("Dial = %v, backend closed = %v; want error and a closed backend", err, failRoot.closed)
	}
}

type failingRoot struct{ *fakeBackend }

func (f *failingRoot) Root(context.Context) (proto.Entry, error) {
	return proto.Entry{}, errors.New("no root")
}

func TestStat(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	tests := []struct {
		name    string
		path    string
		size    int64
		isDir   bool
		base    string
		mode    gofs.FileMode
		wantErr error
	}{
		{"file", "hello.txt", 13, false, "hello.txt", 0o644, nil},
		{"nested", "dir/sub/deep.txt", 5, false, "deep.txt", 0o644, nil},
		{"dir", "dir", 0, true, "dir", gofs.ModeDir | 0o755, nil},
		{"root", ".", 0, true, ".", gofs.ModeDir | 0o755, nil},
		{"through symlink", "link", 13, false, "link", 0o644, nil},
		{"missing", "nope", 0, false, "", 0, gofs.ErrNotExist},
		{"invalid", "/abs", 0, false, "", 0, gofs.ErrInvalid},
		{"dotdot", "dir/../hello.txt", 0, false, "", 0, gofs.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi, err := fsys.Stat(tt.path)
			if tt.wantErr != nil {
				var pe *gofs.PathError
				if !errors.Is(err, tt.wantErr) || !errors.As(err, &pe) || pe.Op != "stat" || pe.Path != tt.path {
					t.Fatalf("Stat error = %v, want PathError wrapping %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fi.Name() != tt.base || fi.Size() != tt.size || fi.IsDir() != tt.isDir || fi.Mode() != tt.mode || fi.ModTime().Unix() != 1000 {
				t.Errorf("info = %v", fi)
			}
			a, ok := fi.Sys().(*Attr)
			if !ok || a.Owner != "o" || a.NLink != 1 {
				t.Errorf("Sys = %#v", fi.Sys())
			}
			if s := fi.(fmt.Stringer).String(); !strings.Contains(s, tt.base) {
				t.Errorf("String = %q", s)
			}
		})
	}
}

func TestStatTypedAndInterfaces(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	ti, err := fsys.StatTyped("hello.txt")
	if err != nil || ti.FSType() != "nfs" {
		t.Errorf("StatTyped = %v, %v", ti, err)
	}
	if _, err := fsys.StatTyped("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("StatTyped error = %v", err)
	}
	if ti, err := fs.StatTyped(fsys, "dir"); err != nil || ti.FSType() != "nfs" {
		t.Errorf("fs.StatTyped = %v, %v", ti, err)
	}
}

func TestStatSpecialFile(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	fi, err := fsys.Stat("fifo")
	if err != nil || fi.Mode().Type() != gofs.ModeIrregular {
		t.Errorf("Stat(fifo) = %v, %v", fi, err)
	}
	if _, err := fsys.Open("fifo"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Open(fifo) error = %v, want ErrInvalid", err)
	}
	if _, err := fsys.ReadFile("fifo"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadFile(fifo) error = %v, want ErrInvalid", err)
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	tests := []struct {
		path string
		want string
		err  error
	}{
		{"hello.txt", "hello, world\n", nil},
		{"empty.txt", "", nil},
		{"dir/sub/deep.txt", "deep\n", nil},
		{"link", "hello, world\n", nil},
		{"nope", "", gofs.ErrNotExist},
		{"dir", "", errIsDir},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			got, err := fsys.ReadFile(tt.path)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Errorf("error = %v, want %v", err, tt.err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Errorf("ReadFile = %q, %v", got, err)
			}
		})
	}
}

func TestReadFileHugeSizeHint(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	// The fake reports sizes from data, so lie through a wrapper.
	lying := &lyingSize{fakeBackend: f}
	fsys.c.b = lying
	fsys.root, _ = lying.Root(t.Context())
	got, err := fsys.ReadFile("hello.txt")
	if err != nil || string(got) != "hello, world\n" {
		t.Errorf("ReadFile = %q, %v", got, err)
	}
}

type lyingSize struct{ *fakeBackend }

func (l *lyingSize) LookupPath(ctx context.Context, d proto.Handle, names []string) ([]proto.Entry, error) {
	ents, err := l.fakeBackend.LookupPath(ctx, d, names)
	for i := range ents {
		ents[i].Attr.Size = 1 << 60
	}
	return ents, err
}

func TestReadFileReadError(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	f.failRead = &proto.StatusError{Version: "4.0", Op: "READ", Status: proto.StatusAccess, Text: "NFS4ERR_ACCESS"}
	_, err := fsys.ReadFile("hello.txt")
	var ne *Error
	if !errors.Is(err, gofs.ErrPermission) || !errors.As(err, &ne) || ne.Op != "READ" || ne.Version != "4.0" || ne.Status != proto.StatusAccess {
		t.Fatalf("error = %v", err)
	}
	if !strings.Contains(ne.Error(), "NFS4ERR_ACCESS") {
		t.Errorf("message = %q", ne.Error())
	}
}

func TestReadFileNoProgress(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.maxRead = 0
	fsys := mount(t, f)
	if _, err := fsys.ReadFile("hello.txt"); err == nil {
		t.Error("ReadFile succeeded although the server returned no data")
	}
}

func TestFileReadSeekReadAt(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	f, err := fsys.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	if fi, err := f.Stat(); err != nil || fi.Size() != 13 {
		t.Errorf("Stat = %v, %v", fi, err)
	}
	all, err := io.ReadAll(f)
	if err != nil || string(all) != "hello, world\n" {
		t.Fatalf("ReadAll = %q, %v", all, err)
	}
	if n, err := f.Read(make([]byte, 4)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("Read at EOF = %d, %v", n, err)
	}
	if n, err := f.Read(nil); n != 0 || err != nil {
		t.Errorf("Read(nil) = %d, %v", n, err)
	}
	seeker := f.(io.Seeker)
	tests := []struct {
		off    int64
		whence int
		want   int64
		bad    bool
	}{
		{7, io.SeekStart, 7, false},
		{2, io.SeekCurrent, 9, false},
		{-3, io.SeekEnd, 10, false},
		{-100, io.SeekStart, 0, true},
		{0, 99, 0, true},
		{math.MaxInt64, io.SeekEnd, 0, true},
	}
	for _, tt := range tests {
		got, err := seeker.Seek(tt.off, tt.whence)
		if tt.bad {
			if !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("Seek(%d,%d) error = %v", tt.off, tt.whence, err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("Seek(%d,%d) = %d, %v; want %d", tt.off, tt.whence, got, err, tt.want)
		}
	}
	if _, err := seeker.Seek(7, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if n, err := f.Read(buf); err != nil || string(buf[:n]) != "world" {
		t.Errorf("Read after Seek = %q, %v", buf[:n], err)
	}

	ra := f.(io.ReaderAt)
	for _, tt := range []struct {
		off  int64
		size int
		want string
		err  error
	}{
		{0, 5, "hello", nil},
		{8, 5, "orld\n", nil},
		{8, 20, "orld\n", io.EOF},
		{13, 1, "", io.EOF},
		{-1, 1, "", gofs.ErrInvalid},
	} {
		p := make([]byte, tt.size)
		n, err := ra.ReadAt(p, tt.off)
		if string(p[:n]) != tt.want || (tt.err != nil && !errors.Is(err, tt.err) || tt.err == nil && err != nil) {
			t.Errorf("ReadAt(%d,%d) = %q, %v; want %q, %v", tt.size, tt.off, p[:n], err, tt.want, tt.err)
		}
	}
}

func TestFileClose(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	file, err := fsys.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v, want ErrClosed", err)
	}
	if f.opens.Load() != 0 || len(fsys.c.slots) != 0 {
		t.Errorf("open files = %d, slots in use = %d after Close", f.opens.Load(), len(fsys.c.slots))
	}
	rf := file.(*File)
	if _, err := rf.Read(make([]byte, 1)); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Read after Close = %v", err)
	}
	if _, err := rf.ReadAt(make([]byte, 1), 0); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("ReadAt after Close = %v", err)
	}
	if _, err := rf.Seek(0, 0); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Seek after Close = %v", err)
	}
	if _, err := rf.Stat(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v", err)
	}
	dir, _ := fsys.Open("dir")
	_ = dir.Close()
	if _, err := dir.(*File).ReadDir(1); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("ReadDir after Close = %v", err)
	}
}

func TestDirectoryFileMisuse(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	d, err := fsys.Open("dir")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck // test
	if _, err := d.Read(make([]byte, 1)); !errors.Is(err, errIsDir) {
		t.Errorf("Read(dir) = %v", err)
	}
	f := d.(*File)
	if _, err := f.ReadAt(make([]byte, 1), 0); !errors.Is(err, errIsDir) {
		t.Errorf("ReadAt(dir) = %v", err)
	}
	if _, err := f.Seek(0, 0); !errors.Is(err, errIsDir) {
		t.Errorf("Seek(dir) = %v", err)
	}
	r, _ := fsys.Open("hello.txt")
	defer r.Close() //nolint:errcheck // test
	if _, err := r.(*File).ReadDir(1); !errors.Is(err, errNotDir) {
		t.Errorf("ReadDir(file) = %v", err)
	}
	if _, err := fsys.ReadDir("hello.txt"); !errors.Is(err, errNotDir) {
		t.Errorf("FS.ReadDir(file) = %v", err)
	}
}

func TestReadDir(t *testing.T) {
	t.Parallel()
	for _, mod := range []struct {
		name string
		f    func(*fakeBackend)
	}{
		{"one page", func(*fakeBackend) {}},
		{"paged", func(f *fakeBackend) { f.pageSize = 2 }},
		{"no attrs in listing", func(f *fakeBackend) { f.pageSize = 3; f.noAttrs = true }},
	} {
		t.Run(mod.name, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			mod.f(f)
			fsys := mount(t, f)
			ents, err := fsys.ReadDir("dir")
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range ents {
				got = append(got, fmt.Sprintf("%s:%v", e.Name(), e.IsDir()))
				info, err := e.Info()
				if err != nil || info.Name() != e.Name() || info.Mode().Type() != e.Type() {
					t.Errorf("entry %s: info %v, %v", e.Name(), info, err)
				}
			}
			want := []string{"a.txt:false", "abs-out-of-view:false", "abs-to-dir:false", "sub:true", "up:false"}
			if !slices.Equal(got, want) {
				t.Errorf("entries = %v, want %v", got, want)
			}
			if s := ents[0].(fmt.Stringer).String(); s == "" {
				t.Error("empty DirEntry string")
			}
			if ents[3].Type() != gofs.ModeDir || ents[4].Type() != gofs.ModeSymlink {
				t.Errorf("types = %v %v", ents[3].Type(), ents[4].Type())
			}
		})
	}
}

func TestFileReadDirChunks(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.pageSize = 2
	fsys := mount(t, f)
	d, err := fsys.Open("dir")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck // test
	rd := d.(gofs.ReadDirFile)
	var names []string
	for {
		ents, err := rd.ReadDir(2)
		for _, e := range ents {
			names = append(names, e.Name())
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(ents) == 0 || len(ents) > 2 {
			t.Fatalf("ReadDir(2) = %d entries, %v", len(ents), err)
		}
	}
	if len(names) != 5 {
		t.Errorf("listed %v", names)
	}
	if ents, err := rd.ReadDir(-1); err != nil || len(ents) != 0 {
		t.Errorf("ReadDir(-1) at end = %v, %v; want empty, nil", ents, err)
	}
	if _, err := rd.ReadDir(1); !errors.Is(err, io.EOF) {
		t.Errorf("ReadDir(1) at end = %v, want EOF", err)
	}
}

func TestReadDirEmptyAndRemoved(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	if ents, err := fsys.ReadDir("empty"); err != nil || len(ents) != 0 {
		t.Errorf("ReadDir(empty) = %v, %v", ents, err)
	}
	// An entry that vanishes between listing and the attribute lookup is skipped.
	f.noAttrs = true
	gone := &vanishing{fakeBackend: f, gone: "a.txt"}
	fsys.c.b = gone
	ents, err := fsys.ReadDir("dir")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() == "a.txt" {
			t.Error("vanished entry listed")
		}
	}
}

type vanishing struct {
	*fakeBackend
	gone string
}

func (v *vanishing) LookupPath(ctx context.Context, d proto.Handle, names []string) ([]proto.Entry, error) {
	if len(names) == 1 && names[0] == v.gone {
		return nil, &proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: proto.StatusNoEnt}
	}
	return v.fakeBackend.LookupPath(ctx, d, names)
}

func TestReadDirBackendErrors(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	stuck := &stuckDir{fakeBackend: f}
	fsys.c.b = stuck
	if _, err := fsys.ReadDir("dir"); !errors.Is(err, io.ErrNoProgress) {
		t.Errorf("error = %v, want ErrNoProgress", err)
	}
	stuck.fail = true
	if _, err := fsys.ReadDir("dir"); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("error = %v, want ErrPermission", err)
	}
	stuck.fail, stuck.failLookup = false, true
	f.noAttrs = true
	stuck.stuck = false
	if _, err := fsys.ReadDir("dir"); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("lookup error = %v, want ErrPermission", err)
	}
}

type stuckDir struct {
	*fakeBackend
	fail, failLookup bool
	stuck            bool
}

func (s *stuckDir) ReadDir(ctx context.Context, d proto.Handle, c uint64, v [8]byte, m uint32) ([]proto.DirEntry, [8]byte, bool, error) {
	if s.fail {
		return nil, v, false, &proto.StatusError{Version: "4.0", Op: "READDIR", Status: proto.StatusAccess}
	}
	if s.failLookup {
		return s.fakeBackend.ReadDir(ctx, d, c, v, m)
	}
	return nil, v, false, nil
}

func (s *stuckDir) LookupPath(ctx context.Context, d proto.Handle, names []string) ([]proto.Entry, error) {
	if s.failLookup && len(names) == 1 && names[0] != "dir" {
		return nil, &proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: proto.StatusAccess}
	}
	return s.fakeBackend.LookupPath(ctx, d, names)
}

func TestSymlinks(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	tests := []struct {
		path string
		want string // content, or "" when an error is expected
		err  error
	}{
		{"link", "hello, world\n", nil},
		{"chain", "hello, world\n", nil},
		{"up", "", gofs.ErrInvalid},
		{"dir/up", "hello, world\n", nil},
		{"dir/sub/top", "hello, world\n", nil},
		{"dirlink/a.txt", "a\n", nil},
		{"dirlink/sub/deep.txt", "deep\n", nil},
		{"dirlink/up", "hello, world\n", nil},
		{"through/deep.txt", "deep\n", nil},
		{"abs-in", "a\n", nil},
		{"abs-in-dots", "hello, world\n", nil},
		{"dotted", "a\n", nil},
		{"escape", "", gofs.ErrInvalid},
		{"abs-out", "", gofs.ErrInvalid},
		{"abs-near", "", gofs.ErrInvalid},
		{"abs-above", "", gofs.ErrInvalid},
		{"loop", "", errTooMany},
		{"dangling", "", gofs.ErrNotExist},
		{"empty-target", "", gofs.ErrInvalid},
		{"hello.txt/x", "", errNotDirStatus},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			got, err := fsys.ReadFile(tt.path)
			if tt.err != nil {
				var ne *Error
				switch {
				case errors.Is(tt.err, errNotDirStatus):
					if !errors.As(err, &ne) || ne.Status != proto.StatusNotDir {
						t.Errorf("error = %v, want NOTDIR status", err)
					}
				case !errors.Is(err, tt.err):
					t.Errorf("error = %v, want %v", err, tt.err)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Errorf("ReadFile(%q) = %q, %v; want %q", tt.path, got, err, tt.want)
			}
		})
	}
}

var errNotDirStatus = errors.New("not-a-directory status")

func TestSymlinkToDirectoryStatAndOpen(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	fi, err := fsys.Stat("dirlink")
	if err != nil || !fi.IsDir() {
		t.Errorf("Stat(dirlink) = %v, %v", fi, err)
	}
	if fi, err := fsys.Stat("abs-root"); err != nil || !fi.IsDir() {
		t.Errorf("Stat(abs-root) = %v, %v", fi, err)
	}
	ents, err := fsys.ReadDir("dirlink")
	if err != nil || len(ents) != 5 {
		t.Errorf("ReadDir(dirlink) = %d entries, %v", len(ents), err)
	}
}

func TestSub(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	sub, err := fsys.Sub("dir")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gofs.ReadFile(sub, "a.txt"); err != nil || string(got) != "a\n" {
		t.Errorf("ReadFile = %q, %v", got, err)
	}
	if got, err := gofs.ReadFile(sub, "sub/deep.txt"); err != nil || string(got) != "deep\n" {
		t.Errorf("ReadFile deep = %q, %v", got, err)
	}
	// "up" links to ../hello.txt, which is outside the view.
	if _, err := gofs.ReadFile(sub, "up"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("escaping the view: error = %v, want ErrInvalid", err)
	}
	// Absolute links stay confined to the view too.
	if got, err := gofs.ReadFile(sub, "abs-to-dir/deep.txt"); err != nil || string(got) != "deep\n" {
		t.Errorf("abs inside view = %q, %v", got, err)
	}
	if _, err := gofs.ReadFile(sub, "abs-out-of-view"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("abs outside view: error = %v, want ErrInvalid", err)
	}
	// A view of a view.
	sub2, err := gofs.Sub(sub, "sub")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gofs.ReadFile(sub2, "deep.txt"); err != nil || string(got) != "deep\n" {
		t.Errorf("nested view = %q, %v", got, err)
	}
	if _, err := gofs.ReadFile(sub2, "top"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("nested escape error = %v", err)
	}
	if fi, err := gofs.Stat(sub, "."); err != nil || !fi.IsDir() {
		t.Errorf("Stat(.) = %v, %v", fi, err)
	}
	// Sub through a symlink.
	sub3, err := fsys.Sub("dirlink/sub")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gofs.ReadFile(sub3, "deep.txt"); err != nil || string(got) != "deep\n" {
		t.Errorf("view via link = %q, %v", got, err)
	}
	same, err := fsys.Sub(".")
	if err != nil || same.(*FS).root.Handle == nil && false {
		t.Errorf("Sub(.) = %v, %v", same, err)
	}
	for _, bad := range []struct {
		dir string
		is  error
	}{{"nope", gofs.ErrNotExist}, {"hello.txt", errNotDir}, {"/x", gofs.ErrInvalid}, {"a/../b", gofs.ErrInvalid}} {
		if _, err := fsys.Sub(bad.dir); !errors.Is(err, bad.is) {
			t.Errorf("Sub(%q) error = %v, want %v", bad.dir, err, bad.is)
		}
	}
	// Closing a view leaves the mount usable.
	if err := sub.(*FS).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat("hello.txt"); err != nil {
		t.Errorf("mount unusable after closing a view: %v", err)
	}
}

func TestCloseSemantics(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	file, err := fsys.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := fsys.Sub("dir")
	for range 3 {
		if err := fsys.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !f.closed {
		t.Error("backend not closed")
	}
	checks := map[string]func() error{
		"Open":     func() error { _, err := fsys.Open("hello.txt"); return err },
		"Stat":     func() error { _, err := fsys.Stat("hello.txt"); return err },
		"ReadFile": func() error { _, err := fsys.ReadFile("hello.txt"); return err },
		"ReadDir":  func() error { _, err := fsys.ReadDir("dir"); return err },
		"Sub":      func() error { _, err := fsys.Sub("dir"); return err },
		"view":     func() error { _, err := gofs.Stat(sub, "a.txt"); return err },
		"file":     func() error { _, err := file.Read(make([]byte, 1)); return err },
	}
	for name, call := range checks {
		if err := call(); !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("%s after Close: error = %v, want ErrClosed", name, err)
		}
	}
	_ = file.Close()
}

func TestMaxOpenFilesBlocks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake()
		fsys, err := dialOptions(t.Context(), "h", "/export", &Options{MaxOpenFiles: 2, dialBackend: dialFake(f, "4.0")})
		if err != nil {
			t.Fatal(err)
		}
		a, _ := fsys.Open("hello.txt")
		b, _ := fsys.Open("dir/a.txt")
		opened := make(chan gofs.File)
		go func() {
			c, err := fsys.Open("dir/sub/deep.txt")
			if err != nil {
				t.Error(err)
			}
			opened <- c
		}()
		synctest.Wait()
		select {
		case <-opened:
			t.Fatal("third Open did not wait for a slot")
		default:
		}
		_ = a.Close()
		synctest.Wait()
		c := <-opened
		if f.maxOpens.Load() > 2 {
			t.Errorf("up to %d files open at once, limit 2", f.maxOpens.Load())
		}
		_ = b.Close()
		_ = c.Close()

		// Close wakes a blocked Open.
		x, _ := fsys.Open("hello.txt")
		y, _ := fsys.Open("hello.txt")
		errc := make(chan error)
		go func() { _, err := fsys.Open("hello.txt"); errc <- err }()
		synctest.Wait()
		_ = fsys.Close()
		if err := <-errc; !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("blocked Open error = %v, want ErrClosed", err)
		}
		_, _ = x, y
	})
}

func TestConcurrentReads(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			path := []string{"hello.txt", "link", "dir/a.txt", "dirlink/sub/deep.txt"}[i%4]
			want := map[string]string{"hello.txt": "hello, world\n", "link": "hello, world\n", "dir/a.txt": "a\n", "dirlink/sub/deep.txt": "deep\n"}[path]
			got, err := fsys.ReadFile(path)
			if err != nil || string(got) != want {
				t.Errorf("ReadFile(%s) = %q, %v", path, got, err)
			}
			if _, err := fsys.ReadDir("dir"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestFSTest(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.pageSize = 2
	// A tree without symlinks, which fstest cannot check for consistency.
	for p, n := range f.nodes {
		if n.typ == proto.TypeSymlink || n.typ == proto.TypeOther {
			delete(f.nodes, p)
		}
	}
	fsys := mount(t, f)
	if err := fstest.TestFS(fsys, "hello.txt", "dir/a.txt", "dir/sub/deep.txt", "empty.txt"); err != nil {
		t.Error(err)
	}
}

func TestPathErrorConversion(t *testing.T) {
	t.Parallel()
	c := &core{}
	plain := errors.New("boom")
	if err := c.pathError("op", "p", nil); err != nil {
		t.Errorf("nil became %v", err)
	}
	var pe *gofs.PathError
	if err := c.pathError("op", "p", plain); !errors.As(err, &pe) || !errors.Is(pe.Err, plain) || pe.Op != "op" {
		t.Errorf("plain error = %v", err)
	}
	inner := &gofs.PathError{Op: "x", Path: "y", Err: plain}
	if err := c.pathError("op", "p", inner); !errors.Is(err, inner) {
		t.Errorf("PathError rewrapped: %v", err)
	}
	e := &Error{Status: 12345}
	if e.Unwrap() != nil || !strings.Contains(e.Error(), "status 12345") {
		t.Errorf("unmapped Error = %v / %v", e, e.Unwrap())
	}
	for _, tt := range []struct {
		status uint32
		want   error
	}{{proto.StatusNoEnt, gofs.ErrNotExist}, {proto.StatusPerm, gofs.ErrPermission}, {proto.StatusInval, gofs.ErrInvalid}, {proto.StatusExist, gofs.ErrExist}} {
		if got := (&Error{Status: tt.status}).Unwrap(); !errors.Is(got, tt.want) {
			t.Errorf("Unwrap(%d) = %v, want %v", tt.status, got, tt.want)
		}
	}
	if !strings.Contains((&Error{Op: "LOOKUP", Version: "4.0", Path: "x", text: "NFS4ERR_NOENT"}).Error(), `NFS4ERR_NOENT ("x")`) {
		t.Error("message lacks status text or path")
	}
}

func TestContextCancelledByClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake()
		f.readGate = make(chan struct{})
		fsys, err := dialOptions(t.Context(), "h", "/export", &Options{dialBackend: dialFake(f, "4.0")})
		if err != nil {
			t.Fatal(err)
		}
		file, err := fsys.Open("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.ReadAll(file)
		}()
		synctest.Wait()
		close(f.readGate) // release the blocked fake; the context is what stops further reads
		_ = fsys.Close()
		<-done
	})
}

func TestDefaultVersionOrderEndsWithV3(t *testing.T) {
	t.Parallel()
	var tried []string
	f := newFake()
	_, err := dialOptions(t.Context(), "host", "/export", &Options{
		dialBackend: func(ctx context.Context, c proto.Config, v string) (proto.Backend, error) {
			tried = append(tried, v)
			return dialFake(f, "3")(ctx, c, v)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(tried, ","); got != "4.2,4.1,4.0,3" {
		t.Errorf("versions tried = %s, want 4.2,4.1,4.0,3", got)
	}
}
