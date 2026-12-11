package v3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

func TestToAttr(t *testing.T) {
	t.Parallel()
	base := nfs3.Fattr3{
		Type: nfs3.NF3REG, Mode: 0o644, Nlink: 2, Uid: 1000, Gid: 100, Size: 42, Fsid: 9, Fileid: 7,
		Atime: nfs3.Nfstime3{Seconds: 10, Nseconds: 1},
		Mtime: nfs3.Nfstime3{Seconds: 20, Nseconds: 2},
		Ctime: nfs3.Nfstime3{Seconds: 30, Nseconds: 3},
	}
	with := func(f func(*nfs3.Fattr3)) nfs3.Fattr3 {
		a := base
		f(&a)
		return a
	}
	tests := []struct {
		name     string
		in       nfs3.Fattr3
		wantType proto.FileType
		wantMode fs.FileMode
	}{
		{"regular", base, proto.TypeRegular, 0o644},
		{"directory", with(func(a *nfs3.Fattr3) { a.Type, a.Mode = nfs3.NF3DIR, 0o755 }), proto.TypeDir, 0o755},
		{"symlink", with(func(a *nfs3.Fattr3) { a.Type, a.Mode = nfs3.NF3LNK, 0o777 }), proto.TypeSymlink, 0o777},
		{"block device", with(func(a *nfs3.Fattr3) { a.Type = nfs3.NF3BLK }), proto.TypeOther, 0o644},
		{"char device", with(func(a *nfs3.Fattr3) { a.Type = nfs3.NF3CHR }), proto.TypeOther, 0o644},
		{"socket", with(func(a *nfs3.Fattr3) { a.Type = nfs3.NF3SOCK }), proto.TypeOther, 0o644},
		{"fifo", with(func(a *nfs3.Fattr3) { a.Type = nfs3.NF3FIFO }), proto.TypeOther, 0o644},
		{"unknown type", with(func(a *nfs3.Fattr3) { a.Type = 99 }), proto.TypeOther, 0o644},
		{"setuid", with(func(a *nfs3.Fattr3) { a.Mode = 0o4755 }), proto.TypeRegular, 0o755 | fs.ModeSetuid},
		{"setgid", with(func(a *nfs3.Fattr3) { a.Mode = 0o2755 }), proto.TypeRegular, 0o755 | fs.ModeSetgid},
		{"sticky", with(func(a *nfs3.Fattr3) { a.Mode = 0o1777 }), proto.TypeRegular, 0o777 | fs.ModeSticky},
		{"all special bits", with(func(a *nfs3.Fattr3) { a.Mode = 0o7777 }), proto.TypeRegular, 0o777 | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky},
		{"high mode bits ignored", with(func(a *nfs3.Fattr3) { a.Mode = 0o170644 }), proto.TypeRegular, 0o644},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := toAttr(&tc.in)
			if got.Type != tc.wantType || got.Mode != tc.wantMode {
				t.Errorf("toAttr(%s) type, mode = %v, %v, want %v, %v", tc.name, got.Type, got.Mode, tc.wantType, tc.wantMode)
			}
			want := proto.Attr{
				Type: tc.wantType, Mode: tc.wantMode, Size: 42, FileID: 7, NLink: 2,
				Owner: "1000", Group: "100",
				ATime: time.Unix(10, 1), MTime: time.Unix(20, 2), CTime: time.Unix(30, 3),
				FSID: [2]uint64{9, 0}, Change: 30<<32 | 3,
			}
			if !got.ATime.Equal(want.ATime) || !got.MTime.Equal(want.MTime) || !got.CTime.Equal(want.CTime) {
				t.Errorf("toAttr(%s) times = %v, %v, %v, want %v, %v, %v", tc.name, got.ATime, got.MTime, got.CTime, want.ATime, want.MTime, want.CTime)
			}
			got.ATime, got.MTime, got.CTime = time.Time{}, time.Time{}, time.Time{}
			want.ATime, want.MTime, want.CTime = time.Time{}, time.Time{}, time.Time{}
			if got != want {
				t.Errorf("toAttr(%s) = %+v, want %+v", tc.name, got, want)
			}
		})
	}
}

func TestGetAttr(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	c := dialClient(t, fk)
	got, err := c.GetAttr(t.Context(), s.file.fh)
	if err != nil {
		t.Fatalf("GetAttr() = %v", err)
	}
	if got.Type != proto.TypeRegular || got.Size != 11 || got.Owner != "1000" || got.Group != "100" || got.FSID != [2]uint64{77, 0} {
		t.Errorf("GetAttr() = %+v, want a regular file of 11 bytes, owner 1000, group 100, fsid 77", got)
	}
	if want := uint64(3000)<<32 | 5; got.Change != want {
		t.Errorf("GetAttr().Change = %#x, want %#x", got.Change, want)
	}
	_, err = c.GetAttr(t.Context(), proto.Handle("nobody"))
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Status != proto.StatusStale || se.Op != "GETATTR" || se.Version != "3" || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("GetAttr(stale) = %v, want a stale GETATTR status error that matches ErrNotExist", err)
	}
}

func TestInvalidHandle(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	long := make(proto.Handle, 65)
	for _, h := range []proto.Handle{nil, long} {
		ctx := t.Context()
		if _, err := c.GetAttr(ctx, h); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("GetAttr(%d bytes) = %v, want %v", len(h), err, fs.ErrInvalid)
		}
		if _, err := c.LookupPath(ctx, h, []string{"a"}); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("LookupPath(%d bytes) = %v, want %v", len(h), err, fs.ErrInvalid)
		}
		if _, err := c.ReadLink(ctx, h); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("ReadLink(%d bytes) = %v, want %v", len(h), err, fs.ErrInvalid)
		}
		if _, _, err := c.Read(ctx, h, 0, 1); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("Read(%d bytes) = %v, want %v", len(h), err, fs.ErrInvalid)
		}
		if _, _, _, err := c.ReadDir(ctx, h, 0, [8]byte{}, 4096); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("ReadDir(%d bytes) = %v, want %v", len(h), err, fs.ErrInvalid)
		}
		if _, err := c.Open(ctx, h); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("Open(%d bytes) = %v, want %v", len(h), err, fs.ErrInvalid)
		}
	}
}

func TestLookupPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		names     []string
		wantNames []string
		wantTypes []proto.FileType
		wantIs    error
		wantName  string
	}{
		{name: "no names"},
		{name: "one file", names: []string{"a.txt"}, wantNames: []string{"a.txt"}, wantTypes: []proto.FileType{proto.TypeRegular}},
		{
			name: "directory then file", names: []string{"dir", "inner.txt"}, wantNames: []string{"dir", "inner.txt"},
			wantTypes: []proto.FileType{proto.TypeDir, proto.TypeRegular},
		},
		{name: "symlink", names: []string{"link"}, wantNames: []string{"link"}, wantTypes: []proto.FileType{proto.TypeSymlink}},
		{name: "missing", names: []string{"nope"}, wantIs: fs.ErrNotExist, wantName: "nope"},
		{
			name: "missing after a directory", names: []string{"dir", "nope", "x"}, wantNames: []string{"dir"},
			wantTypes: []proto.FileType{proto.TypeDir}, wantIs: fs.ErrNotExist, wantName: "nope",
		},
		{name: "slash in name", names: []string{"dir", "a/b"}, wantIs: fs.ErrInvalid},
		{name: "empty name", names: []string{""}, wantIs: fs.ErrInvalid},
		{name: "NUL in name", names: []string{"a\x00b"}, wantIs: fs.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.sample()
			c := dialClient(t, fk)
			got, err := c.LookupPath(t.Context(), fk.mountFH, tc.names)
			if tc.wantIs == nil && err != nil {
				t.Fatalf("LookupPath(%q) = %v", tc.names, err)
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("LookupPath(%q) error = %v, want %v", tc.names, err, tc.wantIs)
			}
			if tc.wantName != "" {
				var se *proto.StatusError
				if !errors.As(err, &se) || se.Name != tc.wantName || se.Op != "LOOKUP" || se.Version != "3" {
					t.Errorf("LookupPath(%q) error = %v, want a version 3 LOOKUP status error for %q", tc.names, err, tc.wantName)
				}
			}
			var names []string
			var types []proto.FileType
			for _, e := range got {
				names = append(names, e.Name)
				types = append(types, e.Attr.Type)
				if len(e.Handle) == 0 {
					t.Errorf("LookupPath(%q) entry %q has no handle", tc.names, e.Name)
				}
			}
			if !slices.Equal(names, tc.wantNames) || !slices.Equal(types, tc.wantTypes) {
				t.Errorf("LookupPath(%q) = %q %v, want %q %v", tc.names, names, types, tc.wantNames, tc.wantTypes)
			}
		})
	}
}

func TestLookupPathWithoutAttributes(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	fk.noAttrs = true
	c := dialClient(t, fk)
	got, err := c.LookupPath(t.Context(), fk.mountFH, []string{"dir", "inner.txt"})
	if err != nil {
		t.Fatalf("LookupPath() = %v", err)
	}
	if len(got) != 2 || got[1].Attr.Size != 5 || !bytes.Equal(got[1].Handle, s.inner.fh) {
		t.Errorf("LookupPath() = %+v, want the attributes of inner.txt from GETATTR", got)
	}
	// One GETATTR for the root during Dial and one for each name.
	if n := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR); n != 3 {
		t.Errorf("GETATTR calls = %d, want 3", n)
	}
}

func TestLookupPathAttrFailure(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	fk.noAttrs = true
	c := dialClient(t, fk)
	var once sync.Once
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply {
		var r reply
		once.Do(func() { r = fail(t, nfs3.NFSPROC3_GETATTR, nfs3.NFS3ERR_IO) })
		return r
	})
	got, err := c.LookupPath(t.Context(), fk.mountFH, []string{"a.txt"})
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Status != 5 || len(got) != 0 {
		t.Errorf("LookupPath() = %v, %v, want an I/O status error and no entries", got, err)
	}
}

// list reads the whole directory with the given page size, as the nfs layer
// does, and returns its entries.
func list(t *testing.T, c *Client, dir proto.Handle, maxBytes uint32) []proto.DirEntry {
	t.Helper()
	var (
		all    []proto.DirEntry
		cookie uint64
		verf   [8]byte
	)
	for range 50 {
		ents, next, eof, err := c.ReadDir(t.Context(), dir, cookie, verf, maxBytes)
		if err != nil {
			t.Fatalf("ReadDir(cookie %d) = %v", cookie, err)
		}
		all = append(all, ents...)
		if eof {
			return all
		}
		if len(ents) > 0 {
			cookie = ents[len(ents)-1].Cookie
		}
		verf = next
	}
	t.Fatal("ReadDir did not reach the end of the directory")
	return nil
}

func entryNames(ents []proto.DirEntry) []string {
	var names []string
	for _, e := range ents {
		names = append(names, e.Name)
	}
	return names
}

func TestReadDirPaging(t *testing.T) {
	t.Parallel()
	want := []string{"a.txt", "dir", "link", "big"}
	for _, size := range []int{0, 1, 2, 3, 6} {
		t.Run(fmt.Sprintf("page%d", size), func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			s := fk.sample()
			fk.pageSize = size
			c := dialClient(t, fk)
			got := list(t, c, fk.mountFH, 8192)
			if !slices.Equal(entryNames(got), want) {
				t.Fatalf("ReadDir names = %q, want %q", entryNames(got), want)
			}
			for _, e := range got {
				if e.Attr == nil || len(e.Handle) == 0 {
					t.Errorf("entry %q has attr %v and handle %q, want both", e.Name, e.Attr, e.Handle)
				}
			}
			if got[0].Attr.Type != proto.TypeRegular || got[1].Attr.Type != proto.TypeDir || got[2].Attr.Type != proto.TypeSymlink {
				t.Errorf("types = %v %v %v, want regular, directory, symlink", got[0].Attr.Type, got[1].Attr.Type, got[2].Attr.Type)
			}
			if !bytes.Equal(got[1].Handle, s.dir.fh) {
				t.Errorf("handle of dir = %q, want %q", got[1].Handle, s.dir.fh)
			}
			if n := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIR); n != 0 {
				t.Errorf("READDIR calls = %d, want 0 while READDIRPLUS works", n)
			}
		})
	}
}

func TestReadDirCookieAndVerifier(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	fk.pageSize = 3
	c := dialClient(t, fk)
	ents, next, eof, err := c.ReadDir(t.Context(), fk.mountFH, 0, [8]byte{}, 8192)
	if err != nil || eof {
		t.Fatalf("ReadDir() = eof %v, %v, want a first page that is not the last", eof, err)
	}
	if next != fk.verf {
		t.Errorf("ReadDir() verifier = %v, want %v", next, fk.verf)
	}
	// The page holds ".", ".." and the first child; the cookie is the one of
	// the last entry the server sent.
	if len(ents) != 1 || ents[0].Name != "a.txt" || ents[0].Cookie != 3 {
		t.Errorf("ReadDir() = %+v, want only a.txt with cookie 3", ents)
	}
}

func TestReadDirBadCookie(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	_, _, _, err := c.ReadDir(t.Context(), fk.mountFH, 3, [8]byte{9, 9, 9}, 8192)
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Status != proto.StatusBadCookie || se.Op != "READDIRPLUS" {
		t.Errorf("ReadDir(bad verifier) = %v, want a READDIRPLUS status error with %d", err, proto.StatusBadCookie)
	}
}

func TestReadDirErrors(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	c := dialClient(t, fk)
	_, _, _, err := c.ReadDir(t.Context(), s.file.fh, 0, [8]byte{}, 8192)
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Status != proto.StatusNotDir {
		t.Errorf("ReadDir(file) = %v, want a status error %d", err, proto.StatusNotDir)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestReadDirFallback(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	fk.noPlus = true
	fk.pageSize = 2
	var logs syncBuffer
	c := dialClient(t, fk, func(cfg *proto.Config) {
		cfg.Logger = logx.New(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	})
	want := []string{"a.txt", "dir", "link", "big"}
	for range 2 {
		got := list(t, c, fk.mountFH, 8192)
		if !slices.Equal(entryNames(got), want) {
			t.Fatalf("ReadDir names = %q, want %q", entryNames(got), want)
		}
		for _, e := range got {
			if e.Attr != nil || e.Handle != nil {
				t.Errorf("entry %q has attr %v and handle %q, want neither from READDIR", e.Name, e.Attr, e.Handle)
			}
		}
	}
	if n := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS); n != 1 {
		t.Errorf("READDIRPLUS calls = %d, want 1: the refusal is remembered", n)
	}
	if n := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIR); n < 4 {
		t.Errorf("READDIR calls = %d, want at least 4 for two listings", n)
	}
	if got := logs.String(); !strings.Contains(got, "READDIRPLUS") || !strings.Contains(got, "level=DEBUG") {
		t.Errorf("log = %q, want one debug line about READDIRPLUS", got)
	}
}

func TestReadDirFallbackError(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	fk.noPlus = true
	c := dialClient(t, fk)
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIR, func([]byte) reply {
		return fail(t, nfs3.NFSPROC3_READDIR, nfs3.NFS3ERR_BAD_COOKIE)
	})
	_, _, _, err := c.ReadDir(t.Context(), fk.mountFH, 0, [8]byte{}, 8192)
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Status != proto.StatusBadCookie || se.Op != "READDIR" {
		t.Errorf("ReadDir() = %v, want a READDIR status error with %d", err, proto.StatusBadCookie)
	}
}

func TestReadDirDropsInvalidNames(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	page := &nfs3.DirPage{Verf: fk.verf, EOF: true, Entries: []nfs3.DirEntry{
		{Name: ".", Cookie: 1},
		{Name: "..", Cookie: 2},
		{Name: "x", Cookie: 3, Handle: []byte("h1")},
		{Name: "a/b", Cookie: 4},
		{Name: "x", Cookie: 5},
		{Name: "y", Cookie: 6, Handle: []byte("h2")},
		{Name: "bad\x00", Cookie: 7},
	}}
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS, func([]byte) reply { return ok(t, page.ReaddirplusRes()) })
	ents, _, eof, err := c.ReadDir(t.Context(), fk.mountFH, 0, [8]byte{}, 8192)
	if err != nil || !eof {
		t.Fatalf("ReadDir() = eof %v, %v", eof, err)
	}
	if got := entryNames(ents); !slices.Equal(got, []string{"x", "y"}) {
		t.Errorf("ReadDir names = %q, want [x y]", got)
	}
	if got := ents[len(ents)-1].Cookie; got != 7 {
		t.Errorf("last cookie = %d, want 7, the cookie of the last entry the server sent", got)
	}
}

func TestReadDirSkipsPagesOfDroppedNames(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	calls := 0
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.READDIRPLUS3args](args)
		if err != nil {
			t.Errorf("args: %v", err)
		}
		calls++
		page := &nfs3.DirPage{Verf: fk.verf, Entries: []nfs3.DirEntry{{Name: ".", Cookie: uint64(a.Cookie) + 1}}}
		if calls == 3 {
			page.Entries = []nfs3.DirEntry{{Name: "z", Cookie: 9, Handle: []byte("h")}}
			page.EOF = true
		}
		return ok(t, page.ReaddirplusRes())
	})
	ents, _, eof, err := c.ReadDir(t.Context(), fk.mountFH, 0, [8]byte{}, 8192)
	if err != nil || !eof || len(ents) != 1 || ents[0].Name != "z" || calls != 3 {
		t.Errorf("ReadDir() = %+v, eof %v, %v after %d calls, want z after 3 calls", ents, eof, err, calls)
	}
}

func TestReadDirNoProgress(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	next := uint64(0)
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS, func([]byte) reply {
		next++
		page := &nfs3.DirPage{Verf: fk.verf, Entries: []nfs3.DirEntry{{Name: "..", Cookie: next}}}
		return ok(t, page.ReaddirplusRes())
	})
	_, _, _, err := c.ReadDir(t.Context(), fk.mountFH, 0, [8]byte{}, 8192)
	if !errors.Is(err, io.ErrNoProgress) {
		t.Errorf("ReadDir() = %v, want %v", err, io.ErrNoProgress)
	}
	if next != maxSkippedPages {
		t.Errorf("READDIRPLUS calls = %d, want %d", next, maxSkippedPages)
	}
}

func TestReadDirEmptyPageWithoutProgress(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS, func([]byte) reply {
		page := &nfs3.DirPage{Verf: fk.verf}
		return ok(t, page.ReaddirplusRes())
	})
	ents, _, eof, err := c.ReadDir(t.Context(), fk.mountFH, 5, [8]byte{}, 8192)
	if err != nil || eof || len(ents) != 0 {
		t.Errorf("ReadDir() = %v, eof %v, %v, want an empty page that is not the last", ents, eof, err)
	}
}

func TestReadDirCounts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		maxBytes uint32
		record   uint32
		want     uint32
	}{
		{name: "as asked", maxBytes: 8192, want: 8192},
		{name: "at least 1 KiB", maxBytes: 10, want: 1024},
		{name: "at most the record budget", maxBytes: 1 << 30, record: 16384, want: 16384 - headroom},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.sample()
			c := dialClient(t, fk, func(cfg *proto.Config) { cfg.MaxRecordSize = tc.record })
			var got [2]uint32
			fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS, func(args []byte) reply {
				a, err := nfs3.DecodeArgs[nfs3.READDIRPLUS3args](args)
				if err != nil {
					t.Errorf("args: %v", err)
					return reply{accept: 4}
				}
				got = [2]uint32{uint32(a.Dircount), uint32(a.Maxcount)}
				return ok(t, (&nfs3.DirPage{Verf: fk.verf, EOF: true}).ReaddirplusRes())
			})
			if _, _, _, err := c.ReadDir(t.Context(), fk.mountFH, 0, [8]byte{}, tc.maxBytes); err != nil {
				t.Fatalf("ReadDir() = %v", err)
			}
			if got != [2]uint32{tc.want, tc.want} {
				t.Errorf("dircount, maxcount = %v, want %d for both", got, tc.want)
			}
		})
	}
}

func TestReadLink(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	c := dialClient(t, fk)
	got, err := c.ReadLink(t.Context(), s.link.fh)
	if err != nil || got != "a.txt" {
		t.Errorf("ReadLink() = %q, %v, want a.txt", got, err)
	}
	if _, err := c.ReadLink(t.Context(), s.file.fh); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadLink(file) = %v, want %v", err, fs.ErrInvalid)
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		limit   uint32
		off     uint64
		n       uint32
		want    string
		wantEOF bool
	}{
		{name: "whole file", off: 0, n: 100, want: "hello world", wantEOF: true},
		{name: "middle", off: 2, n: 3, want: "llo"},
		{name: "ends exactly at the end", off: 6, n: 5, want: "world", wantEOF: true},
		{name: "capped by MaxRead", limit: 4, off: 0, n: 100, want: "hell"},
		{name: "past the end", off: 50, n: 10, want: "", wantEOF: true},
		{name: "nothing asked", off: 0, n: 0, want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			s := fk.sample()
			c := dialClient(t, fk, func(cfg *proto.Config) { cfg.MaxReadSize = tc.limit })
			data, eof, err := c.Read(t.Context(), s.file.fh, tc.off, tc.n)
			if err != nil || string(data) != tc.want || eof != tc.wantEOF {
				t.Errorf("Read(off %d, n %d) = %q, %v, %v, want %q, %v", tc.off, tc.n, data, eof, err, tc.want, tc.wantEOF)
			}
		})
	}
}

func TestReadStale(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	if _, _, err := c.Read(t.Context(), proto.Handle("gone"), 0, 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Read(stale) = %v, want %v", err, fs.ErrNotExist)
	}
}

func TestReadAt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		readCap int
		limit   uint32
		off     int64
		size    int
		want    string
		wantEOF bool
	}{
		{name: "exactly the file", off: 0, size: 11, want: "hello world", wantEOF: true},
		{name: "past the end", off: 0, size: 20, want: "hello world", wantEOF: true},
		{name: "inside the file", off: 2, size: 4, want: "llo "},
		{name: "short reads", readCap: 3, off: 0, size: 11, want: "hello world", wantEOF: true},
		{name: "short reads inside", readCap: 3, off: 1, size: 7, want: "ello wo"},
		{name: "small MaxRead", limit: 2, off: 0, size: 20, want: "hello world", wantEOF: true},
		{name: "offset at the end", off: 11, size: 4, want: "", wantEOF: true},
		{name: "offset beyond the end", off: 99, size: 4, want: "", wantEOF: true},
		{name: "empty buffer", off: 0, size: 0, want: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			s := fk.sample()
			fk.readCap = tc.readCap
			c := dialClient(t, fk, func(cfg *proto.Config) { cfg.MaxReadSize = tc.limit })
			f, err := c.Open(t.Context(), s.file.fh)
			if err != nil {
				t.Fatalf("Open() = %v", err)
			}
			p := make([]byte, tc.size)
			n, eof, err := f.ReadAt(t.Context(), p, tc.off)
			if err != nil || string(p[:n]) != tc.want || eof != tc.wantEOF {
				t.Errorf("ReadAt(%d bytes at %d) = %q, %v, %v, want %q, %v", tc.size, tc.off, p[:n], eof, err, tc.want, tc.wantEOF)
			}
			if err := f.Close(t.Context()); err != nil {
				t.Errorf("Close() = %v", err)
			}
		})
	}
}

func TestReadAtLargeFile(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	fk.readCap = 7
	c := dialClient(t, fk, func(cfg *proto.Config) { cfg.MaxReadSize = 16 })
	f, err := c.Open(t.Context(), s.big.fh)
	if err != nil {
		t.Fatalf("Open() = %v", err)
	}
	p := make([]byte, 100)
	n, eof, err := f.ReadAt(t.Context(), p, 0)
	if err != nil || n != 100 || !eof || !bytes.Equal(p, s.big.data) {
		t.Errorf("ReadAt() = %d, %v, %v, want the 100 bytes of the file and EOF", n, eof, err)
	}
}

func TestReadAtErrors(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	c := dialClient(t, fk)
	f, err := c.Open(t.Context(), s.file.fh)
	if err != nil {
		t.Fatalf("Open() = %v", err)
	}
	if _, _, err := f.ReadAt(t.Context(), make([]byte, 4), -1); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadAt(-1) = %v, want %v", err, fs.ErrInvalid)
	}
	gone, err := c.Open(t.Context(), proto.Handle("gone"))
	if err != nil {
		t.Fatalf("Open() = %v", err)
	}
	if n, _, err := gone.ReadAt(t.Context(), make([]byte, 4), 0); n != 0 || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadAt(stale) = %d, %v, want 0, %v", n, err, fs.ErrNotExist)
	}
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READ, func([]byte) reply {
		return ok(t, &nfs3.READ3res{Status: nfs3.NFS3_OK, Resok: &nfs3.READ3resok{}})
	})
	n, eof, err := f.ReadAt(t.Context(), make([]byte, 4), 0)
	if n != 0 || eof || !errors.Is(err, io.ErrNoProgress) {
		t.Errorf("ReadAt(empty replies) = %d, %v, %v, want 0, false, %v", n, eof, err, io.ErrNoProgress)
	}
}

func TestReadAtPartialThenError(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	s := fk.sample()
	fk.readCap = 4
	c := dialClient(t, fk)
	f, err := c.Open(t.Context(), s.file.fh)
	if err != nil {
		t.Fatalf("Open() = %v", err)
	}
	def := fk.handlerFor(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READ)
	calls := 0
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READ, func(args []byte) reply {
		calls++
		if calls == 3 {
			return fail(t, nfs3.NFSPROC3_READ, nfs3.NFS3ERR_IO)
		}
		return def(args)
	})
	p := make([]byte, 11)
	n, eof, err := f.ReadAt(t.Context(), p, 0)
	var se *proto.StatusError
	if n != 8 || eof || !errors.As(err, &se) || se.Status != 5 {
		t.Errorf("ReadAt() = %d, %v, %v, want 8 bytes, false and an I/O status error", n, eof, err)
	}
}

func TestNFSStatusText(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	c := dialClient(t, fk)
	_, err := c.GetAttr(t.Context(), proto.Handle("gone"))
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Text != "NFS3ERR_STALE" || !strings.Contains(err.Error(), "NFS3ERR_STALE") {
		t.Errorf("GetAttr(stale) = %v, want text NFS3ERR_STALE", err)
	}
}

// TestReadAtPieces covers a ReadAt larger than one READ, which is split into
// MaxRead pieces sent concurrently: the result stops at the first piece that
// failed or reached the end of the file.
func TestReadAtPieces(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		size    int
		failAt  uint64 // a READ at or after this offset fails with ACCES; 0 never fails
		cancel  bool
		nilCtx  bool
		wantN   int
		wantEOF bool
		wantErr error
	}{
		{name: "whole file", size: 100, wantN: 100, wantEOF: true},
		{name: "past the end", size: 250, wantN: 100, wantEOF: true},
		{name: "short of the end", size: 64, wantN: 64},
		{name: "middle piece fails", size: 100, failAt: 48, wantN: 48, wantErr: fs.ErrPermission},
		{name: "first piece fails", size: 100, failAt: 1, wantN: 0, wantErr: fs.ErrPermission},
		{name: "cancelled", size: 100, cancel: true, wantErr: context.Canceled},
		{name: "nil context", size: 100, nilCtx: true, wantN: 100, wantEOF: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			s := fk.sample()
			if tc.failAt > 0 {
				read := fk.handlerFor(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READ)
				fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READ, func(args []byte) reply {
					a, err := nfs3.DecodeArgs[nfs3.READ3args](args)
					if err == nil && uint64(a.Offset)+uint64(a.Count) > tc.failAt {
						return fail(t, nfs3.NFSPROC3_READ, nfs3.NFS3ERR_ACCES)
					}
					return read(args)
				})
			}
			c := dialClient(t, fk, func(cfg *proto.Config) { cfg.MaxReadSize = 16 })
			f, err := c.Open(t.Context(), s.big.fh)
			if err != nil {
				t.Fatalf("Open() = %v", err)
			}
			ctx := t.Context()
			if tc.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if tc.nilCtx {
				ctx = nil
			}
			p := make([]byte, tc.size)
			n, eof, err := f.ReadAt(ctx, p, 0)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || n > tc.wantN {
					t.Fatalf("ReadAt() = %d, %v, want at most %d bytes and %v", n, err, tc.wantN, tc.wantErr)
				}
			} else if err != nil || n != tc.wantN || eof != tc.wantEOF {
				t.Fatalf("ReadAt() = %d, %v, %v, want %d, %v", n, eof, err, tc.wantN, tc.wantEOF)
			}
			if !bytes.Equal(p[:n], s.big.data[:n]) {
				t.Errorf("ReadAt() data = %q, want %q", p[:n], s.big.data[:n])
			}
		})
	}
}
