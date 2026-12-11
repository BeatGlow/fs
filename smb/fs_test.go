package smb

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// testTree is the share served by the fake server.
func testTree() fstest.MapFS {
	big := strings.Repeat("0123456789abcdef", 20000) // 320000 bytes: five READs
	m := fstest.MapFS{
		"hello.txt":        {Data: []byte("hello, world\n")},
		"big.bin":          {Data: []byte(big)},
		"dir/a.txt":        {Data: []byte("a\n")},
		"dir/b.txt":        {Data: []byte("b\n")},
		"dir/sub/deep.txt": {Data: []byte("deep\n")},
		"a/b/c/d/e/f.txt":  {Data: []byte("f\n")},
		"empty":            {Mode: gofs.ModeDir | 0o755},
		"ünïcödé.txt":      {Data: []byte("unicode\n")},
		"links/rel":        {Data: []byte("../hello.txt"), Mode: gofs.ModeSymlink},
		"links/dir":        {Data: []byte("../dir"), Mode: gofs.ModeSymlink},
		"links/escape":     {Data: []byte("../../etc/passwd"), Mode: gofs.ModeSymlink},
		"links/abs":        {Data: []byte("/etc/passwd"), Mode: gofs.ModeSymlink},
		"links/sub/up":     {Data: []byte("../../dir/a.txt"), Mode: gofs.ModeSymlink},
	}
	// chain/l0 reaches hello.txt after 41 links, one more than the client
	// follows; chain/l1 after 40. (MapFS cannot hold a real loop: it
	// recurses until the stack overflows.)
	for i := range 41 {
		target := fmt.Sprintf("l%d", i+1)
		if i == 40 {
			target = "../hello.txt"
		}
		m[fmt.Sprintf("chain/l%d", i)] = &fstest.MapFile{Data: []byte(target), Mode: gofs.ModeSymlink}
	}
	for _, f := range m {
		f.ModTime = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	}
	return m
}

// dialFake starts a fake server sharing tree as "share" and dials it.
func dialFake(t *testing.T, opts smbtest.Options, tree gofs.FS) (*FS, *smbtest.Server) {
	t.Helper()
	if opts.Shares == nil {
		opts.Shares = map[string]gofs.FS{"share": tree}
	}
	if opts.Credits == 0 {
		opts.Credits = 64
	}
	srv, err := smbtest.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share", WithAllowUnsigned())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

func TestFakeTestFS(t *testing.T) {
	t.Parallel()
	tree := testTree()
	for name := range tree {
		if strings.HasPrefix(name, "links/") || strings.HasPrefix(name, "chain/") || name == "big.bin" {
			delete(tree, name)
		}
	}
	// TestFS reads files in tiny pieces; 70000 bytes still span two READs.
	tree["mid.bin"] = &fstest.MapFile{Data: []byte(strings.Repeat("x", 70000))}
	for _, batch := range []int{0, 2} {
		f, _ := dialFake(t, smbtest.Options{DirBatch: batch}, tree)
		if err := fstest.TestFS(f, "hello.txt", "mid.bin", "dir/sub/deep.txt", "a/b/c/d/e/f.txt", "ünïcödé.txt"); err != nil {
			t.Errorf("DirBatch %d: %v", batch, err)
		}
	}
}

// TestReadOnlyOps walks the share and reads every file, then checks that
// the server saw only read-only requests.
func TestReadOnlyOps(t *testing.T) {
	t.Parallel()
	f, srv := dialFake(t, smbtest.Options{}, testTree())
	err := gofs.WalkDir(f, ".", func(p string, d gofs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&gofs.ModeSymlink != 0 {
			return err
		}
		_, err = f.ReadFile(p)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.ReadFile("links/rel")
	_ = f.Close()
	allowed := map[uint16]bool{
		smbtest.CommandNegotiate: true, smbtest.CommandSessionSetup: true, smbtest.CommandLogoff: true,
		smbtest.CommandTreeConnect: true, smbtest.CommandTreeDisconnect: true, smbtest.CommandCreate: true,
		smbtest.CommandClose: true, smbtest.CommandRead: true, smbtest.CommandQueryDirectory: true,
		smbtest.CommandQueryInfo: true,
	}
	const readAccess = wire.AccessReadData | wire.AccessReadAttributes | wire.AccessSynchronize
	creates := 0
	for _, r := range srv.Requests() {
		if !allowed[r.Command] {
			t.Errorf("command %#x sent", r.Command)
		}
		if r.Command != smbtest.CommandCreate {
			continue
		}
		creates++
		if r.DesiredAccess&^readAccess != 0 || r.DesiredAccess == 0 {
			t.Errorf("CREATE %q with access %#x", r.Name, r.DesiredAccess)
		}
		if r.CreateDisposition != wire.FileOpen || r.OplockLevel != 0 || r.CreateContexts != 0 {
			t.Errorf("CREATE %q: disposition %d, oplock %d, %d contexts", r.Name, r.CreateDisposition, r.OplockLevel, r.CreateContexts)
		}
	}
	if creates == 0 {
		t.Error("no CREATE seen")
	}
}

// roundTrips runs op and counts the frames it sent, not counting frames
// that hold only a CLOSE (sent without waiting).
func roundTrips(t *testing.T, srv *smbtest.Server, op func() error) int {
	t.Helper()
	before := len(srv.Requests())
	if err := op(); err != nil {
		t.Fatal(err)
	}
	frames := map[int]bool{}
	for _, r := range srv.Requests()[before:] {
		if r.Command != smbtest.CommandClose {
			frames[r.Frame] = true
		}
	}
	return len(frames)
}

func TestRoundTrips(t *testing.T) {
	t.Parallel()
	f, srv := dialFake(t, smbtest.Options{}, testTree())
	ctx := t.Context()
	tests := []struct {
		name string
		op   func() error
		want int
	}{
		{"stat root file", func() error { _, err := f.StatContext(ctx, "hello.txt"); return err }, 1},
		{"stat deep file", func() error { _, err := f.StatContext(ctx, "a/b/c/d/e/f.txt"); return err }, 1},
		{"stat missing", func() error { _, err := f.StatContext(ctx, "a/b/nope"); return ignoreNotExist(err) }, 1},
		{"list small dir", func() error { _, err := f.ReadDirContext(ctx, "dir"); return err }, 1},
		{"list root", func() error { _, err := f.ReadDirContext(ctx, "."); return err }, 1},
		{"stat through link", func() error { _, err := f.StatContext(ctx, "links/rel"); return err }, 2},
		{"open", func() error {
			file, err := f.OpenContext(ctx, "hello.txt")
			if err == nil {
				err = file.Close()
			}
			return err
		}, 1},
	}
	for _, tt := range tests {
		// Not parallel: frames are counted on one shared server.
		if got := roundTrips(t, srv, tt.op); got != tt.want {
			t.Errorf("%s: %d round trips, want %d", tt.name, got, tt.want)
		}
	}
}

func ignoreNotExist(err error) error {
	if errors.Is(err, gofs.ErrNotExist) {
		return nil
	}
	return err
}

func TestErrors(t *testing.T) {
	t.Parallel()
	fail := func(r smbtest.Request) uint32 {
		if r.Command != smbtest.CommandCreate {
			return 0
		}
		switch r.Name {
		case "denied":
			return uint32(wire.StatusAccessDenied)
		case "sharing":
			return uint32(wire.StatusSharingViolation)
		case "dfs":
			return uint32(wire.StatusPathNotCovered)
		case "odd":
			return 0xC0009999
		}
		return 0
	}
	f, _ := dialFake(t, smbtest.Options{Fail: fail}, testTree())
	tests := []struct {
		name string
		want error
	}{
		{"missing", gofs.ErrNotExist},
		{"dir/missing/x", gofs.ErrNotExist},
		{"hello.txt/x", gofs.ErrNotExist},
		{"denied", gofs.ErrPermission},
		{"sharing", gofs.ErrPermission},
		{"dfs", errors.ErrUnsupported},
		{`a\b`, gofs.ErrInvalid},
		{"a:b", gofs.ErrInvalid},
		{"a\x00b", gofs.ErrInvalid},
		{"/abs", gofs.ErrInvalid},
		{"a/../b", gofs.ErrInvalid},
		{"bad\xffutf8", gofs.ErrInvalid},
		{"links/escape", gofs.ErrInvalid},
		{"links/abs", gofs.ErrInvalid},
		{"chain/l0", gofs.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := f.Stat(tt.name)
			if !errors.Is(err, tt.want) {
				t.Errorf("Stat(%q) = %v, want %v", tt.name, err, tt.want)
			}
			var pe *gofs.PathError
			if !errors.As(err, &pe) || pe.Path != tt.name {
				t.Errorf("Stat(%q) = %#v, want a PathError for the name", tt.name, err)
			}
		})
	}
	_, err := f.Stat("odd")
	var se *Error
	if !errors.As(err, &se) || se.Status != 0xC0009999 || se.Op != "CREATE" {
		t.Errorf("Stat(odd) = %v, want *Error with the status", err)
	}
	if _, err := f.ReadFile("dir"); err == nil {
		t.Error("ReadFile(dir) succeeded")
	}
	if _, err := f.ReadDir("hello.txt"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("ReadDir(file) = %v", err)
	}
}

func TestSymlinks(t *testing.T) {
	t.Parallel()
	f, _ := dialFake(t, smbtest.Options{}, testTree())
	reads := map[string]string{
		"links/rel":       "hello, world\n",
		"links/dir/a.txt": "a\n",
		"links/sub/up":    "a\n",
		"chain/l1":        "hello, world\n",
	}
	for name, want := range reads {
		b, err := f.ReadFile(name)
		if err != nil || string(b) != want {
			t.Errorf("ReadFile(%q) = %q, %v; want %q", name, b, err, want)
		}
	}
	fi, err := f.Stat("links/dir")
	if err != nil || !fi.IsDir() || fi.Name() != "dir" {
		t.Errorf("Stat(links/dir) = %v, %v", fi, err)
	}
	ents, err := f.ReadDir("links")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "sub" && e.Type() != gofs.ModeSymlink {
			t.Errorf("%s: type %v, want symlink", e.Name(), e.Type())
		}
		if a, ok := mustInfo(t, e).Sys().(*Attr); !ok || (e.Name() != "sub" && a.ReparseTag != ReparseTagSymlink) {
			t.Errorf("%s: Sys %#v", e.Name(), a)
		}
	}
	sub, err := f.Sub("links")
	if err != nil {
		t.Fatal(err)
	}
	// links/rel leads to hello.txt, outside the Sub root.
	if b, err := gofs.ReadFile(sub, "rel"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Sub(links) rel = %q, %v; want ErrInvalid", b, err)
	}
	sub, err = f.Sub("links/dir")
	if err != nil {
		t.Fatal(err)
	}
	// links/dir is a link itself: the Sub root moves to dir.
	if b, err := gofs.ReadFile(sub, "a.txt"); err != nil || string(b) != "a\n" {
		t.Errorf("Sub(links/dir) a.txt = %q, %v", b, err)
	}
}

// TestSymlinkConfinement checks that links stay in the URL path and that
// their targets pass the checks caller paths do.
func TestSymlinkConfinement(t *testing.T) {
	t.Parallel()
	tree := testTree()
	tree["music/song.mp3"] = &fstest.MapFile{Data: []byte("song")}
	tree["music/ok"] = &fstest.MapFile{Data: []byte("song.mp3"), Mode: gofs.ModeSymlink}
	tree["music/private"] = &fstest.MapFile{Data: []byte("../hello.txt"), Mode: gofs.ModeSymlink}
	tree["music/stream"] = &fstest.MapFile{Data: []byte("song.mp3:secret"), Mode: gofs.ModeSymlink}
	f, srv := dialFake(t, smbtest.Options{}, tree)
	m, err := Dial(t.Context(), "smb://"+srv.Addr()+"/share/music", WithAllowUnsigned())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	h := dialHost(t, srv, "")
	hs, err := h.Sub("share/music")
	if err != nil {
		t.Fatal(err)
	}
	hm := hs.(*FS)
	tests := []struct {
		fsys *FS
		name string
		want string // content; "" for ErrInvalid
	}{
		{m, "ok", "song"},
		{m, "private", ""},
		{f, "music/private", "hello, world\n"},
		{m, "stream", ""},
		{f, "music/stream", ""},
		{hm, "ok", "song"},
		{hm, "private", ""},
		{h, "share/music/private", "hello, world\n"},
	}
	for _, tt := range tests {
		b, err := tt.fsys.ReadFile(tt.name)
		if tt.want == "" {
			if !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("ReadFile(%q) = %q, %v; want ErrInvalid", tt.name, b, err)
			}
			continue
		}
		if err != nil || string(b) != tt.want {
			t.Errorf("ReadFile(%q) = %q, %v; want %q", tt.name, b, err, tt.want)
		}
	}
}

func mustInfo(t *testing.T, e gofs.DirEntry) gofs.FileInfo {
	t.Helper()
	fi, err := e.Info()
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestIdentity(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		opts       smbtest.Options
		wantID     bool
		zeroChange bool
	}{
		{"default", smbtest.Options{VolumeSerial: 0xABCD}, true, false},
		{"zero file ids", smbtest.Options{ZeroFileIDs: true}, false, false},
		{"zero change time", smbtest.Options{ZeroChangeTime: true}, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, _ := dialFake(t, tt.opts, testTree())
			fi, err := f.Stat("hello.txt")
			if err != nil {
				t.Fatal(err)
			}
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			var listed gofs.FileInfo
			for _, e := range ents {
				if e.Name() == "hello.txt" {
					listed = mustInfo(t, e)
				}
			}
			for _, info := range []gofs.FileInfo{fi, listed} {
				id, _ := fs.FileID(info)
				switch {
				case tt.wantID && !strings.HasPrefix(id, "smb:"):
					t.Errorf("FileID = %q", id)
				case !tt.wantID && id != "":
					t.Errorf("FileID = %q, want empty for file id 0", id)
				}
				if tt.opts.VolumeSerial != 0 && !strings.HasPrefix(id, "smb:abcd:") {
					t.Errorf("FileID = %q, want volume serial abcd", id)
				}
				v := fs.Version(info)
				parts := strings.Split(v, ":")
				if len(parts) != 4 || parts[0] != "smb1" || parts[3] != "13" {
					t.Errorf("Version = %q", v)
				}
				if tt.zeroChange != (len(parts) == 4 && parts[2] == "0") {
					t.Errorf("Version = %q, zero change time %v", v, tt.zeroChange)
				}
				a := info.Sys().(*Attr)
				if tt.zeroChange != a.ChangeTime.IsZero() || a.EndOfFile != 13 || info.Mode() != 0o444 {
					t.Errorf("Attr = %+v, mode %v", a, info.Mode())
				}
			}
			id1, _ := fs.FileID(fi)
			id2, _ := fs.FileID(listed)
			if id1 != id2 {
				t.Errorf("Stat FileID %q != listing FileID %q", id1, id2)
			}
		})
	}
}

func TestFileReads(t *testing.T) {
	t.Parallel()
	tree := testTree()
	want := tree["big.bin"].Data
	f, _ := dialFake(t, smbtest.Options{}, tree)
	file, err := f.OpenContext(t.Context(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	r := file.(*File)
	if r.PreferredReadSize() != DefaultReadAhead {
		t.Errorf("PreferredReadSize = %d", r.PreferredReadSize())
	}
	buf := make([]byte, 100)
	if n, err := r.ReadAt(buf, int64(len(want)-50)); n != 50 || !errors.Is(err, io.EOF) || string(buf[:50]) != string(want[len(want)-50:]) {
		t.Errorf("ReadAt at end = %d, %v", n, err)
	}
	if n, err := r.ReadAt(buf, int64(len(want))+10); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("ReadAt past end = %d, %v", n, err)
	}
	if _, err := r.Seek(-10, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(r); err != nil || string(b) != string(want[len(want)-10:]) {
		t.Errorf("tail = %q, %v", b, err)
	}
	if _, err := r.Seek(-1, io.SeekStart); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Seek(-1) = %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	if _, err := r.Read(buf); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Read after Close = %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("hello.txt"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after FS Close = %v", err)
	}
}

func TestDial(t *testing.T) {
	t.Parallel()
	srv, err := smbtest.NewServer(smbtest.Options{Credits: 64, DenyAnonymous: true, Shares: map[string]gofs.FS{"share": testTree()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	open, err := smbtest.NewServer(smbtest.Options{Credits: 64, Shares: map[string]gofs.FS{"share": testTree()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = open.Close() })
	tests := []struct {
		url  string
		want error
	}{
		{"smb://" + srv.Addr() + "/share", ErrAuth},
		{"smb://" + open.Addr() + "/nope", gofs.ErrNotExist},
		{"smb://" + open.Addr() + "/share/hello.txt", nil},
		{"smb://" + open.Addr() + "/share/missing", gofs.ErrNotExist},
		{"smb://user@" + open.Addr() + "/share", ErrAuth},
		{"smb://" + open.Addr() + "/share?x=1", nil},
		{"smb://" + open.Addr() + "/share?timeout=-1s", gofs.ErrInvalid},
		{"smb:///share", nil},
		{"http://" + open.Addr() + "/share", nil},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			t.Parallel()
			f, err := Dial(t.Context(), tt.url, WithAllowUnsigned())
			if err == nil {
				_ = f.Close()
				t.Fatalf("Dial(%q) succeeded", tt.url)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Dial(%q) = %v, want %v", tt.url, err, tt.want)
			}
			if strings.HasSuffix(tt.url, "/nope") && !strings.Contains(err.Error(), `share "nope"`) {
				t.Errorf("Dial(%q) = %v, want the share named", tt.url, err)
			}
		})
	}
	f, err := fs.Open(t.Context(), "smb://"+open.Addr()+"/share/dir", WithAllowUnsigned())
	if err != nil {
		t.Fatalf("fs.Open: %v", err)
	}
	defer func() { _ = f.(io.Closer).Close() }()
	if f.Type() != "smb" {
		t.Errorf("Type = %q", f.Type())
	}
	if b, err := gofs.ReadFile(f, "sub/deep.txt"); err != nil || string(b) != "deep\n" {
		t.Errorf("deep.txt = %q, %v", b, err)
	}
}

func TestFSMisc(t *testing.T) {
	t.Parallel()
	f, _ := dialFake(t, smbtest.Options{}, testTree())
	ti, err := f.StatTyped("hello.txt")
	if err != nil || ti.FSType() != "smb" || !strings.Contains(fmt.Sprint(ti), "hello.txt") {
		t.Errorf("StatTyped = %v, %v", ti, err)
	}
	ents, err := f.ReadDir("dir")
	if err != nil || len(ents) != 3 || !strings.Contains(fmt.Sprint(ents[0]), "a.txt") {
		t.Errorf("ReadDir(dir) = %v, %v", ents, err)
	}
	for _, name := range []string{"hello.txt", "missing", "a:b"} {
		if _, err := f.Sub(name); err == nil {
			t.Errorf("Sub(%q) succeeded", name)
		}
	}
	if s, err := f.Sub("."); err != nil || s != gofs.FS(f) {
		t.Errorf("Sub(.) = %v, %v", s, err)
	}
	d, err := f.Open("dir")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.(*File).ReadAt(make([]byte, 1), 0); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadAt(dir) = %v", err)
	}
	if _, err := d.Read(make([]byte, 1)); err == nil {
		t.Error("Read(dir) succeeded")
	}
	if _, err := d.(*File).Seek(0, io.SeekStart); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Seek(dir) = %v", err)
	}
	_ = d.Close()
	if _, err := d.Stat(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v", err)
	}
	file, err := f.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if _, err := file.(*File).ReadDir(-1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadDir(file) = %v", err)
	}
	if _, err := file.(*File).ReadAt(make([]byte, 1), -1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadAt(-1) = %v", err)
	}
	if _, err := file.(*File).Seek(0, 7); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Seek whence 7 = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.StatContext(ctx, "hello.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("Stat with cancelled ctx = %v", err)
	}
	for _, raw := range []string{"smb://[::1", "ftp://host/share"} {
		if _, err := Dial(t.Context(), raw); err == nil || strings.Contains(err.Error(), raw) {
			t.Errorf("Dial(%q) = %v", raw, err)
		}
	}
}

func TestErrorIs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status wire.Status
		want   error
	}{
		{wire.StatusLogonFailure, ErrAuth},
		{wire.StatusAccountLockedOut, ErrAuth},
		{wire.StatusPasswordExpired, ErrAuth},
		{wire.StatusBadNetworkName, gofs.ErrNotExist},
		{wire.StatusNotADirectory, gofs.ErrNotExist},
		{wire.StatusNetworkAccessDenied, gofs.ErrPermission},
		{wire.StatusObjectNameInvalid, gofs.ErrInvalid},
		{wire.StatusNotSupported, errors.ErrUnsupported},
	}
	for _, tt := range tests {
		e := &Error{Op: "CREATE", Status: uint32(tt.status)}
		if !errors.Is(e, tt.want) {
			t.Errorf("%v does not match %v", e, tt.want)
		}
		if errors.Is(e, io.EOF) {
			t.Errorf("%v matches io.EOF", e)
		}
	}
	if errors.Is(&Error{Status: uint32(wire.StatusAccessDenied)}, ErrAuth) {
		t.Error("ACCESS_DENIED matches ErrAuth outside login")
	}
}
