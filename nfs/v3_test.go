package nfs

import (
	"bytes"
	"errors"
	"fmt"
	gofs "io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// v3Tree is the namespace the NFSv3 tests export.
func v3Tree() fstest.MapFS {
	root := fstest.MapFS{
		"hello.txt":     {Data: []byte("hello, world\n")},
		"big.bin":       {Data: patterned(300_000)},
		"sub/inner.txt": {Data: []byte("inner")},
		"link":          {Data: []byte("hello.txt"), Mode: gofs.ModeSymlink | 0o777},
		"dirlink":       {Data: []byte("sub"), Mode: gofs.ModeSymlink | 0o777},
	}
	for i := range 230 {
		root[fmt.Sprintf("many/f%03d", i)] = &fstest.MapFile{Data: []byte{byte(i)}}
	}
	return root
}

func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}

// dialV3 dials srv over TCP, pointing the portmapper lookup at the server
// itself, since a test cannot bind port 111.
func dialV3(t *testing.T, srv *nfstest.Server, o Options) (*FS, error) {
	t.Helper()
	o.portmapAddr = srv.Addr()
	fsys, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
	if err == nil {
		t.Cleanup(func() { _ = fsys.Close() })
	}
	return fsys, err
}

func mustDialV3(t *testing.T, srv *nfstest.Server, o Options) *FS {
	t.Helper()
	fsys, err := dialV3(t, srv, o)
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

func TestV3Negotiation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		srv          nfstest.Options
		versions     []string
		useMountPort bool
		want         string
		wantGetport  int
	}{
		{name: "vers=3 asks the portmapper once", srv: nfstest.Options{V3: true}, versions: []string{"3"}, want: "3", wantGetport: 1},
		{name: "mountport skips the portmapper", srv: nfstest.Options{V3: true}, versions: []string{"3"}, useMountPort: true, want: "3"},
		{name: "default order falls back to 3", srv: nfstest.Options{NoV4: true}, want: "3", wantGetport: 1},
		{name: "default order prefers v4", srv: nfstest.Options{V3: true}, want: "4.2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, v3Tree(), &tt.srv)
			o := Options{Versions: tt.versions}
			if tt.useMountPort {
				o.MountPort = int(srv.Port())
			}
			fsys := mustDialV3(t, srv, o)
			if got := fsys.Version(); got != tt.want {
				t.Errorf("Version() = %q, want %q", got, tt.want)
			}
			if tt.want == "3" {
				c := srv.Stats().Calls
				if c["pmap:GETPORT"] != tt.wantGetport || c["mount:MNT"] != 1 {
					t.Errorf("GETPORT %d, MNT %d; want %d, 1", c["pmap:GETPORT"], c["mount:MNT"], tt.wantGetport)
				}
			}
			if got, err := fsys.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
				t.Errorf("ReadFile = %q, %v", got, err)
			}
		})
	}
}

func TestV3DialErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		srv      nfstest.Options
		export   string
		wantIs   error
		wantText string
	}{
		{name: "mount service not registered", srv: nfstest.Options{V3: true, NoMountV3: true}, export: "/export", wantIs: proto.ErrVersionUnsupported, wantText: "offers none of the versions"},
		{name: "missing export", srv: nfstest.Options{V3: true}, export: "/nope", wantIs: gofs.ErrNotExist},
		{name: "no AUTH_SYS", srv: nfstest.Options{V3: true, MountFlavors: []int32{6}}, export: "/export", wantText: "AUTH_SYS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, v3Tree(), &tt.srv)
			o := Options{Versions: []string{"3"}, portmapAddr: srv.Addr()}
			fsys, err := dialOptions(t.Context(), srv.Addr(), tt.export, &o)
			if err == nil {
				_ = fsys.Close()
				t.Fatal("Dial succeeded")
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("err = %v, want it to wrap %v", err, tt.wantIs)
			}
			if !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("err = %q, want it to contain %q", err, tt.wantText)
			}
		})
	}
}

func TestV3FSTest(t *testing.T) {
	t.Parallel()
	root := fstest.MapFS{
		"a.txt":         {Data: []byte("a")},
		"dir/b.txt":     {Data: []byte("bb")},
		"dir/sub/c.txt": {Data: bytes.Repeat([]byte("c"), 200_000)},
	}
	srv := nfstest.NewServer(t, root, &nfstest.Options{V3: true, NoV4: true})
	fsys := mustDialV3(t, srv, Options{})
	if err := fstest.TestFS(fsys, "a.txt", "dir/b.txt", "dir/sub/c.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestV3ReadDir(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		srv  nfstest.Options
	}{
		{name: "readdirplus pages", srv: nfstest.Options{V3: true, ReaddirMax: 25}},
		{name: "readdir fallback", srv: nfstest.Options{V3: true, ReaddirMax: 25, NoReaddirplus: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, v3Tree(), &tt.srv)
			fsys := mustDialV3(t, srv, Options{Versions: []string{"3"}})
			ents, err := fsys.ReadDir("many")
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range ents {
				names = append(names, e.Name())
				info, err := e.Info()
				if err != nil || info.Size() != 1 || info.Name() != e.Name() {
					t.Fatalf("Info(%s) = %v, %v", e.Name(), info, err)
				}
			}
			if len(names) != 230 || !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != 230 {
				t.Errorf("got %d entries (sorted %v), want 230 distinct", len(names), slices.IsSorted(names))
			}
			if got := srv.Stats().Calls; tt.srv.NoReaddirplus && got["v3:READDIR"] == 0 {
				t.Errorf("no READDIR call: %v", got)
			}
		})
	}
}

func TestV3ReadLarge(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, v3Tree(), &nfstest.Options{V3: true, NoV4: true, MaxRead: 32 << 10})
	fsys := mustDialV3(t, srv, Options{})
	want := patterned(300_000)
	got, err := fsys.ReadFile("big.bin")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ReadFile: %d bytes, %v", len(got), err)
	}
	f, err := fsys.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // test
	ra, ok := f.(interface {
		ReadAt([]byte, int64) (int, error)
	})
	if !ok {
		t.Fatal("file has no ReadAt")
	}
	buf := make([]byte, 100_000)
	n, err := ra.ReadAt(buf, 123_456)
	if n != len(buf) || err != nil || !bytes.Equal(buf, want[123_456:223_456]) {
		t.Errorf("ReadAt = %d, %v", n, err)
	}
	n, err = ra.ReadAt(buf, 250_000)
	if n != 50_000 || err == nil || !bytes.Equal(buf[:n], want[250_000:]) {
		t.Errorf("ReadAt at the end = %d, %v", n, err)
	}
}

func TestV3Symlinks(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, v3Tree(), &nfstest.Options{V3: true, NoV4: true})
	fsys := mustDialV3(t, srv, Options{})
	// The package follows links in Stat, Open and ReadFile and has no Lstat
	// or ReadLink; the link itself shows in the type of its directory entry.
	info, err := fsys.Stat("link")
	if err != nil || info.Mode().Type() != 0 || info.Size() != 13 {
		t.Errorf("Stat(link) = %v, %v", info, err)
	}
	if got, err := fsys.ReadFile("dirlink/inner.txt"); err != nil || string(got) != "inner" {
		t.Errorf("ReadFile through a directory link = %q, %v", got, err)
	}
	ents, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() == "link" && e.Type()&gofs.ModeSymlink == 0 {
			t.Errorf("entry link has type %v, want symlink", e.Type())
		}
	}
}

func TestV3Faults(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		fault func(*nfstest.Faults)
	}{
		{name: "jukebox on READ", fault: func(f *nfstest.Faults) { f.JukeboxProc("v3:READ", 2) }},
		{name: "dropped READ reconnects", fault: func(f *nfstest.Faults) { f.DropProc("v3:READ", 1) }},
		{name: "dropped READ twice", fault: func(f *nfstest.Faults) { f.DropProc("v3:READ", 2) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var faults nfstest.Faults
			srv := nfstest.NewServer(t, v3Tree(), &nfstest.Options{V3: true, NoV4: true, Faults: &faults})
			fsys := mustDialV3(t, srv, Options{RetryTimeout: 20 * time.Second})
			tt.fault(&faults)
			got, err := fsys.ReadFile("hello.txt")
			if err != nil || string(got) != "hello, world\n" {
				t.Fatalf("ReadFile = %q, %v", got, err)
			}
		})
	}
}

func TestV3Version(t *testing.T) {
	t.Parallel()
	root := fstest.MapFS{"f": {Data: []byte("one"), ModTime: time.Unix(1_700_000_000, 0)}}
	srv := nfstest.NewServer(t, root, &nfstest.Options{V3: true, NoV4: true})
	fsys := mustDialV3(t, srv, Options{})
	version := func() string {
		t.Helper()
		info, err := fsys.Stat("f")
		if err != nil {
			t.Fatal(err)
		}
		return fs.Version(info)
	}
	before := version()
	if before == "" {
		t.Fatal("empty version")
	}
	// The fake reports ctime equal to mtime, so a change shows when the
	// modification time moves.
	srv.Update(func() { root["f"] = &fstest.MapFile{Data: []byte("two"), ModTime: time.Unix(1_700_000_100, 0)} })
	if after := version(); after == before {
		t.Errorf("version unchanged after the file changed: %q", after)
	}
}

func TestV3CloseUnmounts(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, v3Tree(), &nfstest.Options{V3: true, NoV4: true})
	fsys := mustDialV3(t, srv, Options{})
	if err := fsys.Close(); err != nil {
		t.Fatal(err)
	}
	if got := srv.Stats().Calls["mount:UMNT"]; got != 1 {
		t.Errorf("UMNT calls = %d, want 1", got)
	}
}
