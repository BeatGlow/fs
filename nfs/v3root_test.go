package nfs

import (
	"errors"
	gofs "io/fs"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
)

// v3RootServer is a v3 server that refuses MNT of "/" and exports
// /export (the whole tree) next to /srv/data and /srv/many.
func v3RootServer(t *testing.T, o nfstest.Options) *nfstest.Server {
	t.Helper()
	o.V3 = true
	o.Exports = map[string]string{"/srv/data": "sub", "/srv/many": "many"}
	return nfstest.NewServer(t, v3Tree(), &o)
}

// dialV3Root dials the server root over NFSv3 the way nfs://host/ does.
func dialV3Root(t *testing.T, srv *nfstest.Server, urlPath string) *FS {
	t.Helper()
	o := Options{Versions: []string{"3"}, portmapAddr: srv.Addr()}
	fsys, err := dialOptions(t.Context(), srv.Addr(), urlPath, &o)
	if err != nil {
		t.Fatalf("dial %q: %v", urlPath, err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return fsys
}

func entryNames(ents []gofs.DirEntry) []string {
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name()
	}
	return names
}

func TestV3RootListsExports(t *testing.T) {
	t.Parallel()
	srv := v3RootServer(t, nfstest.Options{})
	fsys := dialV3Root(t, srv, "/")

	tests := []struct {
		dir  string
		want []string
	}{
		{".", []string{"export", "srv"}},
		{"srv", []string{"data", "many"}},
		{"export", nil}, // the real tree: checked by name below
		{"srv/data", []string{"inner.txt"}},
	}
	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			t.Parallel()
			ents, err := fsys.ReadDir(tt.dir)
			if err != nil {
				t.Fatal(err)
			}
			got := entryNames(ents)
			if tt.want == nil {
				if !slices.Contains(got, "hello.txt") {
					t.Errorf("ReadDir(%q) = %v, want it to hold hello.txt", tt.dir, got)
				}
				return
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("ReadDir(%q) = %v, want %v", tt.dir, got, tt.want)
			}
		})
	}
}

func TestV3RootStat(t *testing.T) {
	t.Parallel()
	srv := v3RootServer(t, nfstest.Options{})
	fsys := dialV3Root(t, srv, "/")

	tests := []struct {
		name      string
		isDir     bool
		wantErr   error
		otherFS   bool // the file ID carries the fsid prefix
		wantSize  int64
		checkSize bool
	}{
		{name: ".", isDir: true},
		{name: "srv", isDir: true},
		{name: "export", isDir: true, otherFS: true},
		{name: "srv/data", isDir: true, otherFS: true},
		{name: "export/hello.txt", otherFS: true, wantSize: 13, checkSize: true},
		{name: "srv/data/inner.txt", otherFS: true, wantSize: 5, checkSize: true},
		{name: "missing", wantErr: gofs.ErrNotExist},
		{name: "srv/missing", wantErr: gofs.ErrNotExist},
		{name: "srv/data/missing", wantErr: gofs.ErrNotExist},
		{name: "export/missing", wantErr: gofs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi, err := fsys.Stat(tt.name)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Stat(%q) error = %v, want %v", tt.name, err, tt.wantErr)
				}
				if _, err := fsys.Open(tt.name); !errors.Is(err, tt.wantErr) {
					t.Errorf("Open(%q) error = %v, want %v", tt.name, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fi.IsDir() != tt.isDir {
				t.Errorf("IsDir() = %v, want %v", fi.IsDir(), tt.isDir)
			}
			if tt.isDir && fi.Mode().Perm() == 0 {
				t.Errorf("Mode() = %v, want permission bits", fi.Mode())
			}
			if tt.checkSize && fi.Size() != tt.wantSize {
				t.Errorf("Size() = %d, want %d", fi.Size(), tt.wantSize)
			}
			id, ok := fi.(fs.IdentityInfo)
			if !ok {
				t.Fatal("FileInfo has no file ID")
			}
			if got := strings.Contains(id.FileID(), ":"); got != tt.otherFS {
				t.Errorf("FileID() = %q, prefixed with an fsid = %v, want %v", id.FileID(), got, tt.otherFS)
			}
		})
	}
}

func TestV3RootRead(t *testing.T) {
	t.Parallel()
	srv := v3RootServer(t, nfstest.Options{})
	fsys := dialV3Root(t, srv, "/")

	tests := []struct {
		name string
		want string
	}{
		{"export/hello.txt", "hello, world\n"},
		{"export/sub/inner.txt", "inner"},
		{"export/link", "hello, world\n"},
		{"srv/data/inner.txt", "inner"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := fsys.ReadFile(tt.name)
			if err != nil || string(got) != tt.want {
				t.Errorf("ReadFile(%q) = %q, %v; want %q", tt.name, got, err, tt.want)
			}
		})
	}
	for _, name := range []string{".", "srv"} {
		if _, err := fsys.ReadFile(name); err == nil {
			t.Errorf("ReadFile(%q) of a pseudo directory succeeded", name)
		}
	}
}

func TestV3RootWalk(t *testing.T) {
	t.Parallel()
	srv := v3RootServer(t, nfstest.Options{})
	fsys := dialV3Root(t, srv, "/")
	var files int
	err := gofs.WalkDir(fsys, "srv", func(_ string, d gofs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files++
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := 1 + 230; files != want {
		t.Errorf("WalkDir(srv) saw %d files, want %d", files, want)
	}
}

func TestV3RootUnmount(t *testing.T) {
	t.Parallel()
	srv := v3RootServer(t, nfstest.Options{})
	o := Options{Versions: []string{"3"}, portmapAddr: srv.Addr()}
	fsys, err := dialOptions(t.Context(), srv.Addr(), "/", &o)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := fsys.Stat("srv/data/inner.txt"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fsys.Stat("srv"); err != nil {
		t.Fatal(err)
	}
	c := srv.Stats().Calls
	// The failed MNT of "/" and one MNT of /srv/data, however often it is used.
	if c["mount:MNT"] != 2 || c["mount:EXPORT"] != 1 {
		t.Errorf("MNT %d, EXPORT %d; want 2, 1", c["mount:MNT"], c["mount:EXPORT"])
	}
	_ = fsys.Close()
	if got := srv.Stats().Calls["mount:UMNT"]; got != 1 {
		t.Errorf("UMNT = %d, want 1", got)
	}
}

func TestV3RootURLForms(t *testing.T) {
	t.Parallel()
	srv := v3RootServer(t, nfstest.Options{})
	mp := strconv.Itoa(int(srv.Port()))
	tests := []struct {
		name     string
		path     string
		query    string
		readFile string
		want     string
		listed   []string
	}{
		{name: "empty path lists exports", path: "", listed: []string{"export", "srv"}},
		{name: "slash lists exports", path: "/", listed: []string{"export", "srv"}},
		{name: "one export by path", path: "/srv/data", readFile: "inner.txt", want: "inner"},
		{name: "main export by path", path: "/export", readFile: "hello.txt", want: "hello, world\n"},
		{name: "export parameter", path: "/", query: "&export=/srv/data", readFile: "inner.txt", want: "inner"},
		{name: "export parameter with subdir", path: "/sub", query: "&export=/export", readFile: "inner.txt", want: "inner"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse("nfs://" + srv.Addr() + tt.path + "?vers=3&mountport=" + mp + tt.query)
			if err != nil {
				t.Fatal(err)
			}
			fsys, err := openURL(t.Context(), u, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			if tt.readFile != "" {
				got, err := fsys.ReadFile(tt.readFile)
				if err != nil || string(got) != tt.want {
					t.Errorf("ReadFile(%q) = %q, %v; want %q", tt.readFile, got, err, tt.want)
				}
				return
			}
			ents, err := fsys.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			if got := entryNames(ents); !slices.Equal(got, tt.listed) {
				t.Errorf("ReadDir(.) = %v, want %v", got, tt.listed)
			}
		})
	}
}

func TestV3RootMountableRoot(t *testing.T) {
	t.Parallel()
	// A server that grants MNT of "/" keeps its own root: no pseudo tree.
	srv := nfstest.NewServer(t, v3Tree(), &nfstest.Options{V3: true, Export: "/", Exports: map[string]string{"/other": "sub"}})
	fsys := dialV3Root(t, srv, "/")
	ents, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if got := entryNames(ents); !slices.Contains(got, "hello.txt") || slices.Contains(got, "other") {
		t.Errorf("ReadDir(.) = %v, want the tree of the mounted root", got)
	}
	if n := srv.Stats().Calls["mount:EXPORT"]; n != 0 {
		t.Errorf("EXPORT called %d times, want 0", n)
	}
}

func TestV3RootRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		srv  nfstest.Options
		path string
	}{
		{name: "bad flavor is not a refusal", srv: nfstest.Options{V3: true, Export: "/", MountFlavors: []int32{6}}, path: "/"},
		{name: "a refused path other than the root is no pseudo root", srv: nfstest.Options{V3: true}, path: "/nope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, v3Tree(), &tt.srv)
			o := Options{Versions: []string{"3"}, portmapAddr: srv.Addr()}
			fsys, err := dialOptions(t.Context(), srv.Addr(), tt.path, &o)
			if err == nil {
				_ = fsys.Close()
				t.Fatal("Dial succeeded")
			}
			if n := srv.Stats().Calls["mount:EXPORT"]; n != 0 {
				t.Errorf("EXPORT called %d times, want 0", n)
			}
		})
	}
}
