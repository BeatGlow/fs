package v3

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

func exportsOf(paths ...string) []nfs3.Export {
	out := make([]nfs3.Export, len(paths))
	for i, p := range paths {
		out[i] = nfs3.Export{Dir: p}
	}
	return out
}

// treeShape lists every directory of t as "path: kid kid", sorted by path.
func treeShape(t *pseudoTree) []string {
	var out []string
	for _, n := range t.nodes {
		names := make([]string, len(n.order))
		for i, k := range n.order {
			names[i] = k.name
			if k.mnt != nil {
				names[i] += "*"
			}
		}
		if len(names) > 0 {
			out = append(out, n.path+": "+strings.Join(names, " "))
		}
	}
	slices.Sort(out)
	return out
}

func TestNewPseudoTree(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		exports []string
		want    []string // nil: no tree
	}{
		{name: "one export", exports: []string{"/export"}, want: []string{"/: export*"}},
		{
			name:    "nested exports share directories",
			exports: []string{"/srv/data", "/srv/media", "/home"},
			want:    []string{"/: home* srv", "/srv: data* media*"},
		},
		{
			name:    "deep path",
			exports: []string{"/a/b/c"},
			want:    []string{"/: a", "/a/b: c*", "/a: b"},
		},
		{
			name:    "export that is a prefix of another keeps the real tree",
			exports: []string{"/srv/data", "/srv"},
			want:    []string{"/: srv*"},
		},
		{
			name:    "listed order does not matter",
			exports: []string{"/b", "/a", "/c/d"},
			want:    []string{"/: a* b* c", "/c: d*"},
		},
		{name: "duplicates", exports: []string{"/a", "/a", "/a"}, want: []string{"/: a*"}},
		{name: "no exports", exports: nil},
		{name: "only the root", exports: []string{"/"}},
		{name: "relative", exports: []string{"export", "a/b"}},
		{name: "empty", exports: []string{""}},
		{name: "dot dot", exports: []string{"/a/../b", "/..", "/a/.."}},
		{name: "dot", exports: []string{"/./a", "/."}},
		{name: "not clean", exports: []string{"//a", "/a/", "/a//b"}},
		{name: "NUL", exports: []string{"/a\x00b"}},
		{name: "invalid UTF-8", exports: []string{"/\xff\xfe"}},
		{name: "path too long", exports: []string{"/" + strings.Repeat("a/", nfs3.MNTPATHLEN)}},
		{name: "name too long", exports: []string{"/" + strings.Repeat("a", nfs3.MaxNameLen+1)}},
		{
			name:    "valid ones survive invalid ones",
			exports: []string{"../x", "/ok", "/a/../b", "/ok2/"},
			want:    []string{"/: ok*"},
		},
		{name: "unicode", exports: []string{"/données/été"}, want: []string{"/: données", "/données: été*"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tree := newPseudoTree(exportsOf(tc.exports...), time.Unix(100, 0))
			if tc.want == nil {
				if tree != nil {
					t.Fatalf("tree = %q, want none", treeShape(tree))
				}
				return
			}
			if tree == nil {
				t.Fatal("no tree")
			}
			if got := treeShape(tree); !slices.Equal(got, tc.want) {
				t.Errorf("tree = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPseudoTreeNodeCap(t *testing.T) {
	t.Parallel()
	var paths []string
	for i := range nfs3.MaxExports {
		paths = append(paths, fmt.Sprintf("/d%04d/%sleaf", i, strings.Repeat("x/", 100)))
	}
	tree := newPseudoTree(exportsOf(paths...), time.Time{})
	if tree == nil {
		t.Fatal("no tree")
	}
	if len(tree.nodes) > maxPseudoNodes {
		t.Errorf("%d nodes, want at most %d", len(tree.nodes), maxPseudoNodes)
	}
	// An export that does not fit is left out whole, not cut short.
	for _, n := range tree.nodes {
		if len(n.kids) == 0 && n != tree.rootNode && n.mnt == nil {
			t.Errorf("directory %q is a dead end without being an export", n.path)
		}
	}
}

func TestPseudoHandles(t *testing.T) {
	t.Parallel()
	tree := newPseudoTree(exportsOf("/a", "/srv/data", "/"+strings.Repeat("n", 200)+"/"+strings.Repeat("m", 200)), time.Time{})
	seen := map[string]bool{}
	ids := map[uint64]bool{}
	for _, n := range tree.nodes {
		if len(n.handle) <= nfs3.MaxHandle {
			t.Errorf("handle of %q has %d bytes, want more than %d", n.path, len(n.handle), nfs3.MaxHandle)
		}
		if seen[string(n.handle)] || ids[n.id] || n.id == 0 {
			t.Errorf("handle or file ID of %q repeats or is zero", n.path)
		}
		seen[string(n.handle)] = true
		ids[n.id] = true
		a := tree.attr(n)
		if a.Type != proto.TypeDir || a.Mode != 0o555 || a.FSID != pseudoFSID {
			t.Errorf("attr of %q = %+v", n.path, a)
		}
	}
	if tree.rootNode.id != 1 {
		t.Errorf("root file ID = %d, want 1", tree.rootNode.id)
	}
}

// exportFake serves two exports next to a refused "/".
func exportFake(t *testing.T) (fk *fakeServer, srvData, other *node) {
	t.Helper()
	fk = newFake(t)
	fk.sample()
	srvData = fk.add(nil, "", nfs3.NF3DIR, 0o755, nil)
	fk.add(srvData, "d.txt", nfs3.NF3REG, 0o644, []byte("data"))
	other = fk.add(nil, "", nfs3.NF3DIR, 0o700, nil)
	fk.add(other, "o.txt", nfs3.NF3REG, 0o644, []byte("other"))
	byPath := map[string][]byte{"/export": fk.root.fh, "/srv/data": srvData.fh, "/srv/other": other.fh}
	fk.setExports("/export", "/srv/data", "/srv/other")
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func(args []byte) reply {
		p, err := nfs3.DecodeArgs[nfs3.Dirpath](args)
		if err != nil {
			t.Errorf("MNT args: %v", err)
			return reply{accept: 4}
		}
		fh, found := byPath[string(*p)]
		if !found {
			return ok(t, &nfs3.Mountres3{FhsStatus: nfs3.MNT3ERR_NOENT})
		}
		return ok(t, nfs3.MntRes(fh, fk.flavors))
	})
	return fk, srvData, other
}

func (fk *fakeServer) setExports(paths ...string) {
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_EXPORT, func([]byte) reply {
		return ok(fk.t, nfs3.ExportRes(exportsOf(paths...)))
	})
}

func rootConfig(c *proto.Config) { c.Export = "/" }

func TestDialPseudoRoot(t *testing.T) {
	t.Parallel()
	fk, _, _ := exportFake(t)
	c := dialClient(t, fk, rootConfig)
	ctx := t.Context()

	root, err := c.Root(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if root.Attr.Type != proto.TypeDir || root.Attr.FSID != pseudoFSID {
		t.Errorf("Root() = %+v, want a pseudo directory", root)
	}
	if n := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO); n != 0 {
		t.Errorf("FSINFO sent %d times before an export was mounted", n)
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT); n != 1 {
		t.Errorf("MNT sent %d times, want only the refused one for /", n)
	}

	ents, next, eof, err := c.ReadDir(ctx, root.Handle, 0, [8]byte{}, 4096)
	if err != nil || !eof || next != [8]byte{} {
		t.Fatalf("ReadDir(root) = %v, %v, %v", next, eof, err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name)
		if e.Attr == nil || e.Attr.Type != proto.TypeDir || len(e.Handle) <= nfs3.MaxHandle {
			t.Errorf("entry %q = %+v, want a synthetic directory", e.Name, e)
		}
	}
	if want := []string{"export", "srv"}; !slices.Equal(names, want) {
		t.Errorf("root lists %q, want %q", names, want)
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT); n != 1 {
		t.Errorf("listing the root mounted exports: MNT sent %d times", n)
	}
	// Resuming after the last cookie gives an empty, final page.
	rest, _, eof, err := c.ReadDir(ctx, root.Handle, ents[len(ents)-1].Cookie, [8]byte{}, 4096)
	if err != nil || len(rest) != 0 || !eof {
		t.Errorf("ReadDir after the last cookie = %v, %v, %v", rest, eof, err)
	}

	got, err := c.LookupPath(ctx, root.Handle, []string{"srv", "data", "d.txt"})
	if err != nil || len(got) != 3 {
		t.Fatalf("LookupPath(srv/data/d.txt) = %v, %v", got, err)
	}
	if got[0].Attr.FSID != pseudoFSID || got[1].Attr.FSID == pseudoFSID || got[2].Attr.Type != proto.TypeRegular {
		t.Errorf("LookupPath entries = %+v", got)
	}
	data, _, err := c.Read(ctx, got[2].Handle, 0, 100)
	if err != nil || string(data) != "data" {
		t.Errorf("Read = %q, %v", data, err)
	}
	if n := fk.count(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO); n != 1 {
		t.Errorf("FSINFO sent %d times, want 1 after the first mount", n)
	}

	// The same export again does not mount again.
	if _, err := c.LookupPath(ctx, root.Handle, []string{"srv", "data"}); err != nil {
		t.Fatal(err)
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT); n != 2 {
		t.Errorf("MNT sent %d times, want 2 (the refused / and /srv/data)", n)
	}

	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	fk.mu.Lock()
	unmounted := slices.Clone(fk.unmounted)
	fk.mu.Unlock()
	if want := []string{"/srv/data"}; !slices.Equal(unmounted, want) {
		t.Errorf("UMNT paths = %q, want %q", unmounted, want)
	}
}

func TestPseudoLookupErrors(t *testing.T) {
	t.Parallel()
	fk, _, _ := exportFake(t)
	c := dialClient(t, fk, rootConfig)
	root, _ := c.Root(t.Context())

	tests := []struct {
		name    string
		names   []string
		wantLen int
		wantIs  error
		status  uint32
	}{
		{name: "unknown at the root", names: []string{"nope"}, wantIs: fs.ErrNotExist, status: proto.StatusNoEnt},
		{name: "unknown below a pseudo directory", names: []string{"srv", "nope"}, wantLen: 1, wantIs: fs.ErrNotExist, status: proto.StatusNoEnt},
		{name: "dot dot is not a name of the tree", names: []string{"srv", ".."}, wantLen: 1, wantIs: fs.ErrNotExist, status: proto.StatusNoEnt},
		{name: "unknown inside an export", names: []string{"export", "nope"}, wantLen: 1, wantIs: fs.ErrNotExist, status: proto.StatusNoEnt},
		{name: "invalid name", names: []string{"a/b"}, wantIs: fs.ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := c.LookupPath(t.Context(), root.Handle, tc.names)
			if !errors.Is(err, tc.wantIs) {
				t.Fatalf("err = %v, want %v", err, tc.wantIs)
			}
			if len(got) != tc.wantLen {
				t.Errorf("resolved %d entries, want %d", len(got), tc.wantLen)
			}
			var se *proto.StatusError
			if tc.status != 0 && (!errors.As(err, &se) || se.Status != tc.status) {
				t.Errorf("err = %v, want status %d", err, tc.status)
			}
		})
	}
}

func TestPseudoHandleOperations(t *testing.T) {
	t.Parallel()
	fk, _, _ := exportFake(t)
	c := dialClient(t, fk, rootConfig)
	ctx := t.Context()
	root, _ := c.Root(ctx)
	srv, err := c.LookupPath(ctx, root.Handle, []string{"srv"})
	if err != nil {
		t.Fatal(err)
	}
	h := srv[0].Handle
	if a, err := c.GetAttr(ctx, h); err != nil || a.Type != proto.TypeDir || a.FileID != srv[0].Attr.FileID {
		t.Errorf("GetAttr = %+v, %v", a, err)
	}
	tests := []struct {
		name string
		call func() error
		want uint32
	}{
		{"Read", func() error { _, _, err := c.Read(ctx, h, 0, 10); return err }, proto.StatusIsDir},
		{"Open", func() error { _, err := c.Open(ctx, h); return err }, proto.StatusIsDir},
		{"ReadLink", func() error { _, err := c.ReadLink(ctx, h); return err }, proto.StatusInval},
	}
	for _, tc := range tests {
		var se *proto.StatusError
		if err := tc.call(); !errors.As(err, &se) || se.Status != tc.want {
			t.Errorf("%s = %v, want status %d", tc.name, err, tc.want)
		}
	}
	// A handle that is long enough to be synthetic but names nothing.
	bogus := proto.Handle(append([]byte(pseudoPrefix), make([]byte, 80)...))
	if _, err := c.GetAttr(ctx, bogus); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("GetAttr(bogus) = %v, want ErrInvalid", err)
	}
	if _, err := c.LookupPath(ctx, bogus, []string{"x"}); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("LookupPath(bogus) = %v, want ErrInvalid", err)
	}
}

func TestPseudoMountIsOnce(t *testing.T) {
	t.Parallel()
	fk, _, _ := exportFake(t)
	c := dialClient(t, fk, rootConfig)
	root, _ := c.Root(t.Context())
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			if _, err := c.LookupPath(t.Context(), root.Handle, []string{"srv", "other", "o.txt"}); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT); n != 2 {
		t.Errorf("MNT sent %d times, want 2 (the refused / and /srv/other)", n)
	}
}

func TestPseudoMountFailureIsNotRemembered(t *testing.T) {
	t.Parallel()
	fk, srvData, _ := exportFake(t)
	var mu sync.Mutex
	deny := true
	inner := fk.handlerFor(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT)
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func(args []byte) reply {
		p, _ := nfs3.DecodeArgs[nfs3.Dirpath](args)
		mu.Lock()
		d := deny && string(*p) == "/srv/data"
		mu.Unlock()
		if d {
			return ok(t, &nfs3.Mountres3{FhsStatus: nfs3.MNT3ERR_ACCES})
		}
		return inner(args)
	})
	_ = srvData
	c := dialClient(t, fk, rootConfig)
	root, _ := c.Root(t.Context())
	if _, err := c.LookupPath(t.Context(), root.Handle, []string{"srv", "data"}); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("LookupPath with the export denied = %v, want ErrPermission", err)
	}
	mu.Lock()
	deny = false
	mu.Unlock()
	if _, err := c.LookupPath(t.Context(), root.Handle, []string{"srv", "data"}); err != nil {
		t.Errorf("LookupPath after the export is allowed = %v", err)
	}
}

func TestPseudoMountHonoursFlavors(t *testing.T) {
	t.Parallel()
	fk, _, _ := exportFake(t)
	fk.flavors = []int32{flavorNone}
	c := dialClient(t, fk, rootConfig, func(c *proto.Config) { c.Anonymous = true })
	root, _ := c.Root(t.Context())
	if _, err := c.LookupPath(t.Context(), root.Handle, []string{"export"}); err != nil {
		t.Fatalf("anonymous LookupPath = %v", err)
	}
	fk.flavors = []int32{6}
	if _, err := c.LookupPath(t.Context(), root.Handle, []string{"srv", "other"}); !errors.Is(err, ErrUnsupportedAuth) {
		t.Errorf("LookupPath with an unsupported flavor = %v, want %v", err, ErrUnsupportedAuth)
	}
}

func TestPseudoRootFallbackConditions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(fk *fakeServer)
		cfg     func(*proto.Config)
		wantIs  error
		exports int // EXPORT calls
	}{
		{
			name: "EXPORT fails: the MNT error stays",
			prepare: func(fk *fakeServer) {
				fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_EXPORT, func([]byte) reply { return reply{accept: acceptProcUnavail} })
			},
			cfg:     rootConfig,
			wantIs:  fs.ErrNotExist,
			exports: 1,
		},
		{
			name:    "no export list at all",
			prepare: func(*fakeServer) {},
			cfg:     rootConfig,
			wantIs:  fs.ErrNotExist,
			exports: 0, // the fake has no EXPORT handler: PROC_UNAVAIL, counted as a call
		},
		{
			name:    "nothing usable in the list",
			prepare: func(fk *fakeServer) { fk.setExports("relative", "/a/../b", "/") },
			cfg:     rootConfig,
			wantIs:  fs.ErrNotExist,
			exports: 1,
		},
		{
			name:    "empty list",
			prepare: func(fk *fakeServer) { fk.setExports() },
			cfg:     rootConfig,
			wantIs:  fs.ErrNotExist,
			exports: 1,
		},
		{
			name:    "another missing export is not a root",
			prepare: func(fk *fakeServer) { fk.setExports("/export") },
			cfg:     func(c *proto.Config) { c.Export = "/other" },
			wantIs:  fs.ErrNotExist,
		},
		{
			name: "MNT of / refused for permission still lists",
			prepare: func(fk *fakeServer) {
				fk.setExports("/export")
				fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func([]byte) reply {
					return ok(fk.t, &nfs3.Mountres3{FhsStatus: nfs3.MNT3ERR_ACCES})
				})
			},
			cfg:     rootConfig,
			exports: 1,
		},
		{
			name: "RPC failure of MNT is no refusal",
			prepare: func(fk *fakeServer) {
				fk.setExports("/export")
				fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func([]byte) reply { return reply{accept: acceptProgMismatch} })
			},
			cfg:     rootConfig,
			wantIs:  proto.ErrVersionUnsupported,
			exports: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.sample()
			tc.prepare(fk)
			cfg := fk.cfg()
			tc.cfg(&cfg)
			b, err := Dial(t.Context(), cfg, "3")
			if b != nil {
				_ = b.Close(t.Context())
			}
			if tc.wantIs == nil {
				if err != nil {
					t.Fatalf("Dial() = %v, want a pseudo root", err)
				}
			} else if !errors.Is(err, tc.wantIs) {
				t.Fatalf("Dial() = %v, want %v", err, tc.wantIs)
			}
			if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_EXPORT); tc.name != "no export list at all" && n != tc.exports {
				t.Errorf("EXPORT sent %d times, want %d", n, tc.exports)
			}
		})
	}
}

func TestPseudoRootNotUsedWhenMountSucceeds(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	fk.setExports("/export", "/srv/data")
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func([]byte) reply {
		return ok(fk.t, nfs3.MntRes(fk.mountFH, fk.flavors))
	})
	c := dialClient(t, fk, rootConfig)
	if c.pseudo != nil {
		t.Error("the client has a pseudo tree although MNT of / succeeded")
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_EXPORT); n != 0 {
		t.Errorf("EXPORT sent %d times, want 0", n)
	}
	root, _ := c.Root(t.Context())
	if string(root.Handle) != string(fk.mountFH) {
		t.Errorf("Root() handle = %q, want the one MNT returned", root.Handle)
	}
}

func TestPseudoRootBadFlavorIsNotFallback(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	fk.sample()
	fk.setExports("/export")
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func([]byte) reply {
		return ok(fk.t, nfs3.MntRes(fk.mountFH, []int32{6}))
	})
	cfg := fk.cfg()
	cfg.Export = "/"
	if _, err := Dial(t.Context(), cfg, "3"); !errors.Is(err, ErrUnsupportedAuth) {
		t.Errorf("Dial() = %v, want %v", err, ErrUnsupportedAuth)
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_EXPORT); n != 0 {
		t.Errorf("EXPORT sent %d times, want 0", n)
	}
}

// TestPseudoExportNodeHandle checks that the handle ReadDir of the pseudo
// root gives for an export acts as the export's real root.
func TestPseudoExportNodeHandle(t *testing.T) {
	t.Parallel()
	fk, _, _ := exportFake(t)
	c := dialClient(t, fk, rootConfig)
	ctx := t.Context()
	root, _ := c.Root(ctx)
	ents, _, _, err := c.ReadDir(ctx, root.Handle, 0, [8]byte{}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var h proto.Handle
	for _, e := range ents {
		if e.Name == "export" {
			h = e.Handle
		}
	}
	if h == nil {
		t.Fatalf("root lists no export: %+v", ents)
	}

	tests := []struct {
		name string
		call func() error
	}{
		{"ReadDir lists the real contents", func() error {
			got, _, eof, err := c.ReadDir(ctx, h, 0, [8]byte{}, 4096)
			var names []string
			for _, e := range got {
				names = append(names, e.Name)
			}
			slices.Sort(names)
			if err != nil || !eof || !slices.Equal(names, []string{"a.txt", "big", "dir", "link"}) {
				return fmt.Errorf("ReadDir = %v, %v: %w", names, eof, err)
			}
			return nil
		}},
		{"LookupPath finds a real file", func() error {
			got, err := c.LookupPath(ctx, h, []string{"dir", "inner.txt"})
			if err != nil || len(got) != 2 || got[1].Attr.Type != proto.TypeRegular {
				return fmt.Errorf("LookupPath = %+v: %w", got, err)
			}
			return nil
		}},
		{"LookupPath misses in the real tree", func() error {
			if _, err := c.LookupPath(ctx, h, []string{"nope"}); !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("LookupPath(nope) want ErrNotExist: %w", err)
			}
			return nil
		}},
		{"GetAttr is the real root's", func() error {
			a, err := c.GetAttr(ctx, h)
			if err != nil || a.FSID == pseudoFSID || a.Type != proto.TypeDir {
				return fmt.Errorf("GetAttr = %+v: %w", a, err)
			}
			return nil
		}},
	}
	for _, tc := range tests {
		if err := tc.call(); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if n := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT); n != 2 {
		t.Errorf("MNT sent %d times, want 2 (the refused / and /export)", n)
	}
}
