package v4_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	v4 "github.com/BeatGlow/fs/nfs/internal/v4"
	"github.com/BeatGlow/fs/nfs/internal/v4/fakeserver"
)

func config(s *fakeserver.Server) proto.Config {
	return proto.Config{
		Addr:         "fake:2049",
		Export:       "/export",
		UID:          1000,
		GID:          1000,
		GIDs:         []uint32{4, 5},
		CallTimeout:  5 * time.Second,
		RetryTimeout: 10 * time.Second,
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			return s.Conn(), nil
		},
	}
}

func dial(t *testing.T, f *fakeFS, mod func(*proto.Config)) proto.Backend {
	t.Helper()
	cfg := config(f.server())
	if mod != nil {
		mod(&cfg)
	}
	b, err := v4.Dial(t.Context(), cfg, "4.0")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = b.Close(context.Background()) })
	return b
}

func TestDial(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	root, err := b.Root(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if string(root.Handle) != "export" || root.Attr.Type != proto.TypeDir {
		t.Errorf("root = %+v", root)
	}
	if b.Version() != "4.0" {
		t.Errorf("Version = %q", b.Version())
	}
	if got := b.MaxRead(); got != 8 {
		t.Errorf("MaxRead = %d, want the server's 8", got)
	}
	if got := b.(*v4.Client).Lease(); got != 90*time.Second {
		t.Errorf("Lease = %v", got)
	}
}

func TestDialMaxReadLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		server uint64
		mod    func(*proto.Config)
		want   uint32
	}{
		{"config cap", 1 << 20, func(c *proto.Config) { c.MaxReadSize = 4096 }, 4096},
		{"record cap", 1 << 30, func(c *proto.Config) { c.MaxRecordSize = 64 << 10 }, 64<<10 - 4096},
		{"server unset", 0, nil, 64 << 10},
		{"tiny record", 1 << 20, func(c *proto.Config) { c.MaxRecordSize = 6000 }, 4096},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeFS()
			f.maxRead = tt.server
			f.attrFlaws = func(_ string, a *nfs4.Attrs) { a.MaxRead = tt.server }
			b := dial(t, f, tt.mod)
			if got := b.MaxRead(); got != tt.want {
				t.Errorf("MaxRead = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		version string
		mod     func(*proto.Config, *fakeFS, *fakeserver.Server)
		is      error
		text    string
	}{
		{name: "4.1 against a 4.0-only server", version: "4.1", is: proto.ErrVersionUnsupported},
		{name: "4.2 against a 4.0-only server", version: "4.2", is: proto.ErrVersionUnsupported},
		{name: "unknown version", version: "3", text: "unknown version"},
		{name: "relative export", version: "4.0", text: "not an absolute path",
			mod: func(c *proto.Config, _ *fakeFS, _ *fakeserver.Server) { c.Export = "export" }},
		{name: "missing export", version: "4.0", is: fs.ErrNotExist,
			mod: func(c *proto.Config, _ *fakeFS, _ *fakeserver.Server) { c.Export = "/nope" }},
		{name: "export is a file", version: "4.0", is: proto.ErrVersionUnsupported, text: "",
			mod: func(c *proto.Config, _ *fakeFS, _ *fakeserver.Server) { c.Export = "/export/hello.txt" }},
		{name: "prog mismatch", version: "4.0", is: proto.ErrVersionUnsupported,
			mod: func(_ *proto.Config, _ *fakeFS, s *fakeserver.Server) { s.Accept = fakeserver.AcceptProgMismatch }},
		{name: "dial failure", version: "4.0", text: "boom",
			mod: func(c *proto.Config, _ *fakeFS, _ *fakeserver.Server) {
				c.Dialer = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("boom") }
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeFS()
			s := f.server()
			cfg := config(s)
			if tt.mod != nil {
				tt.mod(&cfg, f, s)
			}
			if tt.name == "export is a file" {
				// A file as export fails with NOTDIR from the walk or the type check.
				tt.is = nil
				tt.text = "NOTDIR"
			}
			_, err := v4.Dial(t.Context(), cfg, tt.version)
			if err == nil {
				t.Fatal("Dial succeeded")
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want Is %v", err, tt.is)
			}
			if tt.text != "" && !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error = %v, want text %q", err, tt.text)
			}
		})
	}
}

func TestDialMinorVersionMismatch(t *testing.T) {
	t.Parallel()
	s := &fakeserver.Server{Compound: func(*nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		return &nfs4.COMPOUND4res{Status: nfs4.NFS4ERR_MINOR_VERS_MISMATCH}
	}}
	_, err := v4.Dial(t.Context(), config(s), "4.0")
	if !errors.Is(err, proto.ErrVersionUnsupported) {
		t.Errorf("error = %v, want ErrVersionUnsupported", err)
	}
}

func TestDialAnonymousAndNoTimeouts(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	b := dial(t, f, func(c *proto.Config) {
		c.Anonymous = true
		c.CallTimeout = 0
		c.DialTimeout = time.Second
		c.RetryTimeout = 0
	})
	if _, err := b.GetAttr(t.Context(), proto.Handle("export")); err != nil {
		t.Fatal(err)
	}
}

func TestLookupPath(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	b := dial(t, f, nil)
	root, _ := b.Root(t.Context())

	ents, err := b.LookupPath(t.Context(), root.Handle, []string{"dir", "a"})
	if err != nil || len(ents) != 2 {
		t.Fatalf("LookupPath = %+v, %v", ents, err)
	}
	if ents[0].Name != "dir" || ents[0].Attr.Type != proto.TypeDir || ents[1].Attr.Type != proto.TypeRegular || ents[1].Attr.Size != 1 {
		t.Errorf("entries = %+v", ents)
	}
	if got := ents[0].Attr; got.Mode != fs.ModePerm&0o755|fs.ModeSetuid || got.Owner != "root" || got.Group != "wheel" ||
		got.NLink != 1 || got.MTime.Unix() != 100 || got.ATime.Unix() != 50 || got.CTime.Unix() != 60 || got.FSID != [2]uint64{1, 2} {
		t.Errorf("attr = %+v", got)
	}

	if ents, err := b.LookupPath(t.Context(), root.Handle, nil); err != nil || len(ents) != 0 {
		t.Errorf("empty LookupPath = %v, %v", ents, err)
	}
}

func TestLookupPathPartialResults(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	root, _ := b.Root(t.Context())
	tests := []struct {
		name      string
		names     []string
		wantNames []string
		is        error
	}{
		{"missing second", []string{"dir", "zzz"}, []string{"dir"}, fs.ErrNotExist},
		{"through a symlink", []string{"link", "x"}, []string{"link"}, nil},
		{"missing first", []string{"zzz", "a"}, nil, fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ents, err := b.LookupPath(t.Context(), root.Handle, tt.names)
			var se *proto.StatusError
			if !errors.As(err, &se) {
				t.Fatalf("error = %v, want StatusError", err)
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("error = %v, want Is %v", err, tt.is)
			}
			var got []string
			for _, e := range ents {
				got = append(got, e.Name)
			}
			if strings.Join(got, "/") != strings.Join(tt.wantNames, "/") {
				t.Errorf("resolved %v, want %v", got, tt.wantNames)
			}
			if se.Name != tt.names[len(tt.wantNames)] || se.Op != "LOOKUP" || se.Version != "4.0" {
				t.Errorf("StatusError = %+v", se)
			}
		})
	}
}

func TestLookupPathStaleDirectory(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	ents, err := b.LookupPath(t.Context(), proto.Handle("gone"), []string{"a"})
	var se *proto.StatusError
	if !errors.As(err, &se) || se.Op != "PUTFH" || !errors.Is(err, fs.ErrNotExist) || len(ents) != 0 {
		t.Errorf("LookupPath = %v, %v", ents, err)
	}
}

func TestLookupPathChunking(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	path := "export"
	var names []string
	for i := range 40 {
		name := string(rune('a' + i%26))
		name += strings.Repeat("x", i/26)
		path += "/" + name
		f.nodes[path] = node{typ: nfs4.NF4DIR}
		names = append(names, name)
	}
	b := dial(t, f, nil)
	root, _ := b.Root(t.Context())
	before := f.calls.Load()
	ents, err := b.LookupPath(t.Context(), root.Handle, names)
	if err != nil || len(ents) != 40 {
		t.Fatalf("LookupPath = %d entries, %v", len(ents), err)
	}
	if got := f.calls.Load() - before; got != 3 {
		t.Errorf("used %d compounds for 40 names, want 3", got)
	}
	// An error in the second chunk still returns the first chunk's entries.
	f.nodes[strings.TrimSuffix(path, "/"+names[39])] = node{typ: nfs4.NF4DIR}
	delete(f.nodes, path)
	ents, err = b.LookupPath(t.Context(), root.Handle, names)
	if err == nil || len(ents) != 39 {
		t.Errorf("LookupPath = %d entries, %v; want 39 and an error", len(ents), err)
	}
}

func TestLookupPathInvalidNames(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	root, _ := b.Root(t.Context())
	for _, name := range []string{"", ".", "..", "a/b"} {
		if _, err := b.LookupPath(t.Context(), root.Handle, []string{"dir", name}); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("name %q: error = %v, want ErrInvalid", name, err)
		}
	}
}

func TestGetAttr(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	a, err := b.GetAttr(t.Context(), proto.Handle("export/hello.txt"))
	if err != nil || a.Size != 13 || a.Type != proto.TypeRegular {
		t.Errorf("GetAttr = %+v, %v", a, err)
	}
	if _, err := b.GetAttr(t.Context(), proto.Handle("gone")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("GetAttr(gone) error = %v, want ErrNotExist", err)
	}
}

func TestAttrConversion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		mod  func(*nfs4.Attrs)
		want func(proto.Attr) bool
	}{
		{"symlink", "export/link", nil, func(a proto.Attr) bool { return a.Type == proto.TypeSymlink }},
		{"other type", "export/hello.txt", func(a *nfs4.Attrs) { a.Type = nfs4.NF4FIFO }, func(a proto.Attr) bool { return a.Type == proto.TypeOther }},
		{"setgid and sticky", "export/hello.txt", func(a *nfs4.Attrs) { a.Mode = 0o3777 }, func(a proto.Attr) bool {
			return a.Mode == fs.ModePerm|fs.ModeSetgid|fs.ModeSticky
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeFS()
			f.attrFlaws = func(p string, a *nfs4.Attrs) {
				if tt.mod != nil && p == tt.path {
					tt.mod(a)
				}
			}
			b := dial(t, f, nil)
			a, err := b.GetAttr(t.Context(), proto.Handle(tt.path))
			if err != nil || !tt.want(a) {
				t.Errorf("attr = %+v, %v", a, err)
			}
		})
	}
}

func TestGetAttrMalformed(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	b := dial(t, f, nil)
	f.attrFlaws = func(_ string, a *nfs4.Attrs) { a.TimeModify = time.Unix(1, 0) }
	// Replace the server with one answering garbage attribute values.
	s := &fakeserver.Server{Compound: func(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		res := f.handle(args)
		for i := range res.Resarray {
			if g := res.Resarray[i].Opgetattr; g != nil && g.Resok4 != nil {
				g.Resok4.Attributes.AttrVals = append(g.Resok4.Attributes.AttrVals, 0, 0, 0, 0)
			}
		}
		return res
	}}
	_ = b
	cfg := config(s)
	cfg.Export = "/"
	if _, err := v4.Dial(t.Context(), cfg, "4.0"); !errors.Is(err, nfs4.ErrBadAttrs) {
		t.Errorf("Dial error = %v, want ErrBadAttrs", err)
	}
}

func TestReadDir(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	f.pageSize = 3
	b := dial(t, f, nil)
	root, _ := b.Root(t.Context())

	var all []proto.DirEntry
	var cookie uint64
	var verf [8]byte
	pages := 0
	for {
		ents, next, eof, err := b.ReadDir(t.Context(), root.Handle, cookie, verf, 4096)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		all = append(all, ents...)
		if eof {
			break
		}
		cookie, verf = ents[len(ents)-1].Cookie, next
	}
	var names []string
	for _, e := range all {
		names = append(names, e.Name)
		if e.Attr == nil || len(e.Handle) == 0 {
			t.Errorf("entry %q lacks attributes or handle", e.Name)
		}
	}
	if want := "big,dir,empty,file.entry,hello.txt,link"; strings.Join(names, ",") != want || pages != 2 {
		t.Errorf("names = %v in %d pages, want %s in 2", names, pages, want)
	}
}

func TestReadDirEntryQuirks(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	f.attrFlaws = func(p string, a *nfs4.Attrs) {
		if p == "export/dir" {
			a.RdattrError = nfs4.NFS4ERR_ACCESS
		}
	}
	s := f.server()
	inner := s.Compound
	s.Compound = func(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		res := inner(args)
		for i := range res.Resarray {
			rd := res.Resarray[i].Opreaddir
			if rd == nil || rd.Resok4 == nil {
				continue
			}
			// Prepend "." and ".." entries that a server must not send.
			rd.Resok4.Reply.Entries = &nfs4.Entry4{Name: nfs4.Component4("."), Nextentry: &nfs4.Entry4{Name: nfs4.Component4(".."), Nextentry: rd.Resok4.Reply.Entries}}
		}
		return res
	}
	b, err := v4.Dial(t.Context(), config(s), "4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close(t.Context()) //nolint:errcheck // test
	root, _ := b.Root(t.Context())
	ents, _, _, err := b.ReadDir(t.Context(), root.Handle, 0, [8]byte{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name == "." || e.Name == ".." {
			t.Errorf("returned %q", e.Name)
		}
		if e.Name == "dir" && e.Attr != nil {
			t.Error("entry with rdattr_error still carries Attr")
		}
		if e.Name == "hello.txt" && e.Attr == nil {
			t.Error("healthy entry lost Attr")
		}
	}
}

func TestReadDirErrors(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	if _, _, _, err := b.ReadDir(t.Context(), proto.Handle("gone"), 0, [8]byte{}, 4096); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want ErrNotExist", err)
	}
}

func TestReadLink(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	got, err := b.ReadLink(t.Context(), proto.Handle("export/link"))
	if err != nil || got != "hello.txt" {
		t.Errorf("ReadLink = %q, %v", got, err)
	}
	if _, err := b.ReadLink(t.Context(), proto.Handle("export/hello.txt")); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadLink(file) error = %v, want ErrInvalid", err)
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	h := proto.Handle("export/hello.txt")
	tests := []struct {
		name    string
		off     uint64
		n       uint32
		want    string
		wantEOF bool
	}{
		{"first chunk capped at maxread", 0, 100, "hello, w", false},
		{"short request", 0, 3, "hel", false},
		{"to the end", 8, 100, "orld\n", true},
		{"past the end", 100, 10, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, eof, err := b.Read(t.Context(), h, tt.off, tt.n)
			if err != nil || string(data) != tt.want || eof != tt.wantEOF {
				t.Errorf("Read = %q, %v, %v; want %q, %v", data, eof, err, tt.want, tt.wantEOF)
			}
		})
	}
	if _, _, err := b.Read(t.Context(), proto.Handle("gone"), 0, 1); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Read(gone) error = %v", err)
	}
}

func TestReadOversizedReply(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	s := f.server()
	inner := s.Compound
	s.Compound = func(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		res := inner(args)
		for i := range res.Resarray {
			if r := res.Resarray[i].Opread; r != nil && r.Resok4 != nil {
				r.Resok4.Data = []byte(strings.Repeat("x", 100))
			}
		}
		return res
	}
	b, err := v4.Dial(t.Context(), config(s), "4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close(t.Context()) //nolint:errcheck // test
	if _, _, err := b.Read(t.Context(), proto.Handle("export/hello.txt"), 0, 4); err == nil {
		t.Error("Read accepted more data than requested")
	}
}

func TestOpenReadAt(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	of, err := b.Open(t.Context(), proto.Handle("export/hello.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer of.Close(t.Context()) //nolint:errcheck // test
	tests := []struct {
		name    string
		off     int64
		size    int
		want    string
		wantEOF bool
	}{
		{"spans several reads", 0, 6, "hello,", false},
		{"exact end is not eof yet", 0, 13, "hello, world\n", true},
		{"short at end", 7, 100, "world\n", true},
		{"at end", 13, 4, "", true},
		{"empty buffer", 0, 0, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := make([]byte, tt.size)
			n, eof, err := of.ReadAt(t.Context(), p, tt.off)
			if err != nil || string(p[:n]) != tt.want || eof != tt.wantEOF {
				t.Errorf("ReadAt = %q, %v, %v; want %q, %v", p[:n], eof, err, tt.want, tt.wantEOF)
			}
		})
	}
	if _, _, err := of.ReadAt(t.Context(), make([]byte, 1), -1); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("negative offset error = %v", err)
	}
}

func TestOpenReadAtNoProgress(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	s := f.server()
	inner := s.Compound
	s.Compound = func(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
		res := inner(args)
		for i := range res.Resarray {
			if r := res.Resarray[i].Opread; r != nil && r.Resok4 != nil {
				r.Resok4.Data, r.Resok4.Eof = nil, false
			}
		}
		return res
	}
	b, err := v4.Dial(t.Context(), config(s), "4.0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close(t.Context()) //nolint:errcheck // test
	of, _ := b.Open(t.Context(), proto.Handle("export/hello.txt"))
	if _, _, err := of.ReadAt(t.Context(), make([]byte, 4), 0); !errors.Is(err, io.ErrNoProgress) {
		t.Errorf("error = %v, want ErrNoProgress", err)
	}
}

func TestOpenReadAtError(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	of, _ := b.Open(t.Context(), proto.Handle("gone"))
	if _, _, err := of.ReadAt(t.Context(), make([]byte, 4), 0); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error = %v, want ErrNotExist", err)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	t.Parallel()
	b := dial(t, newFakeFS(), nil)
	for range 3 {
		if err := b.Close(t.Context()); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
	_, err := b.GetAttr(t.Context(), proto.Handle("export"))
	if !errors.Is(err, sunrpc.ErrClosed) {
		t.Errorf("GetAttr after Close error = %v, want ErrClosed", err)
	}
}

func TestRetryDelayThenSuccess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFS()
		b := dial(t, f, nil)
		f.delays.Store(3)
		start := time.Now()
		a, err := b.GetAttr(t.Context(), proto.Handle("export/hello.txt"))
		if err != nil || a.Size != 13 {
			t.Fatalf("GetAttr = %+v, %v", a, err)
		}
		if el := time.Since(start); el < 75*time.Millisecond || el > 3*time.Second {
			t.Errorf("backoff took %v, want between 75ms and 3s", el)
		}
	})
}

func TestRetryBudgetExhausted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFS()
		b := dial(t, f, func(c *proto.Config) { c.RetryTimeout = time.Second })
		f.delays.Store(1 << 20)
		start := time.Now()
		_, err := b.GetAttr(t.Context(), proto.Handle("export/hello.txt"))
		var se *proto.StatusError
		if !errors.As(err, &se) || se.Status != uint32(nfs4.NFS4ERR_DELAY) {
			t.Fatalf("error = %v, want DELAY status", err)
		}
		if el := time.Since(start); el > time.Second {
			t.Errorf("retried for %v, budget was 1s", el)
		}
	})
}

func TestRetryDisabled(t *testing.T) {
	t.Parallel()
	f := newFakeFS()
	b := dial(t, f, func(c *proto.Config) { c.RetryTimeout = 0 })
	f.delays.Store(1)
	if _, err := b.GetAttr(t.Context(), proto.Handle("export")); err == nil {
		t.Error("GetAttr retried although the retry budget is zero")
	}
}

func TestRetryContextCanceled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFS()
		b := dial(t, f, nil)
		f.delays.Store(1 << 20)
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		_, err := b.GetAttr(ctx, proto.Handle("export"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want DeadlineExceeded", err)
		}
	})
}

func TestCallTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFakeFS()
		s := f.server()
		inner := s.Compound
		var hang bool
		s.Compound = func(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
			if hang {
				return nil // never answer
			}
			return inner(args)
		}
		b, err := v4.Dial(t.Context(), config(s), "4.0")
		if err != nil {
			t.Fatal(err)
		}
		hang = true
		start := time.Now()
		_, err = b.GetAttr(t.Context(), proto.Handle("export"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want DeadlineExceeded", err)
		}
		if el := time.Since(start); el != 5*time.Second {
			t.Errorf("gave up after %v, want the 5s call timeout", el)
		}
		_ = b.Close(t.Context())
	})
}

func TestPipelinedReadAt(t *testing.T) {
	t.Parallel()
	want := strings.Repeat("0123456789", 8)
	t.Run("concurrent and bounded", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newFakeFS()
			f.readDelay = 100 * time.Millisecond
			b := dial(t, f, func(c *proto.Config) { c.MaxInFlight = 4 })
			of, _ := b.Open(t.Context(), proto.Handle("export/big"))
			p := make([]byte, 80)
			start := time.Now()
			n, eof, err := of.ReadAt(t.Context(), p, 0)
			if err != nil || n != 80 || string(p) != want {
				t.Fatalf("ReadAt = %d, %v, %v", n, eof, err)
			}
			if got := f.max.Load(); got != 4 {
				t.Errorf("up to %d READs at once, want exactly the limit 4", got)
			}
			if el := time.Since(start); el != 300*time.Millisecond {
				t.Errorf("10 pieces with 4 in flight took %v, want 300ms", el)
			}
			for _, sz := range f.readSizes {
				if sz > 8 {
					t.Errorf("READ of %d bytes exceeds the 8-byte read size", sz)
				}
			}
		})
	})
	t.Run("end of file", func(t *testing.T) {
		t.Parallel()
		b := dial(t, newFakeFS(), nil)
		of, _ := b.Open(t.Context(), proto.Handle("export/big"))
		p := make([]byte, 200)
		n, eof, err := of.ReadAt(t.Context(), p, 5)
		if err != nil || !eof || n != 75 || string(p[:n]) != want[5:] {
			t.Errorf("ReadAt = %d, %v, %v", n, eof, err)
		}
	})
	t.Run("small read is one small READ", func(t *testing.T) {
		t.Parallel()
		f := newFakeFS()
		b := dial(t, f, nil)
		of, _ := b.Open(t.Context(), proto.Handle("export/big"))
		p := make([]byte, 3)
		if n, _, err := of.ReadAt(t.Context(), p, 20); err != nil || n != 3 || string(p) != "012" {
			t.Fatalf("ReadAt = %d, %v", n, err)
		}
		if len(f.readSizes) != 1 || f.readSizes[0] != 3 {
			t.Errorf("READ sizes = %v, want [3]", f.readSizes)
		}
	})
	t.Run("error in a later piece", func(t *testing.T) {
		t.Parallel()
		f := newFakeFS()
		f.readFail = func(off uint64) nfs4.Nfsstat4 {
			if off >= 40 {
				return nfs4.NFS4ERR_ACCESS
			}
			return nfs4.NFS4_OK
		}
		b := dial(t, f, nil)
		of, _ := b.Open(t.Context(), proto.Handle("export/big"))
		n, eof, err := of.ReadAt(t.Context(), make([]byte, 80), 0)
		// Pieces after the failing one are cancelled, so only a prefix of
		// the 40 good bytes is guaranteed.
		if !errors.Is(err, fs.ErrPermission) || eof || n > 40 || n%8 != 0 {
			t.Errorf("ReadAt = %d, %v, %v; want ErrPermission and at most 40 bytes", n, eof, err)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := newFakeFS()
			f.readDelay = time.Second
			b := dial(t, f, func(c *proto.Config) { c.MaxInFlight = 2 })
			of, _ := b.Open(t.Context(), proto.Handle("export/big"))
			ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
			defer cancel()
			_, _, err := of.ReadAt(ctx, make([]byte, 80), 0)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error = %v, want DeadlineExceeded", err)
			}
			_ = b.Close(t.Context())
			time.Sleep(5 * time.Second) // let the slow fake handlers finish inside the bubble
		})
	})
}
