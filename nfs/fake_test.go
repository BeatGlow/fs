package nfs

import (
	"context"
	"errors"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// fnode is a file in the fake backend. Handles are the node's path.
type fnode struct {
	typ    proto.FileType
	data   string
	target string
}

// fakeBackend is an in-memory proto.Backend over a map of export-relative
// paths ("" is the export root).
type fakeBackend struct {
	version  string
	nodes    map[string]fnode
	maxRead  uint32
	pageSize int // directory entries per ReadDir reply; 0 means all
	noAttrs  bool

	mu       sync.Mutex
	closed   bool
	lookups  int
	reads    int
	failRead error
	opens    atomic.Int32
	maxOpens atomic.Int32
	readGate chan struct{} // when non-nil, reads wait on it
}

func newFake() *fakeBackend {
	return &fakeBackend{
		version: "4.0",
		maxRead: 5,
		nodes: map[string]fnode{
			"":                    {typ: proto.TypeDir},
			"hello.txt":           {typ: proto.TypeRegular, data: "hello, world\n"},
			"empty.txt":           {typ: proto.TypeRegular},
			"dir":                 {typ: proto.TypeDir},
			"dir/a.txt":           {typ: proto.TypeRegular, data: "a\n"},
			"dir/sub":             {typ: proto.TypeDir},
			"dir/sub/deep.txt":    {typ: proto.TypeRegular, data: "deep\n"},
			"empty":               {typ: proto.TypeDir},
			"link":                {typ: proto.TypeSymlink, target: "hello.txt"},
			"dirlink":             {typ: proto.TypeSymlink, target: "dir"},
			"chain":               {typ: proto.TypeSymlink, target: "link"},
			"up":                  {typ: proto.TypeSymlink, target: "../hello.txt"},
			"dir/up":              {typ: proto.TypeSymlink, target: "../hello.txt"},
			"dir/sub/top":         {typ: proto.TypeSymlink, target: "../../hello.txt"},
			"abs-in":              {typ: proto.TypeSymlink, target: "/export/dir/a.txt"},
			"abs-in-dots":         {typ: proto.TypeSymlink, target: "/export/dir/../hello.txt"},
			"abs-root":            {typ: proto.TypeSymlink, target: "/export"},
			"abs-out":             {typ: proto.TypeSymlink, target: "/etc/passwd"},
			"abs-near":            {typ: proto.TypeSymlink, target: "/exportx/file"},
			"abs-above":           {typ: proto.TypeSymlink, target: "/export/../etc/passwd"},
			"escape":              {typ: proto.TypeSymlink, target: "../../etc/passwd"},
			"loop":                {typ: proto.TypeSymlink, target: "loop"},
			"dangling":            {typ: proto.TypeSymlink, target: "nowhere"},
			"empty-target":        {typ: proto.TypeSymlink, target: ""},
			"dotted":              {typ: proto.TypeSymlink, target: "./dir/./a.txt"},
			"through":             {typ: proto.TypeSymlink, target: "dirlink/sub"},
			"dir/abs-to-dir":      {typ: proto.TypeSymlink, target: "/export/dir/sub"},
			"dir/abs-out-of-view": {typ: proto.TypeSymlink, target: "/export/hello.txt"},
			"fifo":                {typ: proto.TypeOther},
		},
	}
}

func (f *fakeBackend) attr(p string) proto.Attr {
	n := f.nodes[p]
	a := proto.Attr{Type: n.typ, Size: uint64(len(n.data)), Mode: 0o644, NLink: 1, Owner: "o", Group: "g", MTime: time.Unix(1000, 0)}
	if n.typ == proto.TypeDir {
		a.Mode = 0o755
	}
	return a
}

func (f *fakeBackend) Version() string { return f.version }
func (f *fakeBackend) MaxRead() uint32 { return f.maxRead }

func (f *fakeBackend) Root(context.Context) (proto.Entry, error) {
	return proto.Entry{Handle: proto.Handle(""), Attr: f.attr("")}, nil
}

func (f *fakeBackend) status(op string, st uint32, name string) error {
	return &proto.StatusError{Version: f.version, Op: op, Status: st, Name: name}
}

func (f *fakeBackend) LookupPath(_ context.Context, dir proto.Handle, names []string) ([]proto.Entry, error) {
	f.mu.Lock()
	f.lookups++
	f.mu.Unlock()
	cur := string(dir)
	var out []proto.Entry
	for _, n := range names {
		if f.nodes[cur].typ == proto.TypeSymlink {
			return out, f.status("LOOKUP", 10029, n)
		}
		if f.nodes[cur].typ != proto.TypeDir {
			return out, f.status("LOOKUP", proto.StatusNotDir, n)
		}
		next := strings.TrimPrefix(cur+"/"+n, "/")
		if _, ok := f.nodes[next]; !ok {
			return out, f.status("LOOKUP", proto.StatusNoEnt, n)
		}
		cur = next
		out = append(out, proto.Entry{Name: n, Handle: proto.Handle(cur), Attr: f.attr(cur)})
	}
	return out, nil
}

func (f *fakeBackend) GetAttr(_ context.Context, h proto.Handle) (proto.Attr, error) {
	if _, ok := f.nodes[string(h)]; !ok {
		return proto.Attr{}, f.status("GETATTR", proto.StatusStale, "")
	}
	return f.attr(string(h)), nil
}

func (f *fakeBackend) children(p string) []string {
	var out []string
	for q := range f.nodes {
		if q == "" {
			continue
		}
		rest := q
		if p != "" {
			var ok bool
			if rest, ok = strings.CutPrefix(q, p+"/"); !ok {
				continue
			}
		}
		if !strings.Contains(rest, "/") {
			out = append(out, rest)
		}
	}
	sort.Strings(out)
	return out
}

func (f *fakeBackend) ReadDir(_ context.Context, dir proto.Handle, cookie uint64, verf [8]byte, _ uint32) ([]proto.DirEntry, [8]byte, bool, error) {
	if f.nodes[string(dir)].typ != proto.TypeDir {
		return nil, verf, false, f.status("READDIR", proto.StatusNotDir, "")
	}
	names := f.children(string(dir))
	start := min(int(cookie), len(names)) //nolint:gosec // test
	end := len(names)
	if f.pageSize > 0 {
		end = min(start+f.pageSize, end)
	}
	var out []proto.DirEntry
	for i := start; i < end; i++ {
		p := strings.TrimPrefix(string(dir)+"/"+names[i], "/")
		e := proto.DirEntry{Name: names[i], Cookie: uint64(i + 1), Handle: proto.Handle(p)} //nolint:gosec // test
		if !f.noAttrs {
			a := f.attr(p)
			e.Attr = &a
		}
		out = append(out, e)
	}
	return out, [8]byte{1}, end == len(names), nil
}

func (f *fakeBackend) ReadLink(_ context.Context, h proto.Handle) (string, error) {
	n := f.nodes[string(h)]
	if n.typ != proto.TypeSymlink {
		return "", f.status("READLINK", proto.StatusInval, "")
	}
	return n.target, nil
}

func (f *fakeBackend) Read(ctx context.Context, h proto.Handle, off uint64, n uint32) ([]byte, bool, error) {
	f.mu.Lock()
	f.reads++
	err := f.failRead
	gate := f.readGate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
	if err != nil {
		return nil, false, err
	}
	nd, ok := f.nodes[string(h)]
	if !ok {
		return nil, false, f.status("READ", proto.StatusStale, "")
	}
	n = min(n, f.maxRead)
	start := min(int(off), len(nd.data)) //nolint:gosec // test
	end := min(start+int(n), len(nd.data))
	return []byte(nd.data[start:end]), end == len(nd.data), nil
}

func (f *fakeBackend) Open(_ context.Context, h proto.Handle) (proto.OpenFile, error) {
	cur := f.opens.Add(1)
	for {
		m := f.maxOpens.Load()
		if cur <= m || f.maxOpens.CompareAndSwap(m, cur) {
			break
		}
	}
	return &fakeFile{f: f, h: h}, nil
}

func (f *fakeBackend) Close(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

type fakeFile struct {
	f *fakeBackend
	h proto.Handle
}

func (ff *fakeFile) ReadAt(ctx context.Context, p []byte, off int64) (int, bool, error) {
	n := 0
	for n < len(p) {
		data, eof, err := ff.f.Read(ctx, ff.h, uint64(off)+uint64(n), uint32(len(p)-n)) //nolint:gosec // test
		if err != nil {
			return n, false, err
		}
		n += copy(p[n:], data)
		if eof {
			return n, true, nil
		}
		if len(data) == 0 {
			return n, false, io.ErrNoProgress
		}
	}
	return n, false, nil
}

func (ff *fakeFile) Close(context.Context) error {
	ff.f.opens.Add(-1)
	return nil
}

// dialFake returns a backend dialer that serves f for the listed versions
// and reports ErrVersionUnsupported for the rest.
func dialFake(f *fakeBackend, supported ...string) backendDialer {
	return func(_ context.Context, _ proto.Config, version string) (proto.Backend, error) {
		for _, s := range supported {
			if s == version {
				f.version = version
				return f, nil
			}
		}
		return nil, errors.Join(proto.ErrVersionUnsupported, errors.New("fake: no "+version))
	}
}

// staleDir fails a ReadDir call with NFS4ERR_NOT_SAME as scripted.
type staleDir struct {
	*fakeBackend
	mu    sync.Mutex
	calls int
	fail  func(call int) error
}

func (s *staleDir) ReadDir(ctx context.Context, d proto.Handle, c uint64, v [8]byte, m uint32) ([]proto.DirEntry, [8]byte, bool, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()
	if err := s.fail(call); err != nil {
		return nil, v, false, err
	}
	return s.fakeBackend.ReadDir(ctx, d, c, v, m)
}

func (f *fakeBackend) Ping(context.Context) error { return nil }
