package upnp

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

// content returns n deterministic bytes.
func content(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7) + seed
	}
	return b
}

// library is a small music tree.
func library() *upnptest.Node {
	return &upnptest.Node{Children: []*upnptest.Node{
		{Title: "Music", Container: true, Children: []*upnptest.Node{
			{Title: "Artist", Container: true, Children: []*upnptest.Node{
				{Title: "Album", Container: true, Children: []*upnptest.Node{
					{Title: "01 First", Content: content(3000, 1), Artist: "Artist", Album: "Album", TrackNumber: 1, Date: "2019-05-01", Duration: "0:03:15.500"},
					{Title: "02 Second.mp3", Content: content(5000, 2), TrackNumber: 2},
					{Title: "Intro", ID: "b", Content: content(10, 3)},
					{Title: "Intro", ID: "a", Content: content(11, 4)},
					{Title: "AC/DC", Content: content(12, 5)},
					{Title: "", ID: "empty", Content: content(13, 6)},
				}},
			}},
		}},
		{Title: "Photos", ID: "photos", Container: true},
	}}
}

func newServer(t *testing.T, root *upnptest.Node) *upnptest.Server {
	t.Helper()
	s := upnptest.New(root)
	t.Cleanup(s.Close)
	return s
}

func dialT(t *testing.T, s *upnptest.Server, opts ...fs.OpenOption) *FS {
	t.Helper()
	f, err := Dial(t.Context(), s.DescURL(), opts...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// dialMem starts a server on an in-memory listener and dials it through a
// transport, for a test inside a [synctest] bubble: the bubble's clock can then
// advance while a request is in flight.
func dialMem(t *testing.T, root *upnptest.Node, opts ...fs.OpenOption) (*upnptest.Server, *FS) {
	t.Helper()
	ln := memnet.NewListener()
	s := upnptest.NewOn(root, ln)
	t.Cleanup(s.Close)
	return s, dialT(t, s, append([]fs.OpenOption{WithTransport(ln.Transport())}, opts...)...)
}

const album = "Music/Artist/Album"

func TestTestFS(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s, WithPageSize(2))
	if err := fstest.TestFS(f, album+"/01 First.mp3", album+"/Intro.mp3", album+"/Intro (2).mp3", album+"/AC∕DC.mp3", album+"/empty.mp3", "Photos"); err != nil {
		t.Fatal(err)
	}
}

func TestReadDirNames(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s, WithPageSize(1))
	ents, err := f.ReadDir(album)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{"01 First.mp3", "02 Second.mp3", "AC∕DC.mp3", "Intro (2).mp3", "Intro.mp3", "empty.mp3"}
	if !slices.Equal(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}
	// The lower object ID keeps the plain name.
	fi, err := f.Stat(album + "/Intro.mp3")
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := ItemOf(fi); it.ObjectID != "a" {
		t.Errorf("Intro.mp3 is object %q, want a", it.ObjectID)
	}
}

func TestReadFileAndMetadata(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	got, err := f.ReadFile(album + "/01 First.mp3")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content(3000, 1)) {
		t.Error("ReadFile returned the wrong bytes")
	}
	fi, err := f.Stat(album + "/01 First.mp3")
	if err != nil {
		t.Fatal(err)
	}
	it, ok := ItemOf(fi)
	if !ok {
		t.Fatal("Sys is not an *Item")
	}
	if it.Artist != "Artist" || it.Album != "Album" || it.TrackNumber != 1 || it.Size != 3000 || it.MIME != "audio/mpeg" {
		t.Errorf("Item = %+v", it)
	}
	if it.Duration != 3*time.Minute+15*time.Second+500*time.Millisecond {
		t.Errorf("Duration = %v", it.Duration)
	}
	if want := time.Date(2019, 5, 1, 0, 0, 0, 0, time.UTC); !fi.ModTime().Equal(want) {
		t.Errorf("ModTime = %v, want %v", fi.ModTime(), want)
	}
	id, ok := fs.FileID(fi)
	if !ok || !strings.HasPrefix(id, s.UDN+"/") {
		t.Errorf("FileID = %q", id)
	}
	if v := fs.Version(fi); !strings.HasPrefix(v, "h:") {
		t.Errorf("Version = %q, want a hash", v)
	}
	tfi, err := f.StatTyped(album)
	if err != nil || tfi.FSType() != "upnp" || !tfi.IsDir() {
		t.Errorf("StatTyped = %v, %v", tfi, err)
	}
}

func TestIDPath(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	fi, err := f.Stat(album + "/Intro (2).mp3")
	if err != nil {
		t.Fatal(err)
	}
	it, _ := ItemOf(fi)
	before := s.Browses()
	b, err := f.ReadFile("~id=" + it.ObjectID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, content(10, 3)) {
		t.Error("~id read the wrong object")
	}
	if n := s.Browses() - before; n != 1 {
		t.Errorf("~id lookup took %d Browse calls, want 1", n)
	}
	for _, tc := range []struct {
		name string
		want error
	}{
		{"~id=nosuch", gofs.ErrNotExist},
		{"~id=%zz", gofs.ErrInvalid},
		{"~id=", gofs.ErrInvalid},
	} {
		if _, err := f.Stat(tc.name); !errors.Is(err, tc.want) {
			t.Errorf("Stat(%q) = %v, want %v", tc.name, err, tc.want)
		}
	}
	var ue *Error
	if _, err := f.Stat("~id=nosuch"); !errors.As(err, &ue) || ue.Code != 701 {
		t.Errorf("Stat(~id=nosuch) = %v, want *Error 701", err)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	for _, tc := range []struct {
		op, name string
		call     func(string) error
		want     error
	}{
		{"stat", "nosuch", func(n string) error { _, err := f.Stat(n); return err }, gofs.ErrNotExist},
		{"stat", album + "/01 First.mp3/x", func(n string) error { _, err := f.Stat(n); return err }, gofs.ErrNotExist},
		{"open", "../x", func(n string) error { _, err := f.Open(n); return err }, gofs.ErrInvalid},
		{"readdir", album + "/01 First.mp3", func(n string) error { _, err := f.ReadDir(n); return err }, gofs.ErrInvalid},
		{"readfile", album, func(n string) error { _, err := f.ReadFile(n); return err }, nil},
		{"sub", album + "/01 First.mp3", func(n string) error { _, err := f.Sub(n); return err }, nil},
		{"stat", strings.Repeat("a/", 70) + "a", func(n string) error { _, err := f.Stat(n); return err }, ErrLimit},
	} {
		err := tc.call(tc.name)
		var pe *gofs.PathError
		if !errors.As(err, &pe) {
			t.Errorf("%s(%q) = %v, want a *PathError", tc.op, tc.name, err)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s(%q) = %v, want %v", tc.op, tc.name, err, tc.want)
		}
	}
}

func TestSubAndContainerPath(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	sub, err := f.Sub("Music/Artist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gofs.Stat(sub, "Album/Intro.mp3"); err != nil {
		t.Error(err)
	}
	_ = sub.(*FS).Close() // a view: does nothing
	if _, err := f.Stat("Music"); err != nil {
		t.Errorf("Stat after closing a view: %v", err)
	}

	u := strings.Replace(s.URL, "http://", "upnp://", 1) + "/Music/Artist?desc=" + s.DescPath
	g, err := fs.Open(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = g.(io.Closer).Close() }()
	if g.Type() != "upnp" {
		t.Errorf("Type = %q", g.Type())
	}
	if _, err := g.StatContext(t.Context(), "Album/AC∕DC.mp3"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"/nosuch", "/Music/Artist/Album/Intro.mp3"} {
		u := strings.Replace(s.URL, "http://", "upnp://", 1) + bad + "?desc=" + s.DescPath
		if _, err := fs.Open(t.Context(), u); err == nil {
			t.Errorf("Open(%q) succeeded", u)
		}
	}
}

func TestOpenURLForms(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	host := strings.TrimPrefix(s.URL, "http://")
	for _, tc := range []struct {
		url string
		ok  bool
	}{
		{"upnp://" + host + "/", true}, // desc found by probing well-known paths
		{"upnp://" + host + "/?desc=rootDesc.xml", true},
		{"upnp://" + host + "/?desc=/other.xml", false},
		{"upnp://" + host + "/?bogus=1", false},
		{"upnp://" + host + "/?page=0&page=1", false},
		{"upnp://" + host + "/?page=9999", false},
		{"upnp://00000000-1111-2222-3333-444444444444/", false},
		{"upnp:///x", false},
		{"ftp://" + host + "/", false},
	} {
		f, err := fs.Open(t.Context(), tc.url)
		if (err == nil) != tc.ok {
			t.Errorf("Open(%q) error = %v, want ok %v", tc.url, err, tc.ok)
		}
		if f != nil {
			_ = f.(io.Closer).Close()
		}
	}
	if _, err := Dial(t.Context(), "ftp://"+host+"/"); err == nil {
		t.Error("Dial(ftp) succeeded")
	}
	if _, err := Dial(t.Context(), s.DescURL(), WithPageSize(-1)); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("Dial with a negative page size = %v", err)
	}
}

func TestReadSeek(t *testing.T) {
	t.Parallel()
	for _, quirk := range []string{"ranges", "noranges"} {
		t.Run(quirk, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, library())
			s.NoRanges = quirk == "noranges"
			f := dialT(t, s)
			want := content(5000, 2)
			fl, err := f.Open(album + "/02 Second.mp3")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fl.Close() }()
			file := fl.(*File)
			if file.PreferredReadSize() <= 0 {
				t.Error("PreferredReadSize <= 0")
			}
			// Sequential reads use one GET.
			gets := s.MediaGets()
			got, err := io.ReadAll(file)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("ReadAll = %d bytes, %v", len(got), err)
			}
			if n := s.MediaGets() - gets; n != 1 {
				t.Errorf("sequential read used %d GETs, want 1", n)
			}
			if n, err := file.Read(make([]byte, 10)); n != 0 || !errors.Is(err, io.EOF) {
				t.Errorf("Read at EOF = %d, %v", n, err)
			}
			if _, err := file.Seek(-100, io.SeekEnd); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 100)
			if _, err := io.ReadFull(file, buf); err != nil || !bytes.Equal(buf, want[4900:]) {
				t.Errorf("read after SeekEnd: %v", err)
			}
			if _, err := file.Seek(10, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			if pos, _ := file.Seek(5, io.SeekCurrent); pos != 15 {
				t.Errorf("SeekCurrent = %d", pos)
			}
			n, err := file.ReadAt(buf, 1000)
			if n != 100 || err != nil || !bytes.Equal(buf, want[1000:1100]) {
				t.Errorf("ReadAt = %d, %v", n, err)
			}
			n, err = file.ReadAt(buf, 4950)
			if n != 50 || !errors.Is(err, io.EOF) {
				t.Errorf("ReadAt at the end = %d, %v", n, err)
			}
			for _, bad := range []struct {
				off    int64
				whence int
			}{{-1, io.SeekStart}, {0, 7}} {
				if _, err := file.Seek(bad.off, bad.whence); !errors.Is(err, gofs.ErrInvalid) {
					t.Errorf("Seek(%d, %d) = %v", bad.off, bad.whence, err)
				}
			}
			if _, err := file.ReadAt(buf, -1); !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("ReadAt(-1) = %v", err)
			}
			if _, err := file.ReadDir(1); !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("ReadDir on a file = %v", err)
			}
		})
	}
}

func TestNoRangesFarOffset(t *testing.T) {
	t.Parallel()
	big := content(3<<20, 9)
	s := newServer(t, &upnptest.Node{Children: []*upnptest.Node{{Title: "big", Content: big}}})
	s.NoRanges = true
	f := dialT(t, s)
	fl, err := f.Open("big.mp3")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	file := fl.(*File)
	buf := make([]byte, 10)
	if _, err := file.ReadAt(buf, 2<<20); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ReadAt past 1 MiB on a server without ranges = %v, want ErrUnsupported", err)
	}
	if _, err := file.Seek(2<<20, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Read(buf); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Read after a far Seek = %v, want ErrUnsupported", err)
	}
	// Sequential reading of the whole file still works.
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(got, big) {
		t.Errorf("ReadAll = %d bytes, %v", len(got), err)
	}
}

func TestBadContentRange(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	s.BadContentRange = true
	f := dialT(t, s)
	fl, err := f.Open(album + "/02 Second.mp3")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	file := fl.(*File)
	if _, err := file.ReadAt(make([]byte, 10), 100); err == nil {
		t.Error("ReadAt accepted a wrong Content-Range")
	}
	if _, err := file.Seek(100, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Read(make([]byte, 10)); err == nil {
		t.Error("Read accepted a wrong Content-Range")
	}
}

func TestUnknownSize(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		rejectHead bool
		noLength   bool
		wantSize   int64
	}{
		{"head", false, false, 3000},
		{"head rejected", true, false, 3000},
		{"stream", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, &upnptest.Node{Children: []*upnptest.Node{{Title: "x", Content: content(3000, 1), NoSize: true}}})
			s.RejectHead, s.NoContentLength = tc.rejectHead, tc.noLength
			f := dialT(t, s)
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			if fi, _ := ents[0].Info(); fi.Size() != 0 {
				t.Errorf("listed size = %d, want 0 (unknown)", fi.Size())
			}
			fi, err := f.Stat("x.mp3")
			if err != nil {
				t.Fatal(err)
			}
			if fi.Size() != tc.wantSize {
				t.Errorf("Stat size = %d, want %d", fi.Size(), tc.wantSize)
			}
			b, err := f.ReadFile("x.mp3")
			if err != nil || !bytes.Equal(b, content(3000, 1)) {
				t.Errorf("ReadFile = %d bytes, %v", len(b), err)
			}
			fl, err := f.Open("x.mp3")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fl.Close() }()
			got, err := io.ReadAll(fl)
			if err != nil || len(got) != 3000 {
				t.Errorf("ReadAll = %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestServerQuirks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		quirk func(*upnptest.Server)
		ok    bool
	}{
		{"ignore count", func(s *upnptest.Server) { s.IgnoreCount = true }, true},
		{"zero total", func(s *upnptest.Server) { s.ZeroTotal = true }, true},
		{"repeated pages", func(s *upnptest.Server) { s.RepeatPages = true }, false},
		{"empty envelope", func(s *upnptest.Server) { s.EmptyEnvelope = true }, false},
		{"bad result", func(s *upnptest.Server) { s.RawResult = "<notdidl/>" }, false},
		{"html entity", func(s *upnptest.Server) {
			s.RawResult = `<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/"><container id="c" parentID="0"><dc:title>A&nbsp;B &amp; C & D</dc:title></container></DIDL-Lite>`
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, library())
			tc.quirk(s)
			f := dialT(t, s, WithPageSize(1))
			ents, err := f.ReadDir(".")
			if (err == nil) != tc.ok {
				t.Fatalf("ReadDir error = %v, want ok %v", err, tc.ok)
			}
			if tc.ok && len(ents) == 0 {
				t.Error("no entries")
			}
		})
	}
}

func TestFaults(t *testing.T) {
	t.Parallel()
	for _, ok200 := range []bool{false, true} {
		s := newServer(t, library())
		s.Fault200 = ok200
		f := dialT(t, s)
		_, err := f.Stat("~id=missing")
		var ue *Error
		if !errors.As(err, &ue) || ue.Code != 701 || ue.Description == "" || !errors.Is(err, gofs.ErrNotExist) {
			t.Errorf("fault with 200=%v: %v", ok200, err)
		}
		if ue != nil && !strings.Contains(ue.Error(), "701") {
			t.Errorf("Error() = %q", ue.Error())
		}
	}
	for _, tc := range []struct {
		code int
		want error
	}{
		{402, gofs.ErrInvalid}, {401, errors.ErrUnsupported}, {720, nil},
	} {
		e := &Error{Code: tc.code}
		if got := e.Unwrap(); got != tc.want { //nolint:errorlint // comparing sentinels
			t.Errorf("Error{%d}.Unwrap = %v, want %v", tc.code, got, tc.want)
		}
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s, WithLimits(0, 0, 3, 0), WithPageSize(2))
	if _, err := f.ReadDir(album); !errors.Is(err, ErrLimit) {
		t.Errorf("ReadDir over MaxChildren = %v, want ErrLimit", err)
	}
	g := dialT(t, s, WithLimits(0, 200, 0, 0))
	if _, err := g.ReadDir(album); !errors.Is(err, ErrLimit) {
		t.Errorf("ReadDir over MaxDIDLSize = %v, want ErrLimit", err)
	}
	h := dialT(t, s, WithLimits(300, 0, 0, 0))
	if _, err := h.ReadDir(album); !errors.Is(err, ErrLimit) {
		t.Errorf("ReadDir over MaxResponseSize = %v, want ErrLimit", err)
	}
	r := dialT(t, s, WithMaxReadFile(100))
	if _, err := r.ReadFile(album + "/01 First.mp3"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadFile over MaxReadFile = %v", err)
	}
}

func TestHostPolicy(t *testing.T) {
	t.Parallel()
	other := newServer(t, &upnptest.Node{Children: []*upnptest.Node{{Title: "t", ResPath: "/media/t.mp3", Content: content(3000, 1)}}})
	root := &upnptest.Node{Children: []*upnptest.Node{
		{Title: "elsewhere", ResURL: "http://192.0.2.1:1/x.mp3", Content: []byte("x")},
		{Title: "local", ResURL: other.URL + "/media/t.mp3", Content: content(3000, 1)},
		{Title: "file", ResURL: "file:///etc/passwd", Content: []byte("x")},
	}}
	s := newServer(t, root)
	f := dialT(t, s)
	for _, name := range []string{"elsewhere.mp3", "file.mp3"} {
		if _, err := f.ReadFile(name); !errors.Is(err, ErrHostPolicy) {
			t.Errorf("ReadFile(%q) = %v, want ErrHostPolicy", name, err)
		}
	}
	// Another port of the same host is allowed.
	if _, err := f.ReadFile("local.mp3"); err != nil {
		t.Errorf("ReadFile on another port: %v", err)
	}
	g := dialT(t, s, WithCrossHost())
	fi, err := g.Stat("elsewhere.mp3")
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := ItemOf(fi); it.URL != "http://192.0.2.1:1/x.mp3" {
		t.Errorf("URL with crosshost = %q", it.URL)
	}
}

func TestListingCache(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s, WithListingTTL(time.Hour))
	if _, err := f.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	n := s.Browses()
	if _, err := f.Stat("Music"); err != nil {
		t.Fatal(err)
	}
	if s.Browses() != n {
		t.Error("cached listing was fetched again")
	}

	// A short TTL: unchanged SystemUpdateID reuses the listing, a bump refetches.
	g := dialT(t, s, WithListingTTL(time.Nanosecond))
	if _, err := g.ReadDir("Photos"); err != nil {
		t.Fatal(err)
	}
	n = s.Browses()
	if _, err := g.ReadDir("Photos"); err != nil {
		t.Fatal(err)
	}
	if s.Browses() != n {
		t.Error("listing refetched although SystemUpdateID is unchanged")
	}
	s.Add("photos", &upnptest.Node{Title: "new", Content: []byte("new")})
	ents, err := g.ReadDir("Photos")
	if err != nil || len(ents) != 1 {
		t.Errorf("after a change: %d entries, %v", len(ents), err)
	}

	h := dialT(t, s, WithListingTTL(-1))
	if _, err := h.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	n = s.Browses()
	if _, err := h.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	if s.Browses() == n {
		t.Error("ListingTTL -1 still cached")
	}
}

func TestSystemUpdateID(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	id1, err := f.SystemUpdateID(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.Add("0", &upnptest.Node{Title: "x"})
	id2, err := f.SystemUpdateID(t.Context())
	if err != nil || id2 == id1 {
		t.Errorf("SystemUpdateID = %d then %d, %v", id1, id2, err)
	}
	if f.UDN() != s.UDN || f.FriendlyName() != "Fake Server" {
		t.Errorf("UDN %q, name %q", f.UDN(), f.FriendlyName())
	}
}

func TestClose(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	fl, err := f.Open(album + "/02 Second.mp3")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fl.Read(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	if err := fl.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fl.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	if _, err := fl.Read(make([]byte, 1)); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Read after Close = %v", err)
	}
	_ = f.Close()
	if _, err := f.Stat("."); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after FS Close = %v", err)
	}
	if _, err := f.SystemUpdateID(t.Context()); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("SystemUpdateID after Close = %v", err)
	}
}

func TestContextCancel(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.StatContext(ctx, "Music"); !errors.Is(err, context.Canceled) {
		t.Errorf("StatContext with a done ctx = %v", err)
	}
}

// TestContextDeadline runs in a bubble, so the 20ms deadline is exact and the
// server's one second delay costs no real time.
func TestContextDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, f := dialMem(t, library())
		s.Lock()
		s.Delay = time.Second
		s.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := f.ReadDirContext(ctx, "Photos"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ReadDirContext past its deadline = %v", err)
		}
		if d := time.Since(start); d != 20*time.Millisecond {
			t.Errorf("ReadDirContext returned after %v, want 20ms", d)
		}
	})
}

func TestCallTimeout(t *testing.T) {
	t.Parallel()
	// In a bubble the call timeout takes no real time, so it can be exact and
	// the description fetch in Dial cannot run into it.
	synctest.Test(t, func(t *testing.T) {
		s, f := dialMem(t, library(), WithTimeouts(0, 500*time.Millisecond, 0))
		s.Lock()
		s.Delay = 10 * time.Second
		s.Unlock()
		start := time.Now()
		if _, err := f.ReadDir("Photos"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ReadDir with a slow server = %v, want DeadlineExceeded", err)
		}
		if d := time.Since(start); d != 500*time.Millisecond {
			t.Errorf("ReadDir returned after %v, want the 500ms call timeout", d)
		}
	})
}

func TestConcurrent(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	fl, err := f.Open(album + "/02 Second.mp3")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fl.Close() }()
	file := fl.(*File)
	want := content(5000, 2)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			if _, err := f.ReadDir(album); err != nil {
				t.Error(err)
			}
			buf := make([]byte, 200)
			off := int64(i * 250)
			if _, err := file.ReadAt(buf, off); err != nil || !bytes.Equal(buf, want[off:off+200]) {
				t.Errorf("ReadAt(%d): %v", off, err)
			}
		})
	}
	wg.Wait()
}

func TestServerSortAndFilterFallback(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	s.SortCaps = "dc:title,upnp:class"
	f := dialT(t, s, WithServerSort())
	if _, err := f.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	if got := s.LastArgs()["SortCriteria"]; got != "+dc:title" {
		t.Errorf("SortCriteria = %q", got)
	}
	g := dialT(t, s, WithFilterAll())
	if _, err := g.ReadDir("Photos"); err != nil {
		t.Fatal(err)
	}
	if got := s.LastArgs()["Filter"]; got != "*" {
		t.Errorf("Filter = %q, want *", got)
	}

	// A server that rejects the property list: one retry with "*", which
	// sticks.
	r := newServer(t, library())
	r.RejectFilter = true
	h := dialT(t, r)
	if _, err := h.ReadDir("."); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Stat("~id=photos"); err != nil {
		t.Fatal(err)
	}
	if n := r.Browses(); n != 3 {
		t.Errorf("%d Browse calls, want 3 (rejected, retried, then * directly)", n)
	}
	// A fault the filter cannot explain is returned as is.
	if _, err := h.Stat("~id=nosuch"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Stat(~id=nosuch) = %v", err)
	}
}

func TestRequestHeaders(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var agents []string
	s := newServer(t, library())
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		agents = append(agents, r.Header.Get("User-Agent"))
		mu.Unlock()
		return http.DefaultTransport.RoundTrip(r)
	})
	f := dialT(t, s, WithTransport(rt), WithUserAgent("test-agent"))
	if _, err := f.ReadFile(album + "/01 First.mp3"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, a := range agents {
		if a != "test-agent" {
			t.Errorf("User-Agent = %q", a)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
