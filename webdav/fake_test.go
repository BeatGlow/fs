package webdav

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

var fakeMod = time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)

func fakeTree() fstest.MapFS {
	big := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	return fstest.MapFS{
		"a.txt":                {Data: []byte("0123456789"), ModTime: fakeMod},
		"big.bin":              {Data: big, ModTime: fakeMod},
		"music/Björk #1.flac":  {Data: []byte("flacdata"), ModTime: fakeMod},
		"music/sub/deep.mp3":   {Data: []byte("mp3"), ModTime: fakeMod},
		"music/empty/.keep":    {Data: nil, ModTime: fakeMod},
		"has space/file 2.bin": {Data: []byte("bin"), ModTime: fakeMod},
		"plus+and%pct.txt":     {Data: []byte("odd"), ModTime: fakeMod},
	}
}

// fakeFS starts a fake server serving fakeTree at /dav and dials it.
func fakeFS(t *testing.T, so *davtest.Options, o *Options, extra ...fs.OpenOption) (*FS, *davtest.Server) {
	t.Helper()
	if so == nil {
		so = &davtest.Options{}
	}
	so.Prefix = "/dav"
	srv := davtest.NewServer(t, fakeTree(), so)
	if o == nil {
		o = &Options{}
	}
	f, err := Dial(context.Background(), srv.URL(), append([]fs.OpenOption{use(o)}, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

// fakeFSMem is fakeFS for a test inside a [synctest] bubble: the server
// listens on an in-memory listener and the client dials it, so the bubble's
// clock can advance while a request is in flight.
func fakeFSMem(t *testing.T, so *davtest.Options, o *Options, extra ...fs.OpenOption) (*FS, *davtest.Server) {
	t.Helper()
	ln := memnet.NewListener()
	var opts davtest.Options
	if so != nil {
		opts = *so
	}
	opts.Listener = ln
	return fakeFS(t, &opts, o, append([]fs.OpenOption{WithTransport(ln.Transport())}, extra...)...)
}

func TestFakeTestFS(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	if err := fstest.TestFS(f, "a.txt", "big.bin", "music/Björk #1.flac", "music/sub/deep.mp3", "has space/file 2.bin", "plus+and%pct.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestFakeStat(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, nil)
	fi, err := f.Stat("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if fi.Name() != "a.txt" || fi.Size() != 10 || fi.IsDir() || fi.Mode() != 0o444 || !fi.ModTime().Equal(fakeMod) {
		t.Errorf("a.txt = %v", fi)
	}
	id, ok := fi.(fs.IdentityInfo)
	if !ok || id.Version() == "" || !strings.HasPrefix(id.Version(), `"`) {
		t.Errorf("identity = %v %v", id, ok)
	}
	if a, ok := fi.Sys().(*Attr); !ok || a.ETag != id.Version() || a.ContentType == "" {
		t.Errorf("Sys = %#v", fi.Sys())
	}
	if v := fs.Version(fi); v != id.Version() {
		t.Errorf("fs.Version = %q", v)
	}
	for _, name := range []string{"music", "music/sub", "music/empty", "."} {
		d, err := f.Stat(name)
		if err != nil || !d.IsDir() || d.Mode() != gofs.ModeDir|0o555 {
			t.Errorf("Stat(%q) = %v, %v", name, d, err)
		}
	}
	if d, _ := f.Stat("."); d.Name() != "." {
		t.Errorf("root name = %q", d.Name())
	}
	if d, _ := f.Stat("music/sub"); d.Name() != "sub" {
		t.Errorf("name = %q", d.Name())
	}
	if fi, err := f.Stat("music/Björk #1.flac"); err != nil || fi.Size() != 8 {
		t.Errorf("unicode name: %v %v", fi, err)
	}
	if fi, err := f.Stat("plus+and%pct.txt"); err != nil || fi.Size() != 3 {
		t.Errorf("odd name: %v %v", fi, err)
	}
	if _, err := f.Stat("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	var pe *gofs.PathError
	var we *Error
	_, err = f.Stat("nope")
	if !errors.As(err, &pe) || pe.Op != "stat" || pe.Path != "nope" || !errors.As(err, &we) || we.Status != 404 || we.Op != "PROPFIND" {
		t.Errorf("err = %#v", err)
	}
	// Stat never sends allprop and every PROPFIND is Depth 0.
	st := srv.Stats()
	if st.Methods["PROPFIND"] == 0 || st.Methods["GET"] != 0 {
		t.Errorf("stats = %+v", st.Methods)
	}
}

func TestFakeStatTyped(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	ti, err := f.StatTyped("a.txt")
	if err != nil || ti.FSType() != "webdav" || ti.Size() != 10 {
		t.Errorf("StatTyped = %v %v", ti, err)
	}
	if _, ok := ti.(fs.IdentityInfo); !ok {
		t.Error("identity lost")
	}
	if _, err := fs.StatTypedContext(context.Background(), f, "nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

func TestFakeReadDir(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, nil)
	ents, err := f.ReadDir("music")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, "|"); got != "Björk #1.flac|empty|sub" {
		t.Errorf("names = %s", got)
	}
	for _, e := range ents {
		if e.IsDir() != (e.Type() == gofs.ModeDir) {
			t.Errorf("%s: IsDir/Type disagree", e.Name())
		}
	}
	before := srv.Stats().Requests
	fi, err := ents[0].Info()
	if err != nil || fi.Size() != 8 || fi.ModTime().IsZero() {
		t.Errorf("Info = %v %v", fi, err)
	}
	if srv.Stats().Requests != before {
		t.Error("DirEntry.Info made a request")
	}
	root, err := f.ReadDir(".")
	if err != nil || len(root) != 5 {
		t.Errorf("root: %d entries, %v", len(root), err)
	}
	if _, err := f.ReadDir("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("missing dir: %v", err)
	}
	empty, err := f.ReadDir("music/empty")
	if err != nil || len(empty) != 1 {
		t.Errorf("music/empty = %v, %v", empty, err)
	}
	// Only read-only methods reached the server.
	for m := range srv.Stats().Methods {
		switch m {
		case "OPTIONS", "PROPFIND", "HEAD", "GET":
		default:
			t.Errorf("method %s", m)
		}
	}
}

func TestFakeOpenAndRead(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, &Options{ReadAheadBytes: 4096})
	file, err := f.OpenContext(context.Background(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if srv.Stats().Methods["GET"] != 0 {
		t.Error("Open sent a GET")
	}
	fi, _ := file.Stat()
	want := fakeTree()["big.bin"].Data
	if fi.Size() != int64(len(want)) {
		t.Errorf("size = %d", fi.Size())
	}
	p := make([]byte, 100)
	if n, err := file.ReadAtContext(context.Background(), p, 4464); err != nil || !bytes.Equal(p[:n], want[4464:4564]) {
		t.Errorf("ReadAt: %d %v", n, err)
	}
	if n, err := file.(io.ReaderAt).ReadAt(p, int64(len(want))-10); !errors.Is(err, io.EOF) || n != 10 {
		t.Errorf("ReadAt at end: %d %v", n, err)
	}
	all, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(all, want) {
		t.Errorf("ReadAll: %d bytes, %v", len(all), err)
	}
	if _, err := file.(io.Seeker).Seek(-5, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	if tail, _ := io.ReadAll(file); !bytes.Equal(tail, want[len(want)-5:]) {
		t.Errorf("tail = %q", tail)
	}
	if _, ok := file.(interface{ PreferredReadSize() int }); !ok {
		t.Error("no PreferredReadSize")
	}
	// io.Copy through the fs.Reader adapter.
	if _, err := file.(io.Seeker).Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, fs.NewReader(context.Background(), file)); err != nil || !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("Copy: %d bytes, %v", buf.Len(), err)
	}
}

func TestFakeOpenErrors(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	if _, err := f.Open("nope.txt"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Open missing: %v", err)
	}
	d, err := f.Open("music")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if _, err := d.Read(make([]byte, 1)); err == nil {
		t.Error("Read on a directory succeeded")
	}
	df := d.(fs.File)
	if _, err := df.ReadAtContext(nil, make([]byte, 1), 0); !errors.Is(err, gofs.ErrInvalid) { //nolint:staticcheck // nil ctx is valid
		t.Errorf("ReadAt on dir: %v", err)
	}
	if _, err := df.SeekContext(nil, 0, 0); !errors.Is(err, gofs.ErrInvalid) { //nolint:staticcheck // nil ctx is valid
		t.Errorf("Seek on dir: %v", err)
	}
	if _, err := d.(gofs.ReadDirFile).ReadDir(-1); err != nil {
		t.Errorf("ReadDir: %v", err)
	}
	a, _ := f.Open("a.txt")
	defer func() { _ = a.Close() }()
	if _, err := a.(gofs.ReadDirFile).ReadDir(-1); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadDir on file: %v", err)
	}
}

func TestFakeDirFilePaging(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, nil)
	d, err := f.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	rd := d.(gofs.ReadDirFile)
	var names []string
	for {
		ents, err := rd.ReadDir(4)
		for _, e := range ents {
			names = append(names, e.Name())
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(ents) > 4 {
			t.Fatalf("page of %d", len(ents))
		}
	}
	if len(names) != 5 || names[0] != "a.txt" {
		t.Errorf("names = %v", names)
	}
	if rest, err := rd.ReadDir(-1); err != nil || len(rest) != 0 {
		t.Errorf("after EOF: %v %v", rest, err)
	}
	if n := srv.Stats().Methods["PROPFIND"]; n != 2 { // Open's Depth 0, one listing
		t.Errorf("PROPFINDs = %d, want 2", n)
	}
}

func TestFakeReadFile(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	b, err := f.ReadFile("a.txt")
	if err != nil || string(b) != "0123456789" {
		t.Errorf("ReadFile = %q, %v", b, err)
	}
	if _, err := f.ReadFile("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := f.ReadFile("music"); err == nil {
		t.Error("ReadFile on a directory succeeded")
	}
	small, _ := fakeFS(t, nil, &Options{MaxReadFile: 100})
	if _, err := small.ReadFile("big.bin"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("over limit: %v", err)
	}
	if b, err := small.ReadFile("a.txt"); err != nil || len(b) != 10 {
		t.Errorf("under limit: %q %v", b, err)
	}
}

func TestFakeSub(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	sub, err := f.Sub("music")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := gofs.ReadFile(sub, "Björk #1.flac"); err != nil || string(b) != "flacdata" {
		t.Errorf("ReadFile = %q %v", b, err)
	}
	if _, err := gofs.Stat(sub, "sub/deep.mp3"); err != nil {
		t.Error(err)
	}
	subsub, err := sub.(gofs.SubFS).Sub("sub")
	if err != nil {
		t.Fatal(err)
	}
	if ents, err := gofs.ReadDir(subsub, "."); err != nil || len(ents) != 1 || ents[0].Name() != "deep.mp3" {
		t.Errorf("ReadDir = %v %v", ents, err)
	}
	if err := fstest.TestFS(sub, "Björk #1.flac", "sub/deep.mp3"); err != nil {
		t.Error(err)
	}
	if same, err := f.Sub("."); err != nil || same == nil {
		t.Errorf("Sub(.) = %v %v", same, err)
	}
	if _, err := f.Sub("a.txt"); err == nil {
		t.Error("Sub of a file succeeded")
	}
	if _, err := f.Sub("nope"); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("Sub missing: %v", err)
	}
	// Closing a view does nothing; closing the FS ends everything.
	_ = sub.(*FS).Close()
	if _, err := gofs.Stat(sub, "."); err != nil {
		t.Errorf("after view Close: %v", err)
	}
	_ = f.Close()
	if _, err := gofs.Stat(sub, "."); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("after FS Close: %v", err)
	}
	if _, err := f.Sub("music"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Sub after Close: %v", err)
	}
}

func TestFakeChangedETag(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, nil)
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	srv.Faults().Add(davtest.Fault{Kind: davtest.FaultETagChange, Method: "GET", Count: -1})
	_, err = file.(io.ReaderAt).ReadAt(make([]byte, 10), 0)
	if !errors.Is(err, ErrChanged) || !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("err = %v", err)
	}
}

func TestFakeWeakETag(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, &davtest.Options{WeakETags: true}, nil)
	fi, err := f.Stat("a.txt")
	if err != nil || !strings.HasPrefix(fi.(fs.IdentityInfo).Version(), "W/") {
		t.Fatalf("version = %v %v", fi, err)
	}
	b, err := f.ReadFile("a.txt")
	if err != nil || string(b) != "0123456789" {
		t.Errorf("ReadFile = %q %v", b, err)
	}
	file, _ := f.Open("a.txt")
	defer func() { _ = file.Close() }()
	if n, err := file.(io.ReaderAt).ReadAt(make([]byte, 4), 2); err != nil || n != 4 {
		t.Errorf("ReadAt = %d %v", n, err)
	}
}

func TestFakeOCExtension(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, &davtest.Options{OC: true}, &Options{Extensions: []string{"oc"}})
	fi, err := f.Stat("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := fs.FileID(fi); !ok || id == "" {
		t.Errorf("FileID = %q %v", id, ok)
	}
	plain, _ := fakeFS(t, &davtest.Options{OC: true}, nil)
	fi, _ = plain.Stat("a.txt")
	if id, ok := fs.FileID(fi); ok {
		t.Errorf("FileID without the extension = %q", id)
	}
}

func TestFakeStatusMapping(t *testing.T) {
	t.Parallel()
	tests := []struct {
		status int
		is     error
	}{
		{403, gofs.ErrPermission}, {404, gofs.ErrNotExist}, {405, errors.ErrUnsupported}, {501, errors.ErrUnsupported}, {410, gofs.ErrNotExist},
	}
	for _, tc := range tests {
		f, srv := fakeFS(t, nil, &Options{RetryTimeout: -1})
		srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStatus, Method: "PROPFIND", Status: tc.status, Count: -1})
		_, err := f.Stat("a.txt")
		var we *Error
		if !errors.Is(err, tc.is) || !errors.As(err, &we) || we.Status != tc.status {
			t.Errorf("%d: err = %v", tc.status, err)
		}
		if _, err := f.ReadDir("music"); !errors.Is(err, tc.is) {
			t.Errorf("%d: ReadDir err = %v", tc.status, err)
		}
	}
}

func TestFakeRetries(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, nil)
	srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStatus, Method: "PROPFIND", Status: 503, RetryAfter: "0", Count: 2})
	if _, err := f.Stat("a.txt"); err != nil {
		t.Errorf("Stat after two 503s: %v", err)
	}
}

func TestFakeContext(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.StatContext(ctx, "a.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("Stat: %v", err)
	}
	if _, err := f.OpenContext(ctx, "a.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("Open: %v", err)
	}
	if _, err := f.ReadDirContext(ctx, "."); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadDir: %v", err)
	}
	if _, err := f.ReadFileContext(ctx, "a.txt"); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadFile: %v", err)
	}
	d, _ := f.Open(".")
	defer func() { _ = d.Close() }()
	if _, err := d.(fs.File).ReadDirContext(ctx, -1); !errors.Is(err, context.Canceled) {
		t.Errorf("File.ReadDir: %v", err)
	}
}

func TestFakeStallingListingFails(t *testing.T) {
	t.Parallel()
	// In a bubble the 100ms stall timeout is exact, and the bubble reports a
	// goroutine the client or the server leaves behind after the stall.
	synctest.Test(t, func(t *testing.T) {
		f, srv := fakeFSMem(t, nil, &Options{StallTimeout: 100 * time.Millisecond, RetryTimeout: -1})
		srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStall, Method: "PROPFIND", Count: -1})
		start := time.Now()
		_, err := f.ReadDir("music")
		if err == nil {
			t.Error("stalled listing succeeded")
		}
		if d := time.Since(start); d != 100*time.Millisecond {
			t.Errorf("listing failed after %v, want the 100ms stall timeout (err %v)", d, err)
		}
	})
}

func TestFakeOversizedListing(t *testing.T) {
	t.Parallel()
	f, srv := fakeFS(t, nil, &Options{MaxResponseBytes: 8 << 10})
	srv.Faults().Add(davtest.Fault{Kind: davtest.FaultOversize, Method: "PROPFIND", Size: 1 << 20, Count: -1})
	if _, err := f.ReadDir("music"); err == nil {
		t.Error("oversized listing accepted")
	}
}

func TestFakeConcurrentReaders(t *testing.T) {
	t.Parallel()
	f, _ := fakeFS(t, nil, nil)
	want := fakeTree()["big.bin"].Data
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			file, err := f.Open("big.bin")
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = file.Close() }()
			off := int64(i * 2000)
			p := make([]byte, 1500)
			if n, err := file.(io.ReaderAt).ReadAt(p, off); err != nil || !bytes.Equal(p[:n], want[off:off+1500]) {
				t.Errorf("reader %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestFakeAuth(t *testing.T) {
	t.Parallel()
	for _, mode := range []struct {
		name string
		auth davtest.AuthMode
		alg  string
	}{
		{"basic", davtest.AuthBasic, ""},
		{"digest md5", davtest.AuthDigest, "MD5"},
		{"digest sha256", davtest.AuthDigest, "SHA-256"},
	} {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			var calls int
			prov := fs.CredentialsFunc(func(_ context.Context, r fs.CredentialRequest) (fs.Credentials, error) {
				calls++
				if r.Realm != "davtest" || r.URL == nil || r.URL.User != nil && func() bool { _, ok := r.URL.User.Password(); return ok }() {
					t.Errorf("request = %+v", r)
				}
				return fs.Credentials{Username: "user", Password: "secret"}, nil
			})
			f, srv := fakeFS(t, &davtest.Options{Auth: mode.auth, DigestAlgorithm: mode.alg}, &Options{AllowInsecureAuth: true}, fs.WithCredentials(prov))
			for i := 0; i < 3; i++ {
				if b, err := f.ReadFile("a.txt"); err != nil || string(b) != "0123456789" {
					t.Fatalf("ReadFile = %q %v", b, err)
				}
			}
			if calls != 1 {
				t.Errorf("provider calls = %d", calls)
			}
			if u := srv.Stats().Unauthorized; u != 1 {
				t.Errorf("401 answers = %d, want 1", u)
			}
		})
	}
	_, srv := fakeFS(t, &davtest.Options{Auth: davtest.AuthBasic}, &Options{AllowInsecureAuth: true}, fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "user", Password: "secret"})))
	if _, err := Dial(context.Background(), srv.URL(), use(&Options{AllowInsecureAuth: true}), fs.WithCredentials(fs.StaticCredentials(fs.Credentials{Username: "user", Password: "wrong"}))); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("wrong password: %v", err)
	}
}
