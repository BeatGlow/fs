package ftp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

func names(ents []fs.DirEntry) []string {
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.Name()
	}
	return out
}

func TestDialects(t *testing.T) {
	t.Parallel()
	want := []string{"-la", "a.flac", "b c.flac", "sub"}
	tests := []struct {
		name string
		opts ftptest.Options
		q    string
	}{
		{name: "mlsd"},
		{name: "unix", opts: ftptest.Options{NoMLSD: true}},
		{name: "unix forced", q: "nomlsd"},
		{name: "dos", opts: ftptest.Options{NoMLSD: true, ListFormat: ftptest.ListDOS}},
		{name: "nlst fallback", opts: ftptest.Options{NoMLSD: true, ListFormat: ftptest.ListGarbage}},
		{name: "nlst without size", opts: ftptest.Options{NoMLSD: true, NoSIZE: true, ListFormat: ftptest.ListGarbage}},
		{name: "multi-line and delay", opts: ftptest.Options{MultiLine: true, Delay120: true}},
		{name: "no feat", opts: ftptest.Options{NoFEAT: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &tc.opts)
			f := dialURL(t, urlFor(srv, "ftp", "/", tc.q))
			ents, err := f.ReadDir("music")
			if err != nil || !slices.Equal(names(ents), want) {
				t.Fatalf("ReadDir(music) = %q, %v; want %q", names(ents), err, want)
			}
			for _, e := range ents {
				if e.IsDir() != (e.Name() == "sub") {
					t.Errorf("entry %q IsDir = %v", e.Name(), e.IsDir())
				}
			}
			fi, err := f.Stat("music/a.flac")
			if err != nil || fi.IsDir() {
				t.Fatalf("Stat(music/a.flac) = %v, %v", fi, err)
			}
			sizeKnown := !tc.opts.NoSIZE || tc.opts.ListFormat != ftptest.ListGarbage
			if fi.Size() != 4 && sizeKnown {
				t.Errorf("Stat size = %d, want 4", fi.Size())
			}
			if fi, err := f.Stat("music/sub"); err != nil || !fi.IsDir() {
				t.Errorf("Stat(music/sub) = %v, %v; want a directory", fi, err)
			}
			if _, err := f.Stat("music/nope"); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Stat(missing) = %v, want ErrNotExist", err)
			}
			if _, err := f.ReadDir("music/a.flac"); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("ReadDir(file) = %v, want an error matching ErrNotExist", err)
			}
			if got, err := f.ReadFile("music/-la"); err != nil || string(got) != "dash" {
				t.Errorf("ReadFile(-la) = %q, %v", got, err)
			}
		})
	}
}

func TestIdentityAndVersion(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	fi, err := f.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	id := fi.(interface{ FileID() string }).FileID()
	v := fi.(interface{ Version() string }).Version()
	if id == "" || !strings.Contains(v, "20240310123456") {
		t.Errorf("FileID = %q, Version = %q", id, v)
	}
	a, ok := fi.Sys().(*Attr)
	if !ok || a.Facts["type"] != "file" || a.Approx || a.Mode != 0o644 || !a.HasMode {
		t.Errorf("Sys() = %+v", fi.Sys())
	}
	if !fi.ModTime().Equal(modTime) {
		t.Errorf("ModTime = %v, want %v", fi.ModTime(), modTime)
	}
	tfi, err := f.StatTyped("hello.txt")
	if err != nil || tfi.FSType() != "ftp" {
		t.Errorf("StatTyped = %v, %v", tfi, err)
	}
	if f.Type() != "ftp" {
		t.Errorf("Type() = %q", f.Type())
	}

	list := dialURL(t, urlFor(start(t, testTree(), &ftptest.Options{NoMLSD: true}), "ftp", "/", ""))
	fi, err = list.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if id := fi.(interface{ FileID() string }).FileID(); id != "" {
		t.Errorf("FileID from LIST = %q, want empty", id)
	}
	if a := fi.Sys().(*Attr); !a.Approx || a.Facts != nil {
		t.Errorf("Sys() from LIST = %+v, want Approx", a)
	}
}

func TestNamesSkippedAndRejected(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{ExtraList: []string{
		"type=file;size=1; bad\xffname",
		"type=file;size=1; with/slash",
		"type=file;size=1; music-dup",
		"type=file;size=1; music-dup",
		"garbage line",
	}})
	f := dialTo(t, srv, "/")
	ents, err := f.ReadDir("music")
	if err != nil {
		t.Fatal(err)
	}
	got := names(ents)
	if slices.Contains(got, "bad\xffname") || slices.Contains(got, "with/slash") || len(got) != 5 {
		t.Errorf("ReadDir = %q; want the 4 real entries and one music-dup", got)
	}
	for _, name := range []string{"a\r\nDELE x", "a\nb", "a\x00"} {
		if _, err := f.Stat(name); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("Stat(%q) = %v, want ErrInvalid", name, err)
		}
	}
	for _, cmd := range []string{"DELE", "STOR", "PORT"} {
		if n := srv.Count(cmd); n != 0 {
			t.Errorf("server received %s %d times", cmd, n)
		}
	}
}

func TestPassiveAddress(t *testing.T) {
	t.Parallel()
	nat := netip.MustParseAddr("10.9.8.7")
	tests := []struct {
		name    string
		q       string
		wantErr bool
	}{
		{name: "rewrite to control peer"},
		{name: "server policy refuses foreign", q: "pasvaddr=server", wantErr: true},
		{name: "epsv disabled still rewrites", q: "noepsv"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, testTree(), &ftptest.Options{NoEPSV: true, PASVAddr: nat})
				f, err := Dial(context.Background(), urlFor(srv, "ftp", "/", tc.q), dial, WithTimeouts(0, 0, time.Second, -1))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = f.Close() }()
				_, err = f.ReadFile("hello.txt")
				if tc.wantErr {
					if !errors.Is(err, ErrForeign) {
						t.Errorf("ReadFile error = %v, want ErrForeign", err)
					}
					return
				}
				if err != nil {
					t.Errorf("ReadFile = %v", err)
				}
			})
		})
	}
}

func TestActiveMode(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{NoEPSV: true})
	port := freePort(t)
	f := dialURL(t, urlFor(srv, "ftp", "/", "active&ports="+strconv.Itoa(int(port))), WithPortRange(port, port))
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	if srv.Count("PORT") == 0 || srv.Count("PASV") != 0 {
		t.Errorf("PORT %d, PASV %d; want PORT only", srv.Count("PORT"), srv.Count("PASV"))
	}

	// An announce address other than ours: the server connects elsewhere
	// and the client times out.
	g := dialURL(t, urlFor(srv, "ftp", "/", "active&activeaddr=127.0.0.2&datatimeout=300ms&retrytimeout=-1s"))
	if _, err := g.ReadFile("hello.txt"); err == nil {
		t.Error("ReadFile with a wrong active address succeeded")
	}

	srvNo := start(t, testTree(), &ftptest.Options{NoActive: true})
	h := dialURL(t, urlFor(srvNo, "ftp", "/", "active"))
	if _, err := h.ReadFile("hello.txt"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ReadFile with PORT refused = %v, want ErrUnsupported", err)
	}
}

func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // a port fits
}

func TestRetryOn421(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	srv := start(t, testTree(), &ftptest.Options{Fault: func(cmd, _ string) *ftptest.Fault {
		if (cmd == "MLST" || cmd == "MLSD") && n.Add(1)%2 == 1 {
			return &ftptest.Fault{Reply: "421 Service not available, closing control connection", Hangup: true}
		}
		return nil
	}})
	f := dialTo(t, srv, "/")
	for range 3 {
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Errorf("Stat with a 421 on every other MLST = %v", err)
		}
		if _, err := f.ReadDir("music"); err != nil {
			t.Errorf("ReadDir with a 421 on every other MLSD = %v", err)
		}
	}
}

func TestServerRestart(t *testing.T) {
	t.Parallel()
	m := testTree()
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/", WithReads(0, -1))
	if _, err := f.Stat("hello.txt"); err != nil {
		t.Fatal(err)
	}
	srv.DropAll()
	// The idle connection is dead; the next call redials.
	if got, err := f.ReadFile("hello.txt"); err != nil || string(got) != "hello, world\n" {
		t.Errorf("ReadFile after a restart = %q, %v", got, err)
	}
	// A transfer cut by the restart fails, and the next read restarts.
	file, err := f.Open("big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	p := make([]byte, 100)
	if _, err := ra.ReadAt(p, 0); err != nil {
		t.Fatal(err)
	}
	srv.DropAll()
	if _, err := ra.ReadAt(p, 100); err != nil && !errors.Is(err, ErrTruncated) {
		t.Logf("ReadAt across the restart = %v", err)
	}
	if _, err := ra.ReadAt(p, 2<<20); err != nil || !bytes.Equal(p, m["big.bin"].Data[2<<20:2<<20+100]) {
		t.Errorf("ReadAt after the restart = %v", err)
	}
}

func TestTruncatedTransfer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, testTree(), &ftptest.Options{TruncateAfter: 1000})
		f := memDial(t, srv, dial, "/", WithTimeouts(0, 0, 0, -1))
		if _, err := f.ReadFile("big.bin"); !errors.Is(err, ErrTruncated) {
			t.Errorf("ReadFile of a truncated transfer = %v, want ErrTruncated", err)
		}
		// Without a final reply the call times out instead of hanging.
		srv2, dial2 := memStart(t, testTree(), &ftptest.Options{TruncateAfter: 1000, NoFinalReply: true})
		g := memDial(t, srv2, dial2, "/", WithTimeouts(0, 300*time.Millisecond, 0, -1))
		if _, err := g.ReadFile("big.bin"); err == nil {
			t.Error("ReadFile without a final reply succeeded")
		}
	})
}

func TestConnectionLimit(t *testing.T) {
	t.Parallel()
	m := testTree()
	srv := start(t, m, &ftptest.Options{MaxConns: 2})
	f := dialTo(t, srv, "/", WithMaxConns(4), WithReads(0, -1))
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			name := "big.bin"
			file, err := f.Open(name)
			if err != nil {
				t.Errorf("Open: %v", err)
				return
			}
			defer func() { _ = file.Close() }()
			off := int64(i) * 300_000
			p := make([]byte, 1000)
			if _, err := file.(io.ReaderAt).ReadAt(p, off); err != nil || !bytes.Equal(p, m[name].Data[off:off+1000]) {
				t.Errorf("ReadAt(%d) = %v", off, err)
			}
		})
	}
	wg.Wait()
	if got := f.c.pool.Max(); got != 2 {
		t.Errorf("pool cap = %d after the server's limit of 2, want 2", got)
	}
}

func TestErrorMapping(t *testing.T) {
	t.Parallel()
	tests := []struct {
		e      Error
		target error
		want   bool
	}{
		{Error{Code: 550, Msg: "No such file"}, fs.ErrNotExist, true},
		{Error{Code: 550, Msg: "Permission denied"}, fs.ErrPermission, true},
		{Error{Code: 550, Msg: "Permission denied"}, fs.ErrNotExist, false},
		{Error{Code: 530, Msg: "Not logged in"}, fs.ErrPermission, true},
		{Error{Code: 530}, ErrAuth, true},
		{Error{Code: 502}, errors.ErrUnsupported, true},
		{Error{Code: 451}, fs.ErrNotExist, false},
	}
	for _, tc := range tests {
		if got := errors.Is(&tc.e, tc.target); got != tc.want {
			t.Errorf("errors.Is(%v, %v) = %v, want %v", &tc.e, tc.target, got, tc.want)
		}
	}
	if s := (&Error{Op: "RETR", Code: 550, Msg: "x"}).Error(); !strings.Contains(s, "550") {
		t.Errorf("Error() = %q", s)
	}
	srv := start(t, testTree(), &ftptest.Options{Fault: func(cmd, arg string) *ftptest.Fault {
		if cmd == "MLST" && strings.HasSuffix(arg, "locked") {
			return &ftptest.Fault{Reply: "550 Permission denied"}
		}
		return nil
	}})
	f := dialTo(t, srv, "/")
	if _, err := f.Stat("locked"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Stat(locked) = %v, want ErrPermission", err)
	}
	var fe *Error
	if _, err := f.Stat("locked"); !errors.As(err, &fe) || fe.Code != 550 {
		t.Errorf("Stat(locked) = %v, want an *Error with code 550", err)
	}
}

func TestRootPaths(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	tests := []struct {
		path string
		want string
		err  bool
	}{
		{path: "/music", want: "a.flac"},
		{path: "/music/", want: "a.flac"},
		{path: "", want: "hello.txt"},
		{path: "/~", want: "hello.txt"},
		{path: "/~/music", want: "a.flac"},
		{path: "/quote\"dir", want: "x.txt"},
		{path: "/hello.txt", err: true},
		{path: "/missing", err: true},
	}
	for _, tc := range tests {
		f, err := Dial(context.Background(), urlFor(srv, "ftp", tc.path, ""))
		if tc.err {
			if err == nil {
				t.Errorf("Dial(root %q) succeeded", tc.path)
				_ = f.Close()
			}
			continue
		}
		if err != nil {
			t.Errorf("Dial(root %q) = %v", tc.path, err)
			continue
		}
		if _, err := f.Stat(tc.want); err != nil {
			t.Errorf("root %q: Stat(%q) = %v", tc.path, tc.want, err)
		}
		_ = f.Close()
	}
}

func TestParsePWD(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		msg  string
		want string
		ok   bool
	}{
		{`"/home/a" is cwd`, "/home/a", true},
		{`"/a ""b""" here`, `/a "b"`, true},
		{`no quotes`, "", false},
		{`"relative"`, "", false},
		{`"/unterminated`, "", false},
	} {
		got, ok := parsePWD(replyOf(257, tc.msg))
		if got != tc.want || ok != tc.ok {
			t.Errorf("parsePWD(%q) = %q, %v; want %q, %v", tc.msg, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := parsePWD(replyOf(550, `"/x"`)); ok {
		t.Error("parsePWD(550) succeeded")
	}
}

func TestManyFiles(t *testing.T) {
	t.Parallel()
	m := testTree()
	for i := range 2000 {
		m[fmt.Sprintf("big/%05d.mp3", i)] = m["empty"]
	}
	f := dialTo(t, start(t, m, nil), "/")
	ents, err := f.ReadDir("big")
	if err != nil || len(ents) != 2000 {
		t.Errorf("ReadDir(big) = %d entries, %v", len(ents), err)
	}
	small := dialTo(t, start(t, m, nil), "/", WithLimits(0, 100, 0, 0))
	if _, err := small.ReadDir("big"); !errors.Is(err, ErrTooMany) {
		t.Errorf("ReadDir over MaxDirEntries = %v, want ErrTooMany", err)
	}
	tiny := dialTo(t, start(t, m, nil), "/", WithLimits(1000, 0, 0, 0))
	if _, err := tiny.ReadDir("big"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadDir over MaxListBytes = %v, want ErrInvalid", err)
	}
}

// TestSymlinks: Debian mirrors often make /debian a link into pub/. Stat
// and the root follow links; ReadDir reports them as links.
func TestSymlinks(t *testing.T) {
	t.Parallel()
	links := map[string]string{"/debian": "/music", "/hello-link": "/hello.txt"}
	for _, tc := range []struct {
		name string
		opts ftptest.Options
	}{
		{name: "mlsd", opts: ftptest.Options{Links: links}},
		{name: "list", opts: ftptest.Options{Links: links, NoMLSD: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, testTree(), &tc.opts)
			root := dialTo(t, srv, "/debian")
			if _, err := root.Stat("a.flac"); err != nil {
				t.Errorf("root through a link: Stat(a.flac) = %v", err)
			}
			f := dialTo(t, srv, "/")
			if fi, err := f.Stat("debian"); err != nil || !fi.IsDir() || fi.Name() != "debian" {
				t.Errorf("Stat(debian) = %v, %v; want the linked directory", fi, err)
			}
			if fi, err := f.Stat("hello-link"); err != nil || fi.IsDir() || fi.Size() != 13 {
				t.Errorf("Stat(hello-link) = %v, %v; want the 13-byte file", fi, err)
			}
			if got, err := f.ReadFile("hello-link"); err != nil || string(got) != "hello, world\n" {
				t.Errorf("ReadFile(hello-link) = %q, %v", got, err)
			}
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range ents {
				if e.Name() == "debian" && e.Type()&fs.ModeSymlink == 0 {
					t.Errorf("ReadDir lists debian as %v, want a link", e.Type())
				}
			}
		})
	}
}

// TestRootNotFollowable: a link the server won't enter is reported with
// the CWD reply, and matches ErrNotExist.
func TestRootNotFollowable(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), &ftptest.Options{NoMLSD: true, Links: map[string]string{"/debian": "/var/www/debian"}})
	_, err := Dial(context.Background(), urlFor(srv, "ftp", "/debian", ""))
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "CWD") {
		t.Errorf("Dial(root through a dangling link) = %v, want ErrNotExist from CWD", err)
	}
	f := dialTo(t, srv, "/")
	if _, err := f.Stat("nope.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(missing) = %v, want ErrNotExist", err)
	}
}
