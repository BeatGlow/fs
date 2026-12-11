package smb

import (
	"context"
	"errors"
	gofs "io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// plainTree is testTree without symbolic links and the large file, for
// fstest.TestFS.
func plainTree() fstest.MapFS {
	tree := testTree()
	for name := range tree {
		if strings.HasPrefix(name, "links/") || strings.HasPrefix(name, "chain/") || name == "big.bin" {
			delete(tree, name)
		}
	}
	return tree
}

// hostServer starts a fake server with the shares music, share and
// private (alice only), changed by mod.
func hostServer(t *testing.T, mod func(*smbtest.Options)) *smbtest.Server {
	t.Helper()
	return authServer(t, func(o *smbtest.Options) {
		o.Shares = map[string]gofs.FS{"music": plainTree(), "share": plainTree(), "private": plainTree()}
		if mod != nil {
			mod(o)
		}
	})
}

// dialHost opens the server without a share.
func dialHost(t *testing.T, srv *smbtest.Server, query string, opts ...fs.OpenOption) *FS {
	t.Helper()
	f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/"+query, append(opts, WithAllowUnsigned())...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func shareNames(t *testing.T, ents []gofs.DirEntry) []string {
	t.Helper()
	var out []string
	for _, e := range ents {
		if !e.IsDir() || e.Type() != gofs.ModeDir {
			t.Errorf("share %v is not a directory", e)
		}
		out = append(out, e.Name())
	}
	return out
}

func TestHostTestFS(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	f := dialHost(t, srv, "", fs.WithCredentials(&recorder{answers: []fs.Credentials{{Username: "alice", Password: alicePassword}}}))
	if err := fstest.TestFS(f, "music/hello.txt", "share/dir/a.txt", "private/dir/sub/deep.txt"); err != nil {
		t.Fatal(err)
	}
	sub, err := f.Sub("music/dir")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "a.txt", "sub/deep.txt"); err != nil {
		t.Fatal(err)
	}
	sub, err = f.Sub("share")
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(sub, "hello.txt", "dir/a.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestShareList(t *testing.T) {
	t.Parallel()
	list := []smbtest.ShareInfo{
		{Name: "music", Remark: "Music library"},
		{Name: "share"},
		{Name: "secret$"},
		{Name: "ADMIN$", Type: smbtest.STypeDiskTree | smbtest.STypeSpecial, Remark: "Remote Admin"},
		{Name: "C", Type: smbtest.STypeDiskTree | smbtest.STypeSpecial},
		{Name: "IPC$", Type: smbtest.STypeIPC | smbtest.STypeSpecial, Remark: "IPC Service"},
		{Name: "printer", Type: smbtest.STypePrintQ},
		{Name: "temp", Type: smbtest.STypeDiskTree | smbtest.STypeTemporary},
		{Name: "music"}, // listed twice
		{Name: ""},
		{Name: ".."},
		{Name: "a:b"},
		{Name: "Müziek"},
	}
	tests := []struct {
		name  string
		query string
		list  []smbtest.ShareInfo
		want  []string
	}{
		{name: "default list", want: []string{"music", "private", "share"}},
		{name: "filtered", list: list, want: []string{"Müziek", "music", "share", "temp"}},
		{name: "hidden", query: "?hidden=true", list: list, want: []string{"ADMIN$", "C", "Müziek", "music", "secret$", "share", "temp"}},
		{name: "empty", list: []smbtest.ShareInfo{}, want: nil},
		{name: "only IPC$", list: list[5:6], want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := hostServer(t, func(o *smbtest.Options) { o.ShareList = tt.list })
			f := dialHost(t, srv, tt.query)
			ents, err := f.ReadDir(".")
			if err != nil {
				t.Fatal(err)
			}
			if got := shareNames(t, ents); !slices.Equal(got, tt.want) {
				t.Errorf("shares = %q, want %q", got, tt.want)
			}
			for _, e := range ents {
				info := mustInfo(t, e)
				s, ok := info.Sys().(*Share)
				if !ok || s.Name != e.Name() || s.Type&0x0FFFFFFF != ShareDisk {
					t.Errorf("%s: Sys() = %#v", e.Name(), info.Sys())
				}
				if tt.list != nil && e.Name() == "music" && s.Remark != "Music library" {
					t.Errorf("music remark = %q", s.Remark)
				}
				if info.Mode() != gofs.ModeDir|0o555 || !info.ModTime().IsZero() || info.Size() != 0 {
					t.Errorf("%s: info %v", e.Name(), info)
				}
			}
		})
	}
}

func TestHostRoot(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	f := dialHost(t, srv, "")
	fi, err := f.StatTyped(".")
	if err != nil || fi.Name() != "." || !fi.IsDir() || fi.Sys() != nil || fi.FSType() != "smb" {
		t.Fatalf("Stat(.) = %v, %v", fi, err)
	}
	if _, err := f.ReadFile("."); !errors.Is(err, errIsDir) {
		t.Errorf("ReadFile(.) = %v", err)
	}

	// The root as an open directory.
	d, err := f.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	rf := d.(*File)
	if rf.PreferredReadSize() <= 0 {
		t.Error("PreferredReadSize of the root")
	}
	if _, err := rf.Read(make([]byte, 1)); err == nil {
		t.Error("Read of the root succeeded")
	}
	first, err := rf.ReadDir(1)
	if err != nil || len(first) != 1 || first[0].Name() != "music" {
		t.Fatalf("ReadDir(1) = %v, %v", first, err)
	}
	rest, err := rf.ReadDir(-1)
	if err != nil || len(rest) != 2 {
		t.Fatalf("ReadDir(-1) = %v, %v", rest, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}

	// A share root reads as the listing shows it.
	st, err := f.Stat("music")
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := st.Sys().(*Share); !ok || s.Name != "music" || st.Name() != "music" {
		t.Errorf("Stat(music) = %v, Sys %#v", st, st.Sys())
	}
	sub, err := f.Sub("music")
	if err != nil {
		t.Fatal(err)
	}
	if st, err := gofs.Stat(sub, "."); err != nil || st.Name() != "." {
		t.Errorf("Sub(music).Stat(.) = %v, %v", st, err)
	}
	if st, err := f.Stat("music/dir"); err != nil || st.Name() != "dir" || st.Sys().(*Attr).FileID == 0 {
		t.Errorf("Stat(music/dir) = %v, %v", st, err)
	}
}

func TestHostErrors(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	f := dialHost(t, srv, "")
	tests := []struct {
		name string
		op   func() error
		want error
	}{
		{"missing share", func() error { _, err := f.Stat("nope/x"); return err }, gofs.ErrNotExist},
		{"missing share root", func() error { _, err := f.Stat("nope"); return err }, gofs.ErrNotExist},
		{"pipe share", func() error { _, err := f.Stat("IPC$"); return err }, gofs.ErrNotExist},
		{"wildcard share", func() error { _, err := f.Stat("a*b/x"); return err }, gofs.ErrInvalid},
		{"private without provider", func() error { _, err := f.ReadFile("private/hello.txt"); return err }, ErrAuth},
		{"missing file", func() error { _, err := f.Open("music/nope"); return err }, gofs.ErrNotExist},
		{"missing dir", func() error { _, err := f.ReadDir("share/nope"); return err }, gofs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := tt.op(); !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestHostUpgrade opens a share that refuses the anonymous session: the
// provider is asked once, and the shares connected before keep working.
func TestHostUpgrade(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	rec := &recorder{answers: []fs.Credentials{{Username: "alice", Password: alicePassword}}}
	f := dialHost(t, srv, "", fs.WithCredentials(rec))
	if _, err := f.ReadFile("music/hello.txt"); err != nil {
		t.Fatal(err)
	}
	if len(rec.attempts()) != 0 {
		t.Fatalf("provider asked for an open share: %v", rec.attempts())
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := f.ReadFile("private/dir/a.txt"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for _, p := range []string{"music/dir/b.txt", "share/hello.txt", "private/hello.txt"} {
		if _, err := f.ReadFile(p); err != nil {
			t.Errorf("ReadFile(%s) = %v", p, err)
		}
	}
	if got := rec.attempts(); !slices.Equal(got, []int{1}) {
		t.Errorf("provider attempts = %v, want [1]", got)
	}
	if n := countCommand(srv, smbtest.CommandSessionSetup); n > 4 {
		t.Errorf("%d SESSION_SETUP requests", n)
	}
}

func TestHostListRefused(t *testing.T) {
	t.Parallel()
	alice := fs.Credentials{Username: "alice", Password: alicePassword}
	tests := []struct {
		name     string
		server   func(*smbtest.Options)
		answers  []fs.Credentials
		dialErr  error
		listErr  error
		attempts []int
	}{
		{name: "anonymous IPC$ refused, no provider", server: func(o *smbtest.Options) { o.DenyAnonymousIPC = true }, dialErr: ErrAuth},
		{name: "anonymous IPC$ refused, provider", server: func(o *smbtest.Options) { o.DenyAnonymousIPC = true }, answers: []fs.Credentials{alice}, attempts: []int{1}},
		{name: "enumeration refused", server: func(o *smbtest.Options) { o.DenyShareEnum = true }, listErr: ErrAuth},
		{name: "enumeration refused for the user too", server: func(o *smbtest.Options) { o.DenyShareEnum = true }, answers: []fs.Credentials{alice}, listErr: gofs.ErrPermission, attempts: []int{1}},
		{name: "anonymous session refused", server: deny, answers: []fs.Credentials{alice}, attempts: []int{1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := hostServer(t, tt.server)
			rec := &recorder{answers: tt.answers}
			var opts []fs.OpenOption
			if tt.answers != nil {
				opts = append(opts, fs.WithCredentials(rec))
			}
			f, err := Dial(t.Context(), "smb://"+srv.Addr()+"/", append(opts, WithAllowUnsigned())...)
			if tt.dialErr != nil {
				if !errors.Is(err, tt.dialErr) {
					t.Fatalf("Dial = %v, want %v", err, tt.dialErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			_, err = f.ReadDir(".")
			if tt.listErr == nil && err != nil || tt.listErr != nil && !errors.Is(err, tt.listErr) {
				t.Errorf("ReadDir(.) = %v, want %v", err, tt.listErr)
			}
			if got := rec.attempts(); !slices.Equal(got, tt.attempts) {
				t.Errorf("provider attempts = %v, want %v", got, tt.attempts)
			}
			// Shares named in a path open whatever the list did.
			if _, err := f.ReadFile("music/hello.txt"); err != nil {
				t.Errorf("ReadFile(music/hello.txt) = %v", err)
			}
		})
	}
}

// TestShareListFaults covers servers whose srvsvc answers go wrong:
// split into fragments and pipe reads, cut short, or broken.
func TestShareListFaults(t *testing.T) {
	t.Parallel()
	many := make([]smbtest.ShareInfo, 300)
	for i := range many {
		many[i] = smbtest.ShareInfo{Name: "share" + strings.Repeat("x", i%40) + string(rune('a'+i%26)) + string(rune('a'+i/26)), Remark: strings.Repeat("r", i)}
	}
	tests := []struct {
		name   string
		server func(*smbtest.Options)
		n      int   // shares listed when err is nil
		err    error // nil: success
	}{
		{name: "many fragments", server: func(o *smbtest.Options) { o.ShareList = many; o.RPCMaxFrag = 1432 }, n: 300},
		{name: "bad RPC version", server: func(o *smbtest.Options) {
			o.MutateRPC = func(p []byte) []byte {
				if p[2] == 2 { // response
					p[0] = 4
				}
				return p
			}
		}, err: ErrProtocol},
		{name: "fault", server: func(o *smbtest.Options) {
			o.MutateRPC = func(p []byte) []byte {
				if p[2] == 2 {
					p[2] = 3 // fault, status from the response's first stub bytes
				}
				return p
			}
		}, err: errors.ErrUnsupported},
		{name: "bind rejected", server: func(o *smbtest.Options) {
			o.MutateRPC = func(p []byte) []byte {
				if p[2] == 12 {
					p[2] = 13 // bind_nak
				}
				return p
			}
		}, err: errors.ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := hostServer(t, tt.server)
			f := dialHost(t, srv, "?hidden=true")
			ents, err := f.ReadDir(".")
			if tt.err == nil {
				if err != nil || len(ents) != tt.n {
					t.Fatalf("ReadDir = %d entries, %v", len(ents), err)
				}
				return
			}
			if !errors.Is(err, tt.err) {
				t.Errorf("ReadDir = %v, want %v", err, tt.err)
			}
		})
	}
}

// TestShareListPending checks that a share list the server keeps pending
// fails within CallTimeout, not the eight times CallTimeout a pending
// request gets, and that the shares still open afterwards. It runs in a
// synctest bubble, so the timeouts and the pending delays are exact.
func TestShareListPending(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		pend    time.Duration // how long each pipe transceive stays pending; negative: never answered
		timeout bool
	}{
		{name: "answered while pending", pend: 20 * time.Millisecond},
		{name: "never answered", pend: -1, timeout: true},
		{name: "answered after CallTimeout", pend: 600 * time.Millisecond, timeout: true},
	}
	const callTimeout = 300 * time.Millisecond
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := authPipeServer(t, func(o *smbtest.Options) {
					o.Shares = map[string]gofs.FS{"music": plainTree(), "share": plainTree(), "private": plainTree()}
					o.Pend = func(r smbtest.Request) time.Duration {
						if r.Command == smbtest.CommandIoctl && r.IPC {
							return tt.pend
						}
						return 0
					}
				})
				f := dialHostPipe(t, srv, dial, "?timeout=300ms")
				start := time.Now()
				ents, err := f.ReadDir(".")
				took := time.Since(start)
				if !tt.timeout {
					if err != nil || len(ents) != 3 {
						t.Fatalf("ReadDir = %d entries, %v", len(ents), err)
					}
					return
				}
				if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "share list") {
					t.Errorf("ReadDir = %v, want a share-list timeout", err)
				}
				if took != callTimeout {
					t.Errorf("ReadDir took %v, want CallTimeout (%v)", took, callTimeout)
				}
				if _, err := f.ReadDir("music"); err != nil {
					t.Errorf("ReadDir(music) after the timeout: %v", err)
				}
			})
		})
	}
}

// TestHostReadOnly checks that browsing sends write access only to open
// the srvsvc pipe on IPC$, and pipe transactions only there.
func TestHostReadOnly(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	f := dialHost(t, srv, "", fs.WithCredentials(&recorder{answers: []fs.Credentials{{Username: "alice", Password: alicePassword}}}))
	err := gofs.WalkDir(f, ".", func(p string, d gofs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		_, err = f.ReadFile(p)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	const readAccess = wire.AccessReadData | wire.AccessReadAttributes | wire.AccessSynchronize
	pipes, transceives := 0, 0
	for _, r := range srv.Requests() {
		switch r.Command {
		case smbtest.CommandCreate:
			if r.DesiredAccess&^readAccess == 0 {
				continue
			}
			if !r.IPC || !strings.EqualFold(r.Name, "srvsvc") || r.CreateDisposition != wire.FileOpen {
				t.Errorf("CREATE %q (IPC %v) with access %#x", r.Name, r.IPC, r.DesiredAccess)
			}
			pipes++
		case smbtest.CommandIoctl:
			if !r.IPC {
				t.Errorf("IOCTL on a disk share")
			}
			transceives++
		}
	}
	if pipes != 1 || transceives != 2 {
		t.Errorf("%d pipe opens, %d transceives; want 1 and 2", pipes, transceives)
	}
	if n := countCommand(srv, smbtest.CommandTreeDisconnect); n != 4 {
		t.Errorf("%d TREE_DISCONNECT at Close, want 4 (IPC$ and three shares)", n)
	}
}

// TestHostConcurrentConnect starts many operations on a share that is not
// connected yet: one TREE_CONNECT serves them all.
func TestHostConcurrentConnect(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	f := dialHost(t, srv, "")
	before := countCommand(srv, smbtest.CommandTreeConnect)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := f.Stat("music/hello.txt"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := countCommand(srv, smbtest.CommandTreeConnect) - before; n != 1 {
		t.Errorf("%d TREE_CONNECT requests, want 1", n)
	}
}

func TestHostClosed(t *testing.T) {
	t.Parallel()
	srv := hostServer(t, nil)
	f := dialHost(t, srv, "")
	if _, err := f.Stat("music"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := f.ReadDir("."); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("ReadDir after Close = %v", err)
	}
	if _, err := f.Stat("share"); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("Stat after Close = %v", err)
	}
}
