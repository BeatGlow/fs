package sftptest_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/BeatGlow/fs/sftp/internal/client"
	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

func tree() fstest.MapFS {
	return fstest.MapFS{
		"a.txt":   {Data: []byte("alpha"), Mode: 0o644},
		"d":       {Mode: fs.ModeDir | 0o755},
		"d/b.txt": {Data: []byte("beta"), Mode: 0o644},
		"l":       {Data: []byte("a.txt"), Mode: fs.ModeSymlink | 0o777},
	}
}

// dial connects with an ssh client and returns a client.Client over an sftp
// subsystem channel.
func dial(t *testing.T, srv *sftptest.Server, user string, auth ssh.AuthMethod) (*client.Client, *ssh.Client, error) {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.FixedHostKey(srv.HostKey()),
		Timeout:         5 * time.Second,
	}
	sc, err := ssh.Dial("tcp", srv.Addr(), cfg)
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(func() { _ = sc.Close() })
	ch, reqs, err := sc.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("subsystem", true, []byte("\x00\x00\x00\x04sftp"))
	if err != nil || !ok {
		t.Fatalf("subsystem request: %v %v", ok, err)
	}
	c := client.New(ch, client.Config{})
	t.Cleanup(func() { _ = c.Close() })
	return c, sc, nil
}

func TestPasswordAuthAndSFTP(t *testing.T) {
	t.Parallel()
	srv := sftptest.NewServer(t, tree(), nil)
	c, _, err := dial(t, srv, sftptest.DefaultUser, ssh.Password(sftptest.DefaultPassword))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := c.Init(ctx)
	if err != nil || info.Limits == nil {
		t.Fatalf("Init: %+v, %v", info, err)
	}
	ents, err := c.ReadDir(ctx, "/")
	if err != nil || len(ents) != 3 {
		t.Fatalf("ReadDir: %v, %v", ents, err)
	}
	h, err := c.Open(ctx, "/d/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	if n, err := c.ReadAt(ctx, h, buf, 0); n != 4 || !errors.Is(err, io.EOF) || string(buf[:n]) != "beta" {
		t.Fatalf("ReadAt: %d %v", n, err)
	}
	st := srv.Stats()
	if st.Conns != 1 || st.Sessions != 1 || st.BytesRead != 4 || st.AuthFailures != 0 {
		t.Fatalf("stats %+v", st)
	}
	if st.Total() < 5 {
		t.Fatalf("total %d", st.Total())
	}
}

func TestAuthFailures(t *testing.T) {
	t.Parallel()
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(otherPriv)
	srv := sftptest.NewServer(t, tree(), nil)
	for name, tc := range map[string]struct {
		user string
		auth ssh.AuthMethod
	}{
		"wrong password":  {sftptest.DefaultUser, ssh.Password("nope")},
		"wrong user":      {"mallory", ssh.Password(sftptest.DefaultPassword)},
		"key not offered": {sftptest.DefaultUser, ssh.PublicKeys(other)},
	} {
		if _, _, err := dial(t, srv, tc.user, tc.auth); err == nil {
			t.Fatalf("%s: login succeeded", name)
		}
	}
	if srv.Stats().AuthFailures < 2 {
		t.Fatalf("auth failures %d", srv.Stats().AuthFailures)
	}
}

func TestPublicKeyAuth(t *testing.T) {
	t.Parallel()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := sftptest.NewServer(t, tree(), &sftptest.Options{AuthorizedKeys: []ssh.PublicKey{signer.PublicKey()}})
	c, _, err := dial(t, srv, "anyone", ssh.PublicKeys(signer))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	// With only keys configured, passwords are refused.
	if _, _, err := dial(t, srv, sftptest.DefaultUser, ssh.Password(sftptest.DefaultPassword)); err == nil {
		t.Fatal("password login must fail when only keys are configured")
	}
}

func TestCustomUsersAndHostKey(t *testing.T) {
	t.Parallel()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(priv)
	srv := sftptest.NewServer(t, tree(), &sftptest.Options{Users: map[string]string{"bob": "pw"}, HostKey: hk})
	if string(srv.HostKey().Marshal()) != string(hk.PublicKey().Marshal()) {
		t.Fatal("host key option ignored")
	}
	if _, _, err := dial(t, srv, "bob", ssh.Password("pw")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dial(t, srv, sftptest.DefaultUser, ssh.Password(sftptest.DefaultPassword)); err == nil {
		t.Fatal("default user must not exist when Users is set")
	}
}

func TestHostKeyMismatchIsDetectable(t *testing.T) {
	t.Parallel()
	a := sftptest.NewServer(t, tree(), nil)
	b := sftptest.NewServer(t, tree(), nil)
	if string(a.HostKey().Marshal()) == string(b.HostKey().Marshal()) {
		t.Fatal("servers share a host key")
	}
	_, err := ssh.Dial("tcp", a.Addr(), &ssh.ClientConfig{
		User: sftptest.DefaultUser, Auth: []ssh.AuthMethod{ssh.Password(sftptest.DefaultPassword)},
		HostKeyCallback: ssh.FixedHostKey(b.HostKey()),
	})
	if err == nil {
		t.Fatal("wrong host key accepted")
	}
}

func TestOtherRequestsRefused(t *testing.T) {
	t.Parallel()
	srv := sftptest.NewServer(t, tree(), nil)
	_, sc, err := dial(t, srv, sftptest.DefaultUser, ssh.Password(sftptest.DefaultPassword))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sc.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("non-session channel accepted")
	}
	ch, reqs, err := sc.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	for _, tc := range []struct {
		typ     string
		payload []byte
	}{{"shell", nil}, {"exec", []byte("\x00\x00\x00\x02ls")}, {"subsystem", []byte("\x00\x00\x00\x03ftp")}} {
		ok, err := ch.SendRequest(tc.typ, true, tc.payload)
		if err != nil || ok {
			t.Fatalf("%s: ok=%v err=%v", tc.typ, ok, err)
		}
	}
	// A keepalive global request gets an answer.
	if _, _, err := sc.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatal(err)
	}
}

func TestDropConnections(t *testing.T) {
	t.Parallel()
	srv := sftptest.NewServer(t, tree(), nil)
	c, sc, err := dial(t, srv, sftptest.DefaultUser, ssh.Password(sftptest.DefaultPassword))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	if err := sc.Wait(); err == nil {
		t.Log("ssh connection ended cleanly")
	}
	<-c.Done()
	// The server still accepts new connections.
	if _, _, err := dial(t, srv, sftptest.DefaultUser, ssh.Password(sftptest.DefaultPassword)); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	srv.Close() // idempotent
	if _, err := net.DialTimeout("tcp", srv.Addr(), 200*time.Millisecond); err == nil {
		t.Fatal("still listening after Close")
	}
}

func TestBackendDirect(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		so    *sftptest.Options
		check func(t *testing.T, c *client.Client, b *sftptest.Backend)
	}{
		"hostile requests": {nil, func(t *testing.T, c *client.Client, _ *sftptest.Backend) {
			ctx := context.Background()
			for _, p := range []string{"/../../etc/passwd", "../a.txt", "/d/../../a.txt", "//a.txt"} {
				if _, err := c.Stat(ctx, p); err != nil && p != "/../../etc/passwd" {
					t.Errorf("Stat(%q): %v", p, err)
				}
			}
			if _, err := c.Stat(ctx, "/../../etc/passwd"); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("escape: %v", err)
			}
		}},
		"handle limit": {&sftptest.Options{MaxHandles: 2}, func(t *testing.T, c *client.Client, b *sftptest.Backend) {
			ctx := context.Background()
			h1, err1 := c.Open(ctx, "/a.txt")
			h2, err2 := c.Open(ctx, "/a.txt")
			_, err3 := c.Open(ctx, "/a.txt")
			if err1 != nil || err2 != nil || err3 == nil {
				t.Fatalf("%v %v %v", err1, err2, err3)
			}
			if st := b.Stats(); st.OpenHandles != 2 || st.MaxHandles != 2 {
				t.Fatalf("stats %+v", st)
			}
			_ = c.CloseHandle(ctx, h1)
			if _, err := c.Open(ctx, "/a.txt"); err != nil {
				t.Fatal(err)
			}
			_ = h2
		}},
		"limits reply": {&sftptest.Options{Limits: &wire.ServerLimits{MaxPacket: 40000, MaxRead: 8000, MaxWrite: 8000, MaxOpenHandles: 3}}, func(t *testing.T, c *client.Client, _ *sftptest.Backend) {
			if c.MaxRead() != 8000 {
				t.Fatalf("MaxRead %d", c.MaxRead())
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cc, sc := net.Pipe()
			b := sftptest.NewBackend(tree(), tc.so)
			done := make(chan struct{})
			go func() { defer close(done); _ = b.Serve(sc) }()
			c := client.New(cc, client.Config{})
			defer func() { _ = c.Close(); <-done }()
			if _, err := c.Init(context.Background()); err != nil {
				t.Fatal(err)
			}
			tc.check(t, c, b)
		})
	}
}

func TestBackendFirstPacketNotInit(t *testing.T) {
	t.Parallel()
	cc, sc := net.Pipe()
	b := sftptest.NewBackend(tree(), nil)
	errc := make(chan error, 1)
	go func() { errc <- b.Serve(sc) }()
	frame, _ := wire.Marshal(nil, &wire.PathRequest{Kind: wire.TypeStat, Path: "x"}, 0)
	_, _ = cc.Write(frame)
	if err := <-errc; err == nil {
		t.Fatal("want error")
	}
	_ = cc.Close()
}

func TestUnsupportedAndMalformedRequests(t *testing.T) {
	t.Parallel()
	cc, sc := net.Pipe()
	b := sftptest.NewBackend(tree(), nil)
	done := make(chan struct{})
	go func() { defer close(done); _ = b.Serve(sc) }()
	defer func() { _ = cc.Close(); <-done }()
	write := func(typ wire.Type, payload ...byte) {
		frame := append([]byte{0, 0, 0, byte(len(payload) + 1), byte(typ)}, payload...) //nolint:gosec // short test payloads
		if _, err := cc.Write(frame); err != nil {
			t.Fatal(err)
		}
	}
	read := func() *wire.StatusReply {
		typ, p, err := wire.ReadFrame(cc, 0)
		if err != nil {
			t.Fatal(err)
		}
		m, err := wire.Unmarshal(typ, p, wire.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		return m.(*wire.StatusReply)
	}
	init, _ := wire.Marshal(nil, &wire.Init{Version: 3}, 0)
	_, _ = cc.Write(init)
	if _, _, err := wire.ReadFrame(cc, 0); err != nil {
		t.Fatal(err)
	}
	write(wire.TypeWrite, 0, 0, 0, 7) // WRITE: unsupported
	if s := read(); s.ID != 7 || s.Code != wire.StatusOpUnsupported {
		t.Fatalf("WRITE: %+v", s)
	}
	write(wire.TypeStat, 0, 0, 0, 8, 0, 0, 0, 99) // truncated string
	if s := read(); s.ID != 8 || s.Code != wire.StatusBadMessage {
		t.Fatalf("bad STAT: %+v", s)
	}
	e, _ := wire.Marshal(nil, &wire.Extended{Header: wire.Header{ID: 9}, Name: "x@y"}, 0)
	_, _ = cc.Write(e)
	if s := read(); s.ID != 9 || s.Code != wire.StatusOpUnsupported {
		t.Fatalf("EXTENDED: %+v", s)
	}
	o, _ := wire.Marshal(nil, &wire.Open{Header: wire.Header{ID: 10}, Path: "/a.txt", Flags: wire.FlagRead | wire.FlagWrite}, 0)
	_, _ = cc.Write(o)
	if s := read(); s.ID != 10 || s.Code != wire.StatusPermissionDenied {
		t.Fatalf("OPEN rw: %+v", s)
	}
	if st := b.Stats(); st.Requests[wire.TypeWrite] != 1 {
		t.Fatalf("stats %v", st.Requests)
	}
}

func TestFaultMatching(t *testing.T) {
	t.Parallel()
	cc, sc := net.Pipe()
	b := sftptest.NewBackend(tree(), nil)
	done := make(chan struct{})
	go func() { defer close(done); _ = b.Serve(sc) }()
	c := client.New(cc, client.Config{})
	defer func() { _ = c.Close(); <-done }()
	ctx := context.Background()
	if _, err := c.Init(ctx); err != nil {
		t.Fatal(err)
	}
	b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Path: "/x", HasStatus: true, Status: wire.StatusFailure, Times: 2})
	// "/x" does not exist, so without the rule it is NO_SUCH_FILE.
	for i, want := range []wire.Status{wire.StatusFailure, wire.StatusFailure, wire.StatusNoSuchFile} {
		_, err := c.Stat(ctx, "/x")
		var se *client.StatusError
		if !errors.As(err, &se) || se.Code != want {
			t.Fatalf("call %d: %v, want %v", i, err, want)
		}
	}
	// Other paths and other operations never matched.
	b.Faults().Add(sftptest.Fault{Op: wire.TypeStat, Path: "/y", HasStatus: true, Status: wire.StatusFailure})
	if _, err := c.Stat(ctx, "/a.txt"); err != nil {
		t.Fatalf("non-matching path hit a rule: %v", err)
	}
	if _, err := c.LStat(ctx, "/y"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("non-matching op hit a rule: %v", err)
	}
	// A handle request matches by the path its handle was opened with.
	h, err := c.Open(ctx, "/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	b.Faults().Reset()
	b.Faults().Add(sftptest.Fault{Op: wire.TypeFStat, Path: "/a.txt", HasStatus: true, Status: wire.StatusPermissionDenied})
	if _, err := c.FStat(ctx, h); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("FStat: %v", err)
	}
}
