package ftptest_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/data"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

var modTime = time.Date(2024, 3, 10, 12, 34, 56, 0, time.UTC)

func tree() fstest.MapFS {
	return fstest.MapFS{
		"hello.txt":       {Data: []byte("hello, world\n"), ModTime: modTime},
		"dir/a.txt":       {Data: []byte("a"), ModTime: modTime},
		"dir/sub/b.txt":   {Data: []byte("bb"), ModTime: modTime},
		`quote"dir/x.txt`: {Data: []byte("x"), ModTime: modTime},
		"old.txt":         {Data: []byte("old"), ModTime: time.Date(2001, 1, 2, 3, 4, 5, 0, time.UTC)},
	}
}

func dial(t *testing.T, srv *ftptest.Server, mode ctrl.TLSMode) *ctrl.Conn {
	t.Helper()
	cfg := ctrl.Config{Addr: srv.Addr, DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second, Mode: mode}
	if mode != ctrl.TLSNone {
		cfg.TLS = &tls.Config{RootCAs: srv.RootCAs, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	}
	c, err := ctrl.Dial(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func login(t *testing.T, srv *ftptest.Server, mode ctrl.TLSMode) *ctrl.Conn {
	t.Helper()
	c := dial(t, srv, mode)
	if err := c.Login(context.Background(), "anonymous", "test@"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	return c
}

type step struct {
	cmd, arg string
	code     int
	text     string // a substring of the reply, if set
}

func TestCommands(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		opts  ftptest.Options
		mode  ctrl.TLSMode
		steps []step
	}{
		{name: "navigation", steps: []step{
			{cmd: "SYST", code: 215}, {cmd: "HOST", arg: "x", code: 220}, {cmd: "PWD", code: 257, text: `"/"`},
			{cmd: "CWD", arg: "dir", code: 250}, {cmd: "PWD", code: 257, text: `"/dir"`},
			{cmd: "CWD", arg: "sub", code: 250}, {cmd: "CDUP", code: 250}, {cmd: "XPWD", code: 257, text: `"/dir"`},
			{cmd: "CWD", arg: "nope", code: 550}, {cmd: "CWD", arg: "/dir/a.txt", code: 550},
			{cmd: "CWD", arg: `/quote"dir`, code: 250}, {cmd: "PWD", code: 257, text: `"/quote""dir"`},
			{cmd: "TYPE", arg: "I", code: 200}, {cmd: "MODE", arg: "S", code: 200}, {cmd: "STRU", arg: "F", code: 200},
			{cmd: "STOR", arg: "x", code: 502}, {cmd: "DELE", arg: "x", code: 502}, {cmd: "NOOP", code: 200},
		}},
		{name: "multi-line cwd", opts: ftptest.Options{MultiLine: true}, steps: []step{
			{cmd: "CWD", arg: "dir", code: 250, text: "OK"},
		}},
		{name: "facts", steps: []step{
			{cmd: "SIZE", arg: "/hello.txt", code: 213, text: "13"}, {cmd: "SIZE", arg: "dir", code: 550},
			{cmd: "SIZE", arg: "nope", code: 550}, {cmd: "MDTM", arg: "/hello.txt", code: 213, text: "20240310123456"},
			{cmd: "MLST", arg: "/hello.txt", code: 250, text: "type=file"}, {cmd: "MLST", arg: "/dir", code: 250, text: "type=dir"},
			{cmd: "MLST", code: 250, text: "type=dir"}, {cmd: "MLST", arg: "nope", code: 550},
			{cmd: "REST", arg: "10", code: 350}, {cmd: "REST", arg: "-1", code: 502}, {cmd: "REST", arg: "x", code: 502},
			{cmd: "ABOR", code: 225},
		}},
		{name: "missing features", opts: ftptest.Options{NoSIZE: true, NoMLSD: true, NoREST: true, NoEPSV: true, NoActive: true}, steps: []step{
			{cmd: "SIZE", arg: "/hello.txt", code: 502}, {cmd: "MLST", arg: "/hello.txt", code: 502},
			{cmd: "REST", arg: "1", code: 502}, {cmd: "EPSV", code: 502}, {cmd: "PORT", arg: "127,0,0,1,1,1", code: 502},
			{cmd: "EPRT", arg: "|1|127.0.0.1|1|", code: 502},
		}},
		{name: "bad port arguments", steps: []step{
			{cmd: "PORT", arg: "1,2,3", code: 501}, {cmd: "EPRT", arg: "|1|x", code: 501}, {cmd: "PORT", arg: "1,2,3,4,5,999", code: 501},
			{cmd: "EPRT", arg: "|1|127.0.0.1|40000|", code: 200},
			{cmd: "PASV", code: 227},
		}},
		{name: "protection without tls", steps: []step{{cmd: "PBSZ", arg: "0", code: 503}, {cmd: "PROT", arg: "P", code: 503}}},
		{name: "protection", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, mode: ctrl.TLSExplicit, steps: []step{
			{cmd: "AUTH", arg: "TLS", code: 504}, {cmd: "PBSZ", arg: "0", code: 200}, {cmd: "PROT", arg: "P", code: 200},
			{cmd: "PROT", arg: "C", code: 200}, {cmd: "PROT", arg: "S", code: 536},
		}},
		{name: "clear refused when tls required", opts: ftptest.Options{TLS: ftptest.TLSExplicit, RequireTLS: true},
			mode: ctrl.TLSExplicit, steps: []step{{cmd: "PROT", arg: "C", code: 536}}},
		{name: "fault", opts: ftptest.Options{Fault: func(cmd, _ string) *ftptest.Fault {
			if cmd == "SYST" {
				return &ftptest.Fault{Reply: "500 one\n500 two"}
			}
			return nil
		}}, steps: []step{{cmd: "SYST", code: 500}, {cmd: "NOOP", code: 500}, {cmd: "NOOP", code: 200}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, tree(), &tc.opts)
			c := login(t, srv, tc.mode)
			for _, s := range tc.steps {
				var args []string
				if s.arg != "" {
					args = []string{s.arg}
				}
				r, err := c.Cmd(context.Background(), s.cmd, args...)
				if err != nil {
					t.Fatalf("%s %s: %v", s.cmd, s.arg, err)
				}
				if r.Code != s.code || !strings.Contains(strings.Join(r.Lines, "\n"), s.text) {
					t.Errorf("%s %s = %v, want %d %q", s.cmd, s.arg, r, s.code, s.text)
				}
			}
			if srv.Count("NOOP") == 0 && srv.Count("PWD") == 0 && srv.Count("SIZE") == 0 && srv.Count("PBSZ") == 0 &&
				srv.Count("CWD") == 0 && srv.Count("PROT") == 0 && srv.Count("SYST") == 0 && srv.Count("PORT") == 0 {
				t.Error("Count saw none of the commands")
			}
		})
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	users := map[string]string{"alice": "secret"}
	tests := []struct {
		name       string
		opts       ftptest.Options
		mode       ctrl.TLSMode
		user, pass string
		ok         bool
	}{
		{name: "anonymous", user: "anonymous", pass: "x", ok: true},
		{name: "ftp", user: "ftp", pass: "x", ok: true},
		{name: "user", opts: ftptest.Options{Users: users}, user: "alice", pass: "secret", ok: true},
		{name: "wrong password", opts: ftptest.Options{Users: users}, user: "alice", pass: "nope"},
		{name: "unknown user", opts: ftptest.Options{Users: users}, user: "bob", pass: "secret"},
		{name: "anonymous refused", opts: ftptest.Options{Users: users}, user: "anonymous", pass: "x"},
		{name: "anonymous allowed", opts: ftptest.Options{Users: users, Anonymous: true}, user: "anonymous", pass: "x", ok: true},
		{name: "tls required", opts: ftptest.Options{TLS: ftptest.TLSExplicit, RequireTLS: true}, user: "anonymous", pass: "x"},
		{name: "tls required, over tls", opts: ftptest.Options{TLS: ftptest.TLSExplicit, RequireTLS: true}, mode: ctrl.TLSExplicit,
			user: "anonymous", pass: "x", ok: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, tree(), &tc.opts)
			c := dial(t, srv, tc.mode)
			if r, err := c.Cmd(context.Background(), "PWD"); err != nil || r.Code != 530 {
				t.Errorf("PWD before login = %v, %v; want 530", r, err)
			}
			err := c.Login(context.Background(), tc.user, tc.pass)
			if (err == nil) != tc.ok {
				t.Errorf("Login = %v, want ok %v", err, tc.ok)
			}
			if want := map[bool]int{true: 1, false: 0}[tc.ok]; srv.Logins() != want {
				t.Errorf("Logins() = %d, want %d", srv.Logins(), want)
			}
		})
	}
}

func TestGreeting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts ftptest.Options
		mode ctrl.TLSMode
	}{
		{name: "delay and multi-line", opts: ftptest.Options{Delay120: true, MultiLine: true}},
		{name: "no feat", opts: ftptest.Options{NoFEAT: true}},
		{name: "implicit", opts: ftptest.Options{TLS: ftptest.TLSImplicit}, mode: ctrl.TLSImplicit},
		{name: "explicit", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, mode: ctrl.TLSExplicit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, tree(), &tc.opts)
			c := login(t, srv, tc.mode)
			if tc.opts.NoFEAT != (len(c.Features()) == 0) {
				t.Errorf("features = %v", c.Features())
			}
			if tc.mode != ctrl.TLSNone && !c.Secure() {
				t.Error("not secure")
			}
			if err := c.Quit(10 * time.Second); err != nil {
				t.Errorf("Quit: %v", err)
			}
		})
	}
}

func TestMaxConnsAndDropAll(t *testing.T) {
	t.Parallel()
	srv := ftptest.NewServer(t, tree(), &ftptest.Options{MaxConns: 1})
	c := login(t, srv, ctrl.TLSNone)
	_, err := ctrl.Dial(context.Background(), ctrl.Config{Addr: srv.Addr, DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second})
	if !errors.Is(err, ctrl.ErrBroken) {
		t.Errorf("second connection = %v, want a 421", err)
	}
	if srv.Conns() != 1 {
		t.Errorf("Conns() = %d, want 1", srv.Conns())
	}
	srv.DropAll()
	if _, err := c.Cmd(context.Background(), "NOOP"); err == nil {
		t.Error("NOOP after DropAll succeeded")
	}
	deadline := time.Now().Add(10 * time.Second)
	for srv.Conns() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Conns() != 0 {
		t.Errorf("Conns() = %d after DropAll", srv.Conns())
	}
	srv.Close()
	srv.Close() // twice is fine
}

func transfer(t *testing.T, c *ctrl.Conn, cfg data.Config, r data.Request) (string, error) {
	t.Helper()
	cfg.Timeout = 10 * time.Second
	var st data.State
	ctx := context.Background()
	tr, err := data.Open(ctx, c, &cfg, &st, r)
	if err != nil {
		return "", err
	}
	defer tr.Close()
	var b strings.Builder
	p := make([]byte, 4096)
	for {
		n, err := tr.Read(ctx, p)
		b.Write(p[:n])
		if errors.Is(err, io.EOF) {
			return b.String(), nil
		}
		if err != nil {
			return b.String(), err
		}
	}
}

func TestTransfers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		opts    ftptest.Options
		mode    ctrl.TLSMode
		cfg     data.Config
		req     data.Request
		want    []string // substrings of the data
		wantErr bool
	}{
		{name: "retr", req: data.Request{Cmd: "RETR", Arg: "/hello.txt"}, want: []string{"hello, world\n"}},
		{name: "retr rest", req: data.Request{Cmd: "RETR", Arg: "/hello.txt", Offset: 7}, want: []string{"world\n"}},
		{name: "retr rest past end", req: data.Request{Cmd: "RETR", Arg: "/hello.txt", Offset: 99}},
		{name: "retr dir", req: data.Request{Cmd: "RETR", Arg: "/dir"}, wantErr: true},
		{name: "retr missing", req: data.Request{Cmd: "RETR", Arg: "/nope"}, wantErr: true},
		{name: "list missing", req: data.Request{Cmd: "LIST", Arg: "/nope"}, wantErr: true},
		{name: "mlsd", req: data.Request{Cmd: "MLSD", Arg: "/dir"}, want: []string{"type=cdir", "type=file;size=1;", " a.txt\r\n", "type=dir;"}},
		{name: "mlsd cwd", req: data.Request{Cmd: "MLSD"}, want: []string{"hello.txt"}},
		{name: "list unix", req: data.Request{Cmd: "LIST", Arg: "/"}, want: []string{"total ", "-rw-r--r--", "drwxr-xr-x", "Mar 10  2024", "hello.txt", " 2001 old.txt"}},
		{name: "list dos", opts: ftptest.Options{ListFormat: ftptest.ListDOS}, req: data.Request{Cmd: "LIST", Arg: "/"},
			want: []string{"<DIR>", "03-10-24", "hello.txt"}},
		{name: "list garbage", opts: ftptest.Options{ListFormat: ftptest.ListGarbage}, req: data.Request{Cmd: "LIST", Arg: "/"},
			want: []string{"?? hello.txt ??"}},
		{name: "list file", req: data.Request{Cmd: "LIST", Arg: "/hello.txt"}, want: []string{"hello.txt"}},
		{name: "nlst", req: data.Request{Cmd: "NLST", Arg: "/dir"}, want: []string{"a.txt\r\n", "sub\r\n"}},
		{name: "extra and links", opts: ftptest.Options{ExtraList: []string{"type=file; extra"}, Links: map[string]string{"/l": "/dir"}},
			req: data.Request{Cmd: "MLSD", Arg: "/"}, want: []string{" extra\r\n", "type=OS.unix=slink:/dir"}},
		{name: "links in list", opts: ftptest.Options{Links: map[string]string{"/l": "/dir"}},
			req: data.Request{Cmd: "LIST", Arg: "/"}, want: []string{"l -> /dir"}},
		{name: "links in nlst", opts: ftptest.Options{Links: map[string]string{"/l": "/dir"}},
			req: data.Request{Cmd: "NLST", Arg: "/"}, want: []string{"l\r\n"}},
		{name: "through a link", opts: ftptest.Options{Links: map[string]string{"/l": "/dir"}},
			req: data.Request{Cmd: "RETR", Arg: "/l/a.txt"}, want: []string{"a"}},
		{name: "active", cfg: data.Config{Active: true}, req: data.Request{Cmd: "RETR", Arg: "/hello.txt"}, want: []string{"hello"}},
		{name: "pasv nat", opts: ftptest.Options{NoEPSV: true, PASVAddr: netip.MustParseAddr("10.1.2.3")},
			req: data.Request{Cmd: "RETR", Arg: "/hello.txt"}, want: []string{"hello"}},
		{name: "tls reuse", opts: ftptest.Options{TLS: ftptest.TLSExplicit, RequireReuse: true}, mode: ctrl.TLSExplicit,
			req: data.Request{Cmd: "RETR", Arg: "/hello.txt"}, want: []string{"hello"}},
		{name: "tls active", opts: ftptest.Options{TLS: ftptest.TLSExplicit}, mode: ctrl.TLSExplicit, cfg: data.Config{Active: true},
			req: data.Request{Cmd: "LIST", Arg: "/"}, want: []string{"hello.txt"}},
		{name: "chunked", opts: ftptest.Options{ChunkDelay: time.Millisecond}, req: data.Request{Cmd: "RETR", Arg: "/hello.txt"},
			want: []string{"hello, world"}},
		{name: "truncated", opts: ftptest.Options{TruncateAfter: 5}, req: data.Request{Cmd: "RETR", Arg: "/hello.txt"}, wantErr: true},
		{name: "blocked", opts: ftptest.Options{TLS: ftptest.TLSExplicit, BlockProtectedData: true}, mode: ctrl.TLSExplicit,
			req: data.Request{Cmd: "RETR", Arg: "/hello.txt"}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, tree(), &tc.opts)
			c := login(t, srv, tc.mode)
			if tc.mode != ctrl.TLSNone {
				if err := c.Setup(context.Background(), ctrl.SetupOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := transfer(t, c, tc.cfg, tc.req)
			if (err != nil) != tc.wantErr {
				t.Fatalf("transfer = %q, %v; want error %v", got, err, tc.wantErr)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("data lacks %q:\n%s", w, got)
				}
			}
			if total, _ := srv.DataConns(); !tc.wantErr && total == 0 {
				t.Error("DataConns() = 0")
			}
		})
	}
}

// TestRawSession speaks to the server over a bare socket for what the
// client never sends: commands before the greeting is read, empty lines
// and a hang-up.
func TestRawSession(t *testing.T) {
	t.Parallel()
	srv := ftptest.NewServer(t, tree(), nil)
	nc, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	br := bufio.NewReader(nc)
	read := func() ctrl.Reply {
		_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
		r, err := ctrl.ReadReply(br, 0)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := read(); r.Code != 220 {
		t.Fatalf("greeting = %v", r)
	}
	for _, tc := range []struct {
		line string
		code int
	}{
		{"\r\n", 530}, {"syst\r\n", 215}, {"USER anonymous\r\n", 331}, {"PASS x\r\n", 230},
		{"BOGUS\r\n", 502}, {"QUIT\r\n", 221},
	} {
		if _, err := io.WriteString(nc, tc.line); err != nil {
			t.Fatal(err)
		}
		if r := read(); r.Code != tc.code {
			t.Errorf("%q = %v, want %d", tc.line, r, tc.code)
		}
	}
}
