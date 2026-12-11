package ctrl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/memnet"
)

// script is a scripted server: greeting is sent first, then each command
// line is answered by answer. An empty answer closes the connection.
type script struct {
	greeting string
	answer   func(line string) string

	mu    sync.Mutex
	lines []string
}

func (s *script) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lines...)
}

func serveScript(t *testing.T, s *script) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveScriptOn(t, ln, s)
}

// serveScriptOn runs s on ln, for one connection.
func serveScriptOn(t *testing.T, ln net.Listener, s *script) string {
	t.Helper()
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte(s.greeting))
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			s.mu.Lock()
			s.lines = append(s.lines, line)
			s.mu.Unlock()
			a := s.answer(line)
			if a == "" {
				return
			}
			if _, err := c.Write([]byte(a)); err != nil {
				return
			}
		}
	})
	return ln.Addr().String()
}

func cfgFor(addr string) Config {
	return Config{Addr: addr, Host: "example.net", DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second}
}

// basic answers like a minimal server without features.
func basic(line string) string {
	switch {
	case strings.HasPrefix(line, "FEAT"):
		return "211-Features:\r\n HOST\r\n UTF8\r\n MLST type*;size*;\r\n211 End\r\n"
	case strings.HasPrefix(line, "HOST"):
		return "504 No such host\r\n"
	case strings.HasPrefix(line, "USER"):
		return "331 Password\r\n"
	case strings.HasPrefix(line, "PASS"):
		return "230 OK\r\n"
	case strings.HasPrefix(line, "QUIT"):
		return "221 Bye\r\n"
	}
	return "200 OK\r\n"
}

func TestDialGreetingAndLogin(t *testing.T) {
	t.Parallel()
	s := &script{greeting: "120 Wait\r\n220-Hello\r\n220 Ready\r\n", answer: basic}
	cfg := cfgFor(serveScript(t, s))
	var buf bytes.Buffer
	cfg.Log = logx.New(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	ctx := context.Background()
	c, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if err := c.Login(ctx, "alice", "secret"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := c.Setup(ctx, SetupOptions{UTF8: true, Facts: []string{"type", "size"}}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if c.Greeting().Code != 220 {
		t.Errorf("Greeting() = %v", c.Greeting())
	}
	if !c.UTF8() || c.Secure() || c.Protected() || c.TLSConfig() != nil || c.Broken() {
		t.Errorf("state: utf8 %v secure %v protected %v broken %v", c.UTF8(), c.Secure(), c.Protected(), c.Broken())
	}
	if c.RemoteAddr() == nil || c.LocalAddr() == nil || !c.Features().Has("MLST") {
		t.Error("addresses or features missing")
	}
	if err := c.Quit(10 * time.Second); err != nil {
		t.Errorf("Quit: %v", err)
	}
	got := strings.Join(s.seen(), "|")
	want := "FEAT|HOST example.net|USER alice|PASS secret|FEAT|OPTS UTF8 ON|OPTS MLST type;size;|TYPE I|QUIT"
	if got != want {
		t.Errorf("commands = %q, want %q", got, want)
	}
	if strings.Contains(buf.String(), "secret") || strings.Contains(buf.String(), "cmd=PASS") {
		t.Errorf("log shows the password command:\n%s", buf.String())
	}
	if _, err := c.Cmd(ctx, "NOOP"); !errors.Is(err, ErrBroken) {
		t.Errorf("Cmd after Quit = %v, want ErrBroken", err)
	}
}

func TestDialFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		greeting string
		answer   func(string) string
		mode     TLSMode
		want     error
	}{
		{name: "421 greeting", greeting: "421 Too many\r\n", want: ErrBroken},
		{name: "500 greeting", greeting: "500 Go away\r\n"},
		{name: "garbage greeting", greeting: "SSH-2.0-OpenSSH\r\n", want: ErrMalformed},
		{name: "AUTH refused", greeting: "220 Hi\r\n", mode: TLSExplicit, want: ErrNoTLS, answer: func(l string) string {
			if strings.HasPrefix(l, "AUTH") {
				return "504 No\r\n"
			}
			return basic(l)
		}},
		{name: "data after 234", greeting: "220 Hi\r\n", mode: TLSExplicit, want: ErrBroken, answer: func(l string) string {
			if strings.HasPrefix(l, "AUTH") {
				return "234 Go\r\n230 injected\r\n"
			}
			return basic(l)
		}},
		{name: "hang-up", greeting: "220 Hi\r\n", want: ErrBroken, answer: func(string) string { return "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ans := tc.answer
			if ans == nil {
				ans = basic
			}
			cfg := cfgFor(serveScript(t, &script{greeting: tc.greeting, answer: ans}))
			cfg.Mode = tc.mode
			if tc.mode != TLSNone {
				cfg.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			_, err := Dial(context.Background(), cfg)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Errorf("Dial = %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := Dial(context.Background(), Config{Mode: TLSExplicit}); err == nil {
		t.Error("Dial in TLS mode without a configuration succeeded")
	}
	if _, err := Dial(context.Background(), Config{Addr: "127.0.0.1:1", DialTimeout: time.Second}); err == nil {
		t.Error("Dial to a closed port succeeded")
	}
}

func TestLoginReplies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		user string
		pass string
		want error

		// cmd is the command named by the ReplyError of a refusal.
		cmd string
	}{
		{name: "no password needed", user: "230", want: nil},
		{name: "account", user: "331", pass: "332 Need account", want: ErrAuth},                 //nolint:gosec // a reply, not a secret
		{name: "refused", user: "331", pass: "530 Login incorrect", want: ErrAuth, cmd: "PASS"}, //nolint:gosec // a reply, not a secret
		{name: "user refused", user: "530 No", want: ErrAuth, cmd: "USER"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ans := func(l string) string {
				switch {
				case strings.HasPrefix(l, "USER"):
					if tc.user == "230" {
						return "230 Welcome\r\n"
					}
					if tc.user == "331" {
						return "331 Password\r\n"
					}
					return tc.user + "\r\n"
				case strings.HasPrefix(l, "PASS"):
					return tc.pass + "\r\n"
				}
				return basic(l)
			}
			c, err := Dial(context.Background(), cfgFor(serveScript(t, &script{greeting: "220 Hi\r\n", answer: ans})))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			err = c.Login(context.Background(), "u", "p")
			if !errors.Is(err, tc.want) {
				t.Errorf("Login = %v, want %v", err, tc.want)
			}
			var re *ReplyError
			if tc.cmd != "" && (!errors.As(err, &re) || re.Cmd != tc.cmd) {
				t.Errorf("Login = %v, want a reply error for %s", err, tc.cmd)
			}
		})
	}
}

func TestSetupFailures(t *testing.T) {
	t.Parallel()
	ans := func(l string) string {
		if strings.HasPrefix(l, "TYPE") {
			return "504 No binary\r\n"
		}
		return basic(l)
	}
	c, err := Dial(context.Background(), cfgFor(serveScript(t, &script{greeting: "220 Hi\r\n", answer: ans})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var re *ReplyError
	if err := c.Setup(context.Background(), SetupOptions{}); !errors.As(err, &re) || re.Code != 504 {
		t.Errorf("Setup with TYPE refused = %v, want a 504 ReplyError", err)
	}
}

func TestReplyErrorIs(t *testing.T) {
	t.Parallel()
	if !errors.Is(&ReplyError{Code: 421}, ErrBroken) || !errors.Is(&ReplyError{Code: 530}, ErrAuth) {
		t.Error("ReplyError.Is mapping")
	}
	if errors.Is(&ReplyError{Code: 550}, ErrBroken) {
		t.Error("550 matches ErrBroken")
	}
	long := strings.Repeat("x", 300)
	if s := (&ReplyError{Cmd: "RETR", Code: 550, Msg: long}).Error(); len(s) > 200 {
		t.Errorf("Error() not clipped: %d bytes", len(s))
	}
}

func TestSendRejectsInjection(t *testing.T) {
	t.Parallel()
	s := &script{greeting: "220 Hi\r\n", answer: basic}
	c, err := Dial(context.Background(), cfgFor(serveScript(t, s)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Cmd(context.Background(), "MLST", "/a\r\nDELE /b"); !errors.Is(err, ErrInvalidArg) {
		t.Errorf("Cmd with CRLF = %v, want ErrInvalidArg", err)
	}
	for _, l := range s.seen() {
		if strings.HasPrefix(l, "DELE") || strings.HasPrefix(l, "MLST") {
			t.Errorf("server received %q", l)
		}
	}
}

func TestCancelAndTimeout(t *testing.T) {
	t.Parallel()
	// Every case runs in a synctest bubble, over an in-memory network, so
	// the short deadlines and the server's stall are on a fake clock.
	// STAT gets no answer: the server stalls, then hangs up.
	ans := func(l string) string {
		if strings.HasPrefix(l, "STAT") {
			time.Sleep(time.Second)
			return ""
		}
		return basic(l)
	}
	for _, tc := range []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		want error
	}{
		{name: "cancel", ctx: func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(50*time.Millisecond, cancel)
			return ctx, cancel
		}, want: context.Canceled},
		{name: "deadline", ctx: func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), 50*time.Millisecond)
		}, want: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var n memnet.Network
				cfg := cfgFor(serveScriptOn(t, n.Listen(), &script{greeting: "220 Hi\r\n", answer: ans}))
				cfg.Dialer = n.DialContext
				c, err := Dial(context.Background(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = c.Close() }()
				ctx, cancel := tc.ctx()
				defer cancel()
				_, err = c.Cmd(ctx, "STAT")
				if !errors.Is(err, tc.want) || !errors.Is(err, ErrBroken) || !c.Broken() {
					t.Errorf("Cmd = %v, broken %v; want %v and ErrBroken", err, c.Broken(), tc.want)
				}
			})
		})
	}
	// CallTimeout bounds a command when ctx has no deadline.
	t.Run("call timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var n memnet.Network
			cfg := cfgFor(serveScriptOn(t, n.Listen(), &script{greeting: "220 Hi\r\n", answer: ans}))
			cfg.Dialer = n.DialContext
			c, err := Dial(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			c.cfg.CallTimeout = 50 * time.Millisecond
			if _, err := c.Cmd(context.Background(), "STAT"); !errors.Is(err, ErrBroken) {
				t.Errorf("Cmd past CallTimeout = %v, want ErrBroken", err)
			}
		})
	})
}

func TestFatalReply(t *testing.T) {
	t.Parallel()
	ans := func(l string) string {
		if strings.HasPrefix(l, "PASV") {
			return "500 OOPS: priv_sock_get_int\r\n"
		}
		return basic(l)
	}
	c, err := Dial(context.Background(), cfgFor(serveScript(t, &script{greeting: "220 Hi\r\n", answer: ans})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Cmd(context.Background(), "PASV"); !errors.Is(err, ErrBroken) || !c.Broken() {
		t.Errorf("Cmd with a 500 OOPS reply = %v, broken %v; want ErrBroken", err, c.Broken())
	}
	if errors.Is(&ReplyError{Code: 500, Msg: "OOPS: x"}, ErrBroken) {
		t.Error("a 500 reply that did not end the connection matches ErrBroken")
	}
}

func TestInterruptAndMarkBroken(t *testing.T) {
	t.Parallel()
	c, err := Dial(context.Background(), cfgFor(serveScript(t, &script{greeting: "220 Hi\r\n", answer: basic})))
	if err != nil {
		t.Fatal(err)
	}
	c.MarkBroken()
	if _, err := c.Read(context.Background()); !errors.Is(err, ErrBroken) {
		t.Errorf("Read after MarkBroken = %v", err)
	}
	c.Interrupt()
	_ = c.Quit(10 * time.Second)
}

func TestTLSWithFakeServer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		srv  ftptest.TLSMode
		mode TLSMode
	}{
		{name: "explicit", srv: ftptest.TLSExplicit, mode: TLSExplicit},
		{name: "prefer", srv: ftptest.TLSExplicit, mode: TLSPrefer},
		{name: "implicit", srv: ftptest.TLSImplicit, mode: TLSImplicit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, fstest.MapFS{}, &ftptest.Options{TLS: tc.srv})
			ctx := context.Background()
			c, err := Dial(ctx, Config{
				Addr: srv.Addr, Host: "127.0.0.1", DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second, Mode: tc.mode,
				TLS: &tls.Config{RootCAs: srv.RootCAs, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12},
			})
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer func() { _ = c.Quit(10 * time.Second) }()
			if err := c.Login(ctx, "anonymous", "a@"); err != nil {
				t.Fatal(err)
			}
			if err := c.Setup(ctx, SetupOptions{UTF8: true}); err != nil {
				t.Fatal(err)
			}
			if !c.Secure() || !c.Protected() || c.TLSConfig() == nil || c.TLSConfig().ClientSessionCache == nil {
				t.Errorf("secure %v protected %v", c.Secure(), c.Protected())
			}
		})
	}
	// Prefer against a server without TLS stays plain.
	srv := ftptest.NewServer(t, fstest.MapFS{}, nil)
	c, err := Dial(context.Background(), Config{Addr: srv.Addr, DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second,
		Mode: TLSPrefer, TLS: &tls.Config{MinVersion: tls.VersionTLS12}})
	if err != nil {
		t.Fatal(err)
	}
	if c.Secure() || c.TLSConfig() != nil {
		t.Error("prefer upgraded against a server without AUTH")
	}
	_ = c.Close()
	// A failed handshake is an error.
	srv = ftptest.NewServer(t, fstest.MapFS{}, &ftptest.Options{TLS: ftptest.TLSImplicit})
	if _, err := Dial(context.Background(), Config{Addr: srv.Addr, DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second,
		Mode: TLSImplicit, TLS: &tls.Config{MinVersion: tls.VersionTLS12}}); err == nil {
		t.Error("Dial with an untrusted certificate succeeded")
	}
	// PROT refused under TLS.
	srv = ftptest.NewServer(t, fstest.MapFS{}, &ftptest.Options{TLS: ftptest.TLSExplicit, Fault: func(cmd, _ string) *ftptest.Fault {
		if cmd == "PROT" {
			return &ftptest.Fault{Reply: "536 No"}
		}
		return nil
	}})
	c, err = Dial(context.Background(), Config{Addr: srv.Addr, DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second,
		Mode: TLSExplicit, TLS: &tls.Config{RootCAs: srv.RootCAs, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.Login(context.Background(), "anonymous", "x")
	if err := c.Setup(context.Background(), SetupOptions{}); !errors.Is(err, ErrNoTLS) {
		t.Errorf("Setup with PROT refused = %v, want ErrNoTLS", err)
	}
}
