package data

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
	"github.com/BeatGlow/fs/internal/memnet"
	"github.com/BeatGlow/fs/internal/portrange"
)

var big = bytes.Repeat([]byte("0123456789abcdef"), 1<<14) // 256 KiB

func tree() fstest.MapFS {
	return fstest.MapFS{
		"big.bin":   {Data: big, ModTime: time.Unix(1_700_000_000, 0)},
		"small.txt": {Data: []byte("hello\n"), ModTime: time.Unix(1_700_000_000, 0)},
	}
}

// login connects to srv and runs the setup the ftp package runs.
func login(t testing.TB, srv *ftptest.Server, mode ctrl.TLSMode) *ctrl.Conn {
	t.Helper()
	ctx := context.Background()
	cfg := ctrl.Config{Addr: srv.Addr, DialTimeout: 10 * time.Second, CallTimeout: 10 * time.Second, Mode: mode, Dialer: srv.Dialer()}
	if mode != ctrl.TLSNone {
		cfg.TLS = &tls.Config{RootCAs: srv.RootCAs, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
	}
	c, err := ctrl.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Login(ctx, "anonymous", "test@"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := c.Setup(ctx, ctrl.SetupOptions{}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	return c
}

func readAll(ctx context.Context, t *Transfer) ([]byte, error) {
	var out []byte
	p := make([]byte, 32<<10)
	for {
		n, err := t.Read(ctx, p)
		out = append(out, p[:n]...)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

func TestOpenAndRead(t *testing.T) {
	t.Parallel()
	ports := freeRange(t)
	tests := []struct {
		name    string
		srv     ftptest.Options
		cfg     Config
		mode    ctrl.TLSMode
		offset  int64
		wantSt  State
		wantCmd string
	}{
		{name: "epsv", wantCmd: "EPSV"},
		{name: "pasv fallback", srv: ftptest.Options{NoEPSV: true}, wantSt: State{NoEPSV: true, EPSVRefused: true}, wantCmd: "PASV"},
		{name: "epsv disabled", cfg: Config{DisableEPSV: true}, wantCmd: "PASV"},
		{name: "nat rewrite", srv: ftptest.Options{NoEPSV: true, PASVAddr: netip.MustParseAddr("10.9.8.7")},
			wantSt: State{NoEPSV: true, EPSVRefused: true}, wantCmd: "PASV"},
		{name: "rest", offset: 100_000, wantCmd: "REST"},
		{name: "active port", srv: ftptest.Options{NoEPSV: true}, cfg: Config{Active: true, Ports: ports}, wantCmd: "PORT"},
		{name: "active ipv4", cfg: Config{Active: true}, wantCmd: "PORT"},
		{name: "explicit tls", srv: ftptest.Options{TLS: ftptest.TLSExplicit, RequireReuse: true}, mode: ctrl.TLSExplicit, wantCmd: "EPSV"},
		{name: "active tls", srv: ftptest.Options{TLS: ftptest.TLSExplicit, RequireReuse: true}, mode: ctrl.TLSExplicit,
			cfg: Config{Active: true}, wantCmd: "PORT"},
		{name: "implicit tls", srv: ftptest.Options{TLS: ftptest.TLSImplicit}, mode: ctrl.TLSImplicit, wantCmd: "EPSV"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, tree(), &tc.srv)
			c := login(t, srv, tc.mode)
			cfg := tc.cfg
			cfg.Timeout = 10 * time.Second
			var st State
			ctx := context.Background()
			tr, err := Open(ctx, c, &cfg, &st, Request{Cmd: "RETR", Arg: "/big.bin", Offset: tc.offset})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			got, err := readAll(ctx, tr)
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if !bytes.Equal(got, big[tc.offset:]) {
				t.Errorf("read %d bytes, want %d matching", len(got), len(big)-int(tc.offset))
			}
			if tr.N() != int64(len(got)) || !tr.Done() || !tr.Close() {
				t.Errorf("N %d, Done %v after the end", tr.N(), tr.Done())
			}
			if st != tc.wantSt {
				t.Errorf("state = %+v, want %+v", st, tc.wantSt)
			}
			if srv.Count(tc.wantCmd) == 0 {
				t.Errorf("server saw no %s", tc.wantCmd)
			}
			if tc.mode != ctrl.TLSNone {
				if total, resumed := srv.DataConns(); total == 0 || resumed != total {
					t.Errorf("%d of %d data connections resumed TLS", resumed, total)
				}
			}
			if _, err := c.Cmd(ctx, "NOOP"); err != nil {
				t.Errorf("control connection after the transfer: %v", err)
			}
		})
	}
}

func freeRange(t *testing.T) []portrange.Range {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := uint16(ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // a port fits
	_ = ln.Close()
	return []portrange.Range{{Start: p, End: p}}
}

func TestOpenErrors(t *testing.T) {
	t.Parallel()
	nat := netip.MustParseAddr("10.9.8.7")
	tests := []struct {
		name    string
		srv     ftptest.Options
		cfg     Config
		mode    ctrl.TLSMode
		req     Request
		want    error
		wantSt  State
		code    int
		healthy bool // the control connection still works
	}{
		{name: "missing file", req: Request{Cmd: "RETR", Arg: "/nope"}, code: 550, healthy: true},
		{name: "foreign pasv", srv: ftptest.Options{NoEPSV: true, PASVAddr: nat}, cfg: Config{Policy: PassiveServer},
			req: Request{Cmd: "RETR", Arg: "/small.txt"}, want: ErrForeign, wantSt: State{NoEPSV: true, EPSVRefused: true}, healthy: true},
		{name: "foreign pasv allowed, unreachable", srv: ftptest.Options{NoEPSV: true, PASVAddr: nat},
			cfg: Config{Policy: PassiveServer, AllowForeign: true, Timeout: 200 * time.Millisecond},
			req: Request{Cmd: "RETR", Arg: "/small.txt"}, want: ErrDial, wantSt: State{NoEPSV: true, EPSVRefused: true}},
		{name: "no rest", srv: ftptest.Options{NoREST: true}, req: Request{Cmd: "RETR", Arg: "/big.bin", Offset: 10},
			code: 502, wantSt: State{NoREST: true}}, // the open passive connection leaves it broken
		{name: "no active", srv: ftptest.Options{NoActive: true}, cfg: Config{Active: true},
			req: Request{Cmd: "RETR", Arg: "/small.txt"}, code: 502, healthy: true},
		{name: "blocked tls data", srv: ftptest.Options{TLS: ftptest.TLSExplicit, BlockProtectedData: true}, mode: ctrl.TLSExplicit,
			req: Request{Cmd: "RETR", Arg: "/small.txt"}, want: ErrDial},
		{name: "no passive at all", srv: ftptest.Options{NoEPSV: true, Fault: func(cmd, _ string) *ftptest.Fault {
			if cmd == "PASV" {
				return &ftptest.Fault{Reply: "502 No"}
			}
			return nil
		}}, req: Request{Cmd: "RETR", Arg: "/small.txt"}, code: 502, wantSt: State{NoEPSV: true, EPSVRefused: true}, healthy: true},
		{name: "garbled pasv", srv: ftptest.Options{NoEPSV: true, Fault: func(cmd, _ string) *ftptest.Fault {
			if cmd == "PASV" {
				return &ftptest.Fault{Reply: "227 nothing here"}
			}
			return nil
		}}, req: Request{Cmd: "RETR", Arg: "/small.txt"}, want: ErrBadReply, wantSt: State{NoEPSV: true, EPSVRefused: true}, healthy: true},
		{name: "active, wrong announced address", cfg: Config{Active: true, ActiveAddr: netip.MustParseAddr("127.0.0.2"),
			Timeout: 300 * time.Millisecond}, req: Request{Cmd: "RETR", Arg: "/small.txt"}},
		{name: "injected argument", req: Request{Cmd: "RETR", Arg: "/a\r\nDELE /b"}, want: ctrl.ErrInvalidArg, healthy: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := ftptest.NewServer(t, tree(), &tc.srv)
			c := login(t, srv, tc.mode)
			cfg := tc.cfg
			if cfg.Timeout == 0 {
				cfg.Timeout = 10 * time.Second
			}
			var st State
			ctx := context.Background()
			_, err := Open(ctx, c, &cfg, &st, tc.req)
			if err == nil {
				t.Fatal("Open succeeded")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("Open = %v, want %v", err, tc.want)
			}
			var re *ctrl.ReplyError
			if tc.code != 0 && (!errors.As(err, &re) || re.Code != tc.code) {
				t.Errorf("Open = %v, want reply %d", err, tc.code)
			}
			if st != tc.wantSt {
				t.Errorf("state = %+v, want %+v", st, tc.wantSt)
			}
			if tc.healthy {
				if _, err := c.Cmd(ctx, "NOOP"); err != nil || c.Broken() {
					t.Errorf("control connection after the error: %v", err)
				}
			}
			if srv.Count("DELE") != 0 {
				t.Error("server received DELE")
			}
		})
	}
}

func TestCloseMidTransfer(t *testing.T) {
	t.Parallel()
	for _, mode := range []ctrl.TLSMode{ctrl.TLSNone, ctrl.TLSExplicit} {
		srv := ftptest.NewServer(t, tree(), &ftptest.Options{TLS: ftptest.TLSExplicit, ChunkDelay: time.Millisecond})
		c := login(t, srv, mode)
		cfg := Config{Timeout: 10 * time.Second}
		var st State
		ctx := context.Background()
		for range 3 {
			tr, err := Open(ctx, c, &cfg, &st, Request{Cmd: "RETR", Arg: "/big.bin"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tr.Read(ctx, make([]byte, 1000)); err != nil {
				t.Fatal(err)
			}
			if tr.Done() {
				t.Fatal("Done before the end")
			}
			if !tr.Close() {
				t.Fatal("Close did not settle the control connection")
			}
			if _, err := tr.Read(ctx, make([]byte, 10)); !errors.Is(err, io.EOF) {
				t.Errorf("Read after Close = %v, want EOF", err)
			}
		}
		if srv.Count("ABOR") != 3 {
			t.Errorf("ABOR sent %d times, want 3", srv.Count("ABOR"))
		}
		if r, err := c.Cmd(ctx, "NOOP"); err != nil || r.Code != 200 {
			t.Errorf("NOOP after the aborts = %v, %v", r, err)
		}
	}
}

func TestTruncated(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		srv  ftptest.Options
		want error
	}{
		{name: "426", srv: ftptest.Options{TruncateAfter: 1000}, want: ErrTruncated},
		{name: "no final reply", srv: ftptest.Options{TruncateAfter: 1000, NoFinalReply: true}, want: ctrl.ErrBroken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				// The "no final reply" case waits for the control reply that
				// never comes; on the bubble's clock that costs no real time.
				tc.srv.Net = &memnet.Network{}
				srv := ftptest.NewServer(t, tree(), &tc.srv)
				c := login(t, srv, ctrl.TLSNone)
				cfg := Config{Timeout: 300 * time.Millisecond, Dialer: srv.Dialer()}
				var st State
				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				tr, err := Open(ctx, c, &cfg, &st, Request{Cmd: "RETR", Arg: "/big.bin"})
				if err != nil {
					t.Fatal(err)
				}
				got, err := readAll(ctx, tr)
				if !errors.Is(err, tc.want) || len(got) != 1000 {
					t.Errorf("read %d bytes, %v; want 1000, %v", len(got), err, tc.want)
				}
				if _, err2 := tr.Read(ctx, make([]byte, 1)); !errors.Is(err2, tc.want) {
					t.Errorf("Read again = %v, want the same error", err2)
				}
				if tr.Close() || !c.Broken() {
					t.Error("Close after a cut transfer reported a usable connection")
				}
			})
		})
	}
}

func TestReadCancel(t *testing.T) {
	t.Parallel()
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
				srv := ftptest.NewServer(t, tree(), &ftptest.Options{ChunkDelay: 20 * time.Millisecond, Net: &memnet.Network{}})
				c := login(t, srv, ctrl.TLSNone)
				cfg := Config{Timeout: 5 * time.Second, Dialer: srv.Dialer()}
				var st State
				tr, err := Open(context.Background(), c, &cfg, &st, Request{Cmd: "RETR", Arg: "/big.bin"})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := tc.ctx()
				defer cancel()
				start := time.Now()
				_, err = readAll(ctx, tr)
				// The bubble's clock is exact: the context ends after 50ms.
				if !errors.Is(err, tc.want) || time.Since(start) > time.Second {
					t.Errorf("Read = %v after %v, want %v promptly", err, time.Since(start), tc.want)
				}
				_ = tr.Close()
			})
		})
	}
}

// TestReadContextChanges covers a transfer read with different contexts: a
// context that ended between two reads fails the next one at once, and a
// later read with a live context is not affected by the earlier one.
func TestReadContextChanges(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := ftptest.NewServer(t, tree(), &ftptest.Options{ChunkDelay: 5 * time.Millisecond, Net: &memnet.Network{}})
		c := login(t, srv, ctrl.TLSNone)
		cfg := Config{Timeout: 5 * time.Second, Dialer: srv.Dialer()}
		var st State
		tr, err := Open(context.Background(), c, &cfg, &st, Request{Cmd: "RETR", Arg: "/big.bin"})
		if err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 1024)

		first, cancelFirst := context.WithCancel(context.Background())
		for range 2 {
			if _, err := tr.Read(first, p); err != nil {
				t.Fatalf("Read with a live context: %v", err)
			}
		}
		// A different context takes over the watcher.
		second, cancelSecond := context.WithCancel(context.Background())
		if _, err := tr.Read(second, p); err != nil {
			t.Fatalf("Read with another context: %v", err)
		}
		cancelFirst() // no longer watched, must not disturb the next read
		if _, err := tr.Read(second, p); err != nil {
			t.Fatalf("Read after the first context ended: %v", err)
		}
		// Background has no Done channel: the watcher is dropped.
		if _, err := tr.Read(context.Background(), p); err != nil {
			t.Fatalf("Read with Background: %v", err)
		}
		cancelSecond()
		if _, err := tr.Read(context.Background(), p); err != nil {
			t.Fatalf("Read after the second context ended: %v", err)
		}
		third, cancelThird := context.WithCancel(context.Background())
		if _, err := tr.Read(third, p); err != nil {
			t.Fatalf("Read with a third context: %v", err)
		}
		cancelThird()
		start := time.Now()
		_, err = tr.Read(third, p)
		if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
			t.Errorf("Read with an ended context = %v after %v, want context.Canceled at once", err, time.Since(start))
		}
		_ = tr.Close()
	})
}

func TestEmptyListing(t *testing.T) {
	t.Parallel()
	srv := ftptest.NewServer(t, fstest.MapFS{"d/.keep": {}}, nil)
	c := login(t, srv, ctrl.TLSNone)
	cfg := Config{Timeout: 10 * time.Second}
	var st State
	ctx := context.Background()
	tr, err := Open(ctx, c, &cfg, &st, Request{Cmd: "NLST", Arg: "/d"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := readAll(ctx, tr)
	if err != nil || strings.TrimSpace(string(got)) != ".keep" {
		t.Errorf("NLST = %q, %v", got, err)
	}
	if !tr.Done() {
		t.Error("not Done after the end")
	}
	if n, err := tr.Read(ctx, nil); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("Read(nil) at the end = %d, %v", n, err)
	}
}

func TestCtxErr(t *testing.T) {
	t.Parallel()
	if ctxErr(context.Background()) != nil {
		t.Error("ctxErr(Background) != nil")
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if !errors.Is(ctxErr(ctx), context.DeadlineExceeded) {
		t.Error("ctxErr(past deadline) is not DeadlineExceeded")
	}
	if got := addrOf(&net.UnixAddr{Name: "x"}); got.IsValid() {
		t.Errorf("addrOf(unix) = %v", got)
	}
}

func TestErrReuseNamesURLParameter(t *testing.T) {
	t.Parallel()
	if !strings.Contains(ErrReuse.Error(), "tlsmax=1.2") {
		t.Errorf("ErrReuse = %q, want the tlsmax URL parameter", ErrReuse)
	}
}
