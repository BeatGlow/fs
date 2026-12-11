package memnet_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/memnet"
)

func echoOnce(ln net.Listener) {
	c, err := ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	_, _ = io.Copy(c, c)
}

func TestEcho(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		size int
	}{
		{name: "small", size: 5},
		{name: "exactly the buffer", size: 64 << 10},
		{name: "more than the buffer", size: 3 << 17},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var n memnet.Network
				ln := n.Listen()
				defer func() { _ = ln.Close() }()
				go echoOnce(ln)
				c, err := n.DialContext(context.Background(), "tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				want := make([]byte, tt.size)
				for i := range want {
					want[i] = byte(i * 7)
				}
				go func() { _, _ = c.Write(want) }()
				got := make([]byte, len(want))
				if _, err := io.ReadFull(c, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Error("echo differs")
				}
				_ = c.Close()
				if _, err := c.Read(got); !errors.Is(err, net.ErrClosed) {
					t.Errorf("Read after Close = %v, want net.ErrClosed", err)
				}
				if _, err := c.Write(got); !errors.Is(err, net.ErrClosed) {
					t.Errorf("Write after Close = %v, want net.ErrClosed", err)
				}
			})
		})
	}
}

func TestAddresses(t *testing.T) {
	t.Parallel()
	var n memnet.Network
	l1, l2 := n.Listen(), n.Listen()
	if got := l1.Addr().String(); got != "127.0.0.1:20001" {
		t.Errorf("first listener = %s, want 127.0.0.1:20001", got)
	}
	if got := l2.Addr().String(); got != "127.0.0.1:20002" {
		t.Errorf("second listener = %s, want 127.0.0.1:20002", got)
	}
	c, err := n.DialContext(context.Background(), "tcp", l1.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := l1.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteAddr().String() != "127.0.0.1:20001" || s.LocalAddr().String() != "127.0.0.1:20001" {
		t.Errorf("server addresses %v, %v", c.RemoteAddr(), s.LocalAddr())
	}
	if c.LocalAddr().String() != "127.0.0.1:50001" || s.RemoteAddr().String() != "127.0.0.1:50001" {
		t.Errorf("client addresses %v, %v", c.LocalAddr(), s.RemoteAddr())
	}

	standalone := memnet.NewListener()
	if a := standalone.Addr(); a.Network() != "mem" || a.String() != memnet.Addr {
		t.Errorf("standalone address = %s %s", a.Network(), a.String())
	}
	p, q := memnet.Pipe()
	if p.LocalAddr().Network() != "pipe" || q.RemoteAddr().String() != "127.0.0.1:22" {
		t.Errorf("pipe addresses %v, %v", p.LocalAddr(), q.RemoteAddr())
	}
}

func TestEOFAndClosedPeer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var n memnet.Network
		ln := n.Listen()
		c, err := n.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if k, err := c.Read(nil); k != 0 || err != nil {
			t.Errorf("zero-length Read = %d, %v", k, err)
		}
		_, _ = s.Write([]byte("bye"))
		_ = s.Close()
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "bye" {
			t.Errorf("ReadAll = %q, %v; want the data then EOF", got, err)
		}
		if _, err := c.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("Write to a closed peer = %v, want io.ErrClosedPipe", err)
		}
	})
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		addr string
		bad  bool // address does not parse
	}{
		{name: "port nobody listens on", addr: "127.0.0.1:9"},
		{name: "unparsable address", addr: "no-port", bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var n memnet.Network
			_, err := n.DialContext(context.Background(), "tcp", tt.addr)
			var oe *net.OpError
			if !errors.As(err, &oe) {
				t.Fatalf("dial = %v, want a *net.OpError", err)
			}
			if !tt.bad && !strings.Contains(err.Error(), "connection refused") {
				t.Errorf("dial = %v, want connection refused", err)
			}
		})
	}

	t.Run("closed listener is refused", func(t *testing.T) {
		t.Parallel()
		var n memnet.Network
		ln := n.Listen()
		_ = ln.Close()
		_ = ln.Close()
		_, err := n.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Errorf("dial = %v, want connection refused", err)
		}
		if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept = %v, want net.ErrClosed", err)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		t.Parallel()
		var n memnet.Network
		ln := n.Listen()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := n.DialContext(ctx, "tcp", ln.Addr().String()); !errors.Is(err, context.Canceled) {
			t.Errorf("dial = %v, want context.Canceled", err)
		}
		if _, err := ln.DialContext(ctx, "", ""); !errors.Is(err, context.Canceled) {
			t.Errorf("Listener dial = %v, want context.Canceled", err)
		}
	})
}

func TestBlackHole(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		timeout bool
		wantErr error
	}{
		{name: "deadline", timeout: true, wantErr: os.ErrDeadlineExceeded},
		{name: "cancel", wantErr: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var n memnet.Network
				ctx, cancel := context.WithCancel(context.Background())
				if tt.timeout {
					ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
				} else {
					time.AfterFunc(3*time.Second, cancel)
				}
				defer cancel()
				start := time.Now()
				_, err := n.DialContext(ctx, "tcp", "10.1.2.3:21")
				if !errors.Is(err, tt.wantErr) || time.Since(start) != 3*time.Second {
					t.Errorf("dial = %v after %v, want %v after 3s", err, time.Since(start), tt.wantErr)
				}
			})
		})
	}
}

func TestDeadlines(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var n memnet.Network
		ln := n.Listen()
		defer func() { _ = ln.Close() }()
		c, err := n.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()

		start := time.Now()
		_ = c.SetReadDeadline(start.Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Read = %v, want a deadline error", err)
		}
		if d := time.Since(start); d != time.Second {
			t.Errorf("Read gave up after %v, want 1s", d)
		}

		// A deadline in the past fails at once; a reset lifts it.
		_ = c.SetReadDeadline(time.Now().Add(-time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Read past deadline = %v, want a deadline error", err)
		}
		_ = c.SetReadDeadline(time.Time{})
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(time.Second)
			_, _ = s.Write([]byte("x"))
		}()
		if k, err := c.Read(make([]byte, 1)); k != 1 || err != nil {
			t.Errorf("Read after reset = %d, %v", k, err)
		}

		// Both deadlines at once, then a reset by a later time.
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_ = c.SetDeadline(time.Now().Add(time.Hour))
		_ = c.SetDeadline(time.Time{})

		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.Write(make([]byte, 1<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Write into a full buffer = %v, want a deadline error", err)
		}

		_ = ln.SetDeadline(time.Now().Add(time.Second))
		if _, err := ln.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Accept = %v, want a deadline error", err)
		}
		_ = ln.SetDeadline(time.Time{})
		go func() { _, _ = n.DialContext(context.Background(), "tcp", ln.Addr().String()) }()
		if _, err := ln.Accept(); err != nil {
			t.Errorf("Accept after reset = %v", err)
		}
	})
}

func TestWriteBlocksUntilDrained(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, s := memnet.Pipe()
		defer func() { _ = c.Close() }()
		defer func() { _ = s.Close() }()

		if k, err := c.Write(make([]byte, 64<<10)); k != 64<<10 || err != nil {
			t.Fatalf("filling write = %d, %v", k, err)
		}
		finished := make(chan int)
		go func() {
			k, _ := c.Write([]byte("more"))
			finished <- k
		}()
		synctest.Wait()
		select {
		case <-finished:
			t.Fatal("Write returned while the buffer was full")
		default:
		}
		if _, err := io.ReadFull(s, make([]byte, 10)); err != nil {
			t.Fatal(err)
		}
		if k := <-finished; k != 4 {
			t.Errorf("Write = %d, want 4", k)
		}
	})
}

func TestPipeBothWriteFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a, b := memnet.Pipe()
		_, _ = a.Write([]byte("SSH-A\r\n"))
		_, _ = b.Write([]byte("SSH-B\r\n"))
		got := make([]byte, 7)
		if _, err := io.ReadFull(a, got); err != nil || string(got) != "SSH-B\r\n" {
			t.Errorf("a read %q, %v", got, err)
		}
		if _, err := io.ReadFull(b, got); err != nil || string(got) != "SSH-A\r\n" {
			t.Errorf("b read %q, %v", got, err)
		}
		_ = a.Close()
		if _, err := b.Read(got); !errors.Is(err, io.EOF) {
			t.Errorf("Read after peer close = %v, want EOF", err)
		}
	})
}

func TestListenerCloseUnblocksAcceptAndDial(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ln := memnet.NewListener()
		for range 64 {
			if _, err := ln.DialContext(context.Background(), "", ""); err != nil {
				t.Fatal(err)
			}
		}
		dialErr := make(chan error)
		go func() {
			_, err := ln.DialContext(context.Background(), "", "")
			dialErr <- err
		}()
		synctest.Wait()
		_ = ln.Close()
		if err := <-dialErr; !errors.Is(err, net.ErrClosed) {
			t.Errorf("pending dial = %v, want net.ErrClosed", err)
		}
		if _, err := ln.DialContext(context.Background(), "", ""); !errors.Is(err, net.ErrClosed) {
			t.Errorf("later dial = %v, want net.ErrClosed", err)
		}

		ln2 := memnet.NewListener()
		acceptErr := make(chan error)
		go func() {
			_, err := ln2.Accept()
			acceptErr <- err
		}()
		synctest.Wait()
		_ = ln2.Close()
		if err := <-acceptErr; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept = %v, want net.ErrClosed", err)
		}
	})
}

func TestListenerCloseClosesQueuedConns(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ln := memnet.NewListener()
		c, err := ln.DialContext(context.Background(), "", "")
		if err != nil {
			t.Fatal(err)
		}
		_ = ln.Close()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("Read = %v, want EOF", err)
		}
	})
}

func TestDialCancelWhileBacklogFull(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ln := memnet.NewListener()
		for range 64 {
			if _, err := ln.DialContext(context.Background(), "", ""); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := ln.DialContext(ctx, "", ""); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("dial = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestTransportRoundTrip(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ln := memnet.NewListener()
		srv := &http.Server{ReadHeaderTimeout: time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "hello")
		})}
		go func() { _ = srv.Serve(ln) }()
		client := &http.Client{Transport: ln.Transport()}
		resp, err := client.Get("http://" + memnet.Addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "hello" {
			t.Errorf("body = %q, %v", body, err)
		}
		client.CloseIdleConnections()
		_ = srv.Close()
		if _, err := ln.DialContext(context.Background(), "", ""); !errors.Is(err, net.ErrClosed) {
			t.Errorf("dial after close = %v, want net.ErrClosed", err)
		}
	})
}
