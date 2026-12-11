package ftptest_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

func TestMemNetEcho(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var n ftptest.MemNet
		ln := n.Listen()
		defer func() { _ = ln.Close() }()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = io.Copy(c, c)
		}()
		c, err := n.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		// More than the buffer holds, so the write waits for the reader.
		want := make([]byte, 3<<17)
		for i := range want {
			want[i] = byte(i * 7)
		}
		go func() {
			_, _ = c.Write(want)
		}()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Error("echo differs")
		}
		_ = c.Close()
		if _, err := c.Read(got); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Read after Close = %v, want net.ErrClosed", err)
		}
	})
}

func TestMemNetEOFAndRefused(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var n ftptest.MemNet
		ln := n.Listen()
		c, err := n.DialContext(context.Background(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s.Write([]byte("bye"))
		_ = s.Close()
		got, err := io.ReadAll(c)
		if err != nil || string(got) != "bye" {
			t.Errorf("ReadAll = %q, %v; want the data then EOF", got, err)
		}
		if _, err := c.Write([]byte("x")); err == nil {
			t.Error("Write to a closed peer succeeded")
		}
		_ = ln.Close()
		if _, err := n.DialContext(context.Background(), "tcp", ln.Addr().String()); err == nil {
			t.Error("dial to a closed listener succeeded")
		}
		if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept after Close = %v, want net.ErrClosed", err)
		}
	})
}

func TestMemNetDeadlines(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var n ftptest.MemNet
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

		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := c.Write(make([]byte, 1<<20)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Write into a full buffer = %v, want a deadline error", err)
		}

		_ = ln.(interface{ SetDeadline(time.Time) error }).SetDeadline(time.Now().Add(time.Second))
		s, err := ln.Accept() // the connection of the dial above
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if _, err := ln.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("Accept = %v, want a deadline error", err)
		}
	})
}

func TestMemNetBlackHole(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var n ftptest.MemNet
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		_, err := n.DialContext(ctx, "tcp", "10.1.2.3:21")
		if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != 3*time.Second {
			t.Errorf("dial = %v after %v, want a timeout after 3s", err, time.Since(start))
		}
	})
}
