package memnet

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDialAccept(t *testing.T) {
	t.Parallel()
	ln := NewListener()
	if ln.Addr().String() != Addr || ln.Addr().Network() != "mem" {
		t.Errorf("Addr = %v %v", ln.Addr().Network(), ln.Addr())
	}
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		defer func() { _ = c.Close() }()
		b := make([]byte, 5)
		_, _ = io.ReadFull(c, b)
		got <- string(b)
	}()
	c, err := ln.DialContext(context.Background(), "tcp", "ignored:1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if s := <-got; s != "hello" {
		t.Errorf("server read %q", s)
	}
}

func TestClosedAndCancelled(t *testing.T) {
	t.Parallel()
	ln := NewListener()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ln.DialContext(ctx, "", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("dial with a cancelled context = %v", err)
	}
	_ = ln.Close()
	_ = ln.Close() // idempotent
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close = %v", err)
	}
	if _, err := ln.DialContext(context.Background(), "", ""); !errors.Is(err, net.ErrClosed) {
		t.Errorf("dial after Close = %v", err)
	}
}

func TestTransport(t *testing.T) {
	t.Parallel()
	ln := NewListener()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	_ = srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	c := &http.Client{Transport: ln.Transport()}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if b, _ := io.ReadAll(resp.Body); string(b) != "ok" {
		t.Errorf("body %q", b)
	}
}
