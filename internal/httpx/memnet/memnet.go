// Package memnet provides an in-memory [net.Listener] and matching dialer for
// tests.
//
// A connection made through it is a [net.Pipe], so it can be used inside a
// [testing/synctest] bubble, where a server on a real socket would keep the
// bubble from advancing its fake clock. It is meant for test code only.
package memnet

import (
	"context"
	"net"
	"net/http"
	"sync"
)

// Addr is the address a [Listener] reports. The host does not resolve; the
// dialer ignores it.
const Addr = "mem.test:80"

type addr struct{}

func (addr) Network() string { return "mem" }
func (addr) String() string  { return Addr }

// A Listener hands out one end of a [net.Pipe] per dial. The zero value is
// not usable; use [NewListener].
type Listener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

// NewListener returns a listener that is ready to accept and dial.
func NewListener() *Listener {
	return &Listener{conns: make(chan net.Conn), done: make(chan struct{})}
}

// Accept waits for the next dial. It returns [net.ErrClosed] after Close.
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops the listener; pending and later dials fail with [net.ErrClosed].
func (l *Listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

// Addr returns [Addr].
func (l *Listener) Addr() net.Addr { return addr{} }

// DialContext connects to the listener whatever network and address it is
// given. It matches the signature of [net.Dialer.DialContext].
func (l *Listener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.done:
		_ = server.Close()
		_ = client.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = server.Close()
		_ = client.Close()
		return nil, ctx.Err()
	}
}

// Transport returns an [http.Transport] that dials the listener. It has no
// proxy and no HTTP/2.
func (l *Listener) Transport() *http.Transport {
	return &http.Transport{DialContext: l.DialContext}
}
