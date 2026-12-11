package smbtest

import (
	"context"
	"errors"
	"net"
	"sync"
)

// pipeAddr is the address of a pipe server. It is a made-up host and port; no
// socket listens there.
type pipeAddr struct{}

func (pipeAddr) Network() string { return "tcp" }
func (pipeAddr) String() string  { return "smbtest.invalid:445" }

// pipeListener hands out one end of a [net.Pipe] for every dial.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.done:
	case <-ctx.Done():
	}
	_ = client.Close()
	_ = server.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("smbtest: server closed")
}

// NewPipeServer is like [NewServer], but the server has no socket. Clients
// reach it through the returned dialer (the smb package's WithDialer), which
// ignores the network and address it is given and connects a [net.Pipe]. Addr
// returns a made-up address to put in the URL.
//
// Pipes are in memory, so a test can run the server and the client inside a
// testing/synctest bubble, where time is fake and advances only when every
// goroutine is blocked. A server on a loopback socket can't be, because a
// goroutine blocked on a real socket never counts as blocked.
func NewPipeServer(opts Options) (*Server, func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, nil, err
	}
	l := &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
	s := &Server{opts: o, ln: l, conns: map[net.Conn]struct{}{}}
	s.wg.Go(s.acceptLoop)
	return s, l.dial, nil
}
