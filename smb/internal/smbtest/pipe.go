package smbtest

import (
	"context"
	"net"

	"github.com/BeatGlow/fs/internal/memnet"
)

// NewPipeServer is like [NewServer], but the server has no socket. Clients
// reach it through the returned dialer (the smb package's WithDialer), which
// ignores the network and address it is given and connects an in-memory
// connection from [memnet]. Addr returns a made-up address to put in the URL.
//
// The connections are in memory, so a test can run the server and the client inside a
// testing/synctest bubble, where time is fake and advances only when every
// goroutine is blocked. A server on a loopback socket can't be, because a
// goroutine blocked on a real socket never counts as blocked.
func NewPipeServer(opts Options) (*Server, func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, nil, err
	}
	ln := memnet.NewListener()
	s := &Server{opts: o, ln: ln, conns: map[net.Conn]struct{}{}}
	s.wg.Go(s.acceptLoop)
	return s, ln.DialContext, nil
}
