package sftptest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Server is an SSH server with an sftp subsystem on 127.0.0.1.
type Server struct {
	*Backend

	ln      net.Listener
	cfg     *ssh.ServerConfig
	hostKey ssh.Signer

	hang atomic.Int32 // a [Hang]
	hung atomic.Int32 // requests that the hang swallowed

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

// NewServer starts a server serving root and registers its Close with
// t.Cleanup. A nil opts is the zero [Options].
func NewServer(t testing.TB, root fs.FS, opts *Options) *Server {
	t.Helper()
	b := NewBackend(root, opts)
	o := &b.opts

	hk := o.HostKey
	if hk == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("sftptest: host key: %v", err)
		}
		hk, err = ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatalf("sftptest: host key: %v", err)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sftptest: listen: %v", err)
	}
	s := &Server{Backend: b, ln: ln, hostKey: hk, conns: make(map[net.Conn]struct{})}

	users := o.Users
	if len(users) == 0 && len(o.AuthorizedKeys) == 0 {
		users = map[string]string{DefaultUser: DefaultPassword}
	}
	s.cfg = &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if want, ok := users[c.User()]; ok && want == string(pw) {
				return nil, nil
			}
			b.stats.add(func(st *Stats) { st.AuthFailures++ })
			return nil, errors.New("sftptest: bad password")
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			for _, k := range o.AuthorizedKeys {
				if bytes.Equal(k.Marshal(), key.Marshal()) {
					return nil, nil
				}
			}
			b.stats.add(func(st *Stats) { st.AuthFailures++ })
			return nil, errors.New("sftptest: unknown key")
		},
	}
	if len(users) == 0 {
		s.cfg.PasswordCallback = nil
	}
	if len(o.AuthorizedKeys) == 0 {
		s.cfg.PublicKeyCallback = nil
	}
	s.cfg.AddHostKey(hk)

	s.wg.Add(1)
	go s.accept()
	t.Cleanup(s.Close)
	return s
}

// Hang says where the server stops answering after a client has logged in.
type Hang int32

// Hang points. The zero value is [HangNone].
const (
	// HangNone answers everything.
	HangNone Hang = iota

	// HangChannel never accepts or rejects a request to open a channel.
	HangChannel

	// HangSubsystem accepts the channel but never replies to the "subsystem"
	// request.
	HangSubsystem
)

// SetHang changes where the server stops answering. It applies to requests
// that arrive later, on new and on open connections.
func (s *Server) SetHang(h Hang) { s.hang.Store(int32(h)) }

// Hung returns how many requests the server has swallowed because of
// [Server.SetHang]. A test can wait for it to grow to know that a client has
// reached the point where the server stops answering.
func (s *Server) Hung() int { return int(s.hung.Load()) }

// Addr returns the listening address, host:port.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// HostKey returns the server's public host key.
func (s *Server) HostKey() ssh.PublicKey { return s.hostKey.PublicKey() }

// Close stops listening, closes every connection and waits for the server's
// goroutines. It is safe to call more than once.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	_ = s.ln.Close()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// DropConnections closes every open SSH connection but keeps listening.
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		_ = c.Close()
	}
}

// ServeConn serves one SSH connection on c, such as one end of a [net.Pipe],
// and returns when it ends. [Server.Close] closes it like any other
// connection.
func (s *Server) ServeConn(c net.Conn) {
	if !s.track(c) {
		_ = c.Close()
		return
	}
	defer s.untrack(c)
	s.serveConn(c)
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.track(c) {
			_ = c.Close()
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(c)
			s.serveConn(c)
		}()
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(c, s.cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	s.stats.add(func(st *Stats) { st.Conns++ })
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Add(1)
	go func() { defer wg.Done(); ssh.DiscardRequests(reqs) }()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session channels")
			continue
		}
		if Hang(s.hang.Load()) == HangChannel {
			s.hung.Add(1)
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveSession(ch, creqs)
		}()
	}
}

// serveSession answers channel requests; a "subsystem sftp" request starts
// the SFTP server on the channel.
func (s *Server) serveSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	var wg sync.WaitGroup
	defer wg.Wait()
	for r := range reqs {
		if r.Type != "subsystem" || !isSFTP(r.Payload) {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
			continue
		}
		if Hang(s.hang.Load()) == HangSubsystem {
			s.hung.Add(1)
			continue
		}
		if r.WantReply {
			_ = r.Reply(true, nil)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Serve(channelRW{ch})
		}()
	}
}

// isSFTP reports whether a subsystem request payload (one SSH string) names
// "sftp".
func isSFTP(p []byte) bool {
	return len(p) == 4+4 && string(p[:4]) == "\x00\x00\x00\x04" && string(p[4:]) == "sftp"
}

// channelRW lets Serve close the whole channel when a fault drops the
// connection.
type channelRW struct{ ssh.Channel }

var _ io.ReadWriteCloser = channelRW{}
