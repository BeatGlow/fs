package nfstest

import (
	"errors"
	"io/fs"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const (
	nfsProgram = 100003
	nfsVersion = 4

	procNull     = 0
	procCompound = 1

	maxRecord = 4 << 20
)

// Options configures a [Server]. The zero value, or a nil *Options, selects
// the defaults noted on each field.
type Options struct {
	// MinorVersions lists the supported minor versions. Default {0, 1, 2}.
	MinorVersions []uint32

	// LeaseTime is the lease period. Default 10 seconds.
	LeaseTime time.Duration

	// MaxRead is the largest READ reply, in bytes. Default 64 KiB, small
	// enough to force clients down their multi-READ paths.
	MaxRead uint32

	// Export is the pseudo path at which the root [fs.FS] appears. Default
	// "/export". "/" puts the export at the root of the namespace.
	Export string

	// ReaddirMax is the most entries one READDIR reply carries. Default 100.
	ReaddirMax int

	// MaxSlots caps the slot table of a session. Default 8.
	MaxSlots int

	// MaxFragment, when positive, splits every reply into fragments of at
	// most this many bytes, to exercise record reassembly in clients.
	MaxFragment int

	// Memory serves connections made with [Server.Dial] over [net.Pipe] and
	// does not listen on TCP. Tests that run in a [testing/synctest] bubble
	// need it, because real sockets are not durably blocking and would stop
	// the fake clock.
	Memory bool

	// Clock supplies the current time for lease accounting. Default [time.Now],
	// which is the fake clock inside a synctest bubble.
	Clock func() time.Time

	// Faults optionally injects failures.
	Faults *Faults

	// Logf receives one line per RPC call and per rejected operation.
	// Default: no logging.
	Logf func(format string, args ...any)
}

func (o *Options) resolve() Options {
	var r Options
	if o != nil {
		r = *o
	}
	if len(r.MinorVersions) == 0 {
		r.MinorVersions = []uint32{0, 1, 2}
	}
	if r.LeaseTime <= 0 {
		r.LeaseTime = 10 * time.Second
	}
	if r.MaxRead == 0 {
		r.MaxRead = 64 << 10
	}
	if r.Export == "" {
		r.Export = "/export"
	}
	if r.ReaddirMax <= 0 {
		r.ReaddirMax = 100
	}
	if r.MaxSlots <= 0 {
		r.MaxSlots = 8
	}
	if r.Clock == nil {
		r.Clock = time.Now
	}
	if r.Logf == nil {
		r.Logf = func(string, ...any) {}
	}
	return r
}

// Stats is a snapshot of what a [Server] has done and holds.
type Stats struct {
	Compounds   int                    // COMPOUND calls received, including rejected ones
	NullCalls   int                    // NULL calls received
	Connections int                    // connections accepted since the server started
	OpenConns   int                    // connections open now
	Ops         map[nfs4.NfsOpnum4]int // executions per operation, including failed ones
	OpenStates  int                    // open stateids held by live clients
	Clients     int                    // client IDs whose lease has not lapsed
	Sessions    int                    // sessions of live clients
}

// Server is an in-process NFSv4 server over an [fs.FS].
type Server struct {
	opts   Options
	faults *Faults
	ln     net.Listener
	minors map[uint32]bool

	mu sync.Mutex // guards everything below, except conns and closed
	st state
	ns *namespace

	cmu    sync.Mutex // guards conns, closed and nextConn
	conns  map[net.Conn]struct{}
	closed bool
	done   chan struct{}
	wg     sync.WaitGroup
}

// NewServer starts a server that exports root and registers t.Cleanup to
// close it. It listens on 127.0.0.1 on a free port unless opts.Memory is set.
func NewServer(t testing.TB, root fs.FS, opts *Options) *Server {
	t.Helper()
	o := opts.resolve()
	s := &Server{
		opts:   o,
		faults: o.Faults,
		minors: make(map[uint32]bool),
		conns:  make(map[net.Conn]struct{}),
		done:   make(chan struct{}),
	}
	for _, m := range o.MinorVersions {
		s.minors[m] = true
	}
	if s.faults == nil {
		s.faults = new(Faults)
	}
	s.faults.mu.Lock()
	s.faults.clock = o.Clock
	s.faults.mu.Unlock()
	s.st = newState(o.Clock().UnixNano())
	s.ns = newNamespace(root, o.Export, s.st.boot, o.Clock())
	if !o.Memory {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("nfstest: listen: %v", err)
		}
		s.ln = ln
		s.wg.Go(s.acceptLoop)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("nfstest: close: %v", err)
		}
	})
	return s
}

// Addr returns the host:port the server listens on, or "memory" for a server
// created with Options.Memory.
func (s *Server) Addr() string {
	if s.ln == nil {
		return "memory"
	}
	return s.ln.Addr().String()
}

// Dial opens a client connection to the server. For a TCP server it dials
// [Server.Addr]; for a memory server it returns one end of a [net.Pipe] whose
// other end the server already serves. The caller closes the connection.
func (s *Server) Dial() (net.Conn, error) {
	if s.ln != nil {
		return net.Dial("tcp", s.ln.Addr().String())
	}
	cli, srv := net.Pipe()
	if !s.serve(srv) {
		_ = cli.Close()
		return nil, net.ErrClosed
	}
	return cli, nil
}

// Close stops the server: it closes the listener and every connection and
// waits for all server goroutines to exit. It is safe to call more than once.
func (s *Server) Close() error {
	s.cmu.Lock()
	if s.closed {
		s.cmu.Unlock()
		s.wg.Wait()
		return nil
	}
	s.closed = true
	close(s.done)
	var errs []error
	if s.ln != nil {
		if err := s.ln.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for c := range s.conns {
		_ = c.Close()
	}
	s.cmu.Unlock()
	s.wg.Wait()
	return errors.Join(errs...)
}

// Update runs fn while no call is executing, so fn may change the [fs.FS] the
// server exports. A [testing/fstest.MapFS] is a plain map and not safe for
// concurrent writes, and the server reads it while it serves calls.
func (s *Server) Update(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn()
}

// Stats returns a snapshot of the counters and the live state.
func (s *Server) Stats() Stats {
	s.cmu.Lock()
	open := len(s.conns)
	s.cmu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reap(s.opts.Clock())
	st := Stats{
		Compounds:   s.st.compounds,
		NullCalls:   s.st.nullCalls,
		Connections: s.st.connections,
		OpenConns:   open,
		Ops:         make(map[nfs4.NfsOpnum4]int, len(s.st.opCount)),
		OpenStates:  len(s.st.opens),
	}
	for k, v := range s.st.opCount {
		st.Ops[k] = v
	}
	for _, c := range s.st.clients {
		if !c.lapsed {
			st.Clients++
			st.Sessions += len(c.sessions)
		}
	}
	return st
}

func (s *Server) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		if !s.serve(c) {
			_ = c.Close()
			return
		}
	}
}

// serve starts a goroutine for c. It reports false if the server is closed.
func (s *Server) serve(c net.Conn) bool {
	s.cmu.Lock()
	if s.closed {
		s.cmu.Unlock()
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	s.cmu.Unlock()
	s.mu.Lock()
	s.st.connections++
	s.mu.Unlock()
	cn := &conn{s: s, c: c}
	go func() {
		defer s.wg.Done()
		cn.run()
		_ = c.Close()
		s.cmu.Lock()
		delete(s.conns, c)
		s.cmu.Unlock()
	}()
	return true
}
