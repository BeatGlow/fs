package nfstest

import (
	"errors"
	"io/fs"
	"maps"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

const (
	nfsProgram   = 100003
	nfsVersion   = 4
	nfsVersion3  = 3
	mountProgram = 100005
	mountVersion = 3
	pmapProgram  = 100000
	pmapVersion  = 2

	// memoryPort is the port the portmapper reports for a server with
	// Options.Memory, which listens on no port.
	memoryPort = 2049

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

	// V3 makes the server speak NFS version 3, MOUNT version 3 and portmapper
	// version 2 on the same listener, next to NFS version 4. The v3 server
	// shares the namespace and the file handles of v4. Default false: a
	// server that answers MOUNT and portmapper calls with PROG_UNAVAIL and
	// NFS version 3 with PROG_MISMATCH.
	V3 bool

	// NoV4 answers NFS version 4 calls with PROG_MISMATCH and the range 3 to
	// 3, as a v3-only server does, so tests can check the version fallback.
	// It implies V3. Default false.
	NoV4 bool

	// NoReaddirplus answers READDIRPLUS with NFS3ERR_NOTSUPP, so tests can
	// check the fallback to READDIR. Default false. It has no effect without
	// V3.
	NoReaddirplus bool

	// MountFlavors lists the authentication flavors that MNT reports.
	// Default {AUTH_SYS}, that is {1}. It has no effect without V3.
	MountFlavors []int32

	// Exports adds MOUNT exports next to Export: each key is an absolute
	// export path and each value the directory of the root [fs.FS] it
	// serves, "." or "" for the root itself. EXPORT lists them after Export
	// and MNT grants them, with the handle of that directory. Default none.
	// It has no effect without V3.
	Exports map[string]string

	// NoMountV3 makes the portmapper answer 0 for MOUNT version 3, as if the
	// mount daemon were not registered. MNT itself still works for a client
	// that knows the port. Default false. It has no effect without V3.
	NoMountV3 bool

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
	if r.NoV4 {
		r.V3 = true
	}
	if len(r.MountFlavors) == 0 {
		r.MountFlavors = []int32{flavorSys}
	} else {
		r.MountFlavors = slices.Clone(r.MountFlavors)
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

	// Calls counts the calls received per procedure of NFSv3, MOUNT and the
	// portmapper, including NULL and calls that a fault answered or dropped.
	// The keys are "v3:READ", "mount:MNT" and "pmap:GETPORT": the program
	// prefix and the procedure name without its NFSPROC3_, MOUNTPROC3_ or
	// PMAPPROC_ prefix. A procedure never called has no entry.
	Calls map[string]int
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

// Port returns the TCP port the server listens on, which is also what its
// portmapper reports for the programs it serves. A server created with
// Options.Memory has no port; it reports 2049.
func (s *Server) Port() uint16 {
	if s.ln == nil {
		return memoryPort
	}
	a, ok := s.ln.Addr().(*net.TCPAddr)
	if !ok {
		return memoryPort
	}
	return uint16(a.Port) //nolint:gosec // a port fits 16 bits
}

// nfsVersions returns the lowest and highest NFS version the server answers.
func (s *Server) nfsVersions() (low, high uint32) {
	low, high = nfsVersion, nfsVersion
	if s.opts.V3 {
		low = nfsVersion3
	}
	if s.opts.NoV4 {
		high = nfsVersion3
	}
	return low, high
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
		Calls:       maps.Clone(s.st.calls),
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
