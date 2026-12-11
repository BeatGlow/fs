package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/bits"
	mrand "math/rand/v2"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/internal/errx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// Errors reported by this package.
var (
	// ErrClosed is returned by [Session.Do] after [Session.Close].
	ErrClosed = errors.New("session: closed")

	// ErrMinorVersion means the server rejected the minor version in
	// EXCHANGE_ID with NFS4ERR_MINOR_VERS_MISMATCH.
	ErrMinorVersion = errors.New("session: minor version not supported by server")

	// ErrConnLost is wrapped by a [Caller] error that means the connection
	// is gone and the request may or may not have been executed. With
	// [Config.Reconnect] set, the session replaces the connection and
	// repeats the request on the same slot.
	ErrConnLost = errx.New("session: connection lost", errx.ErrConnLost)

	// ErrProtocol reports a server reply that breaks the protocol.
	ErrProtocol = errors.New("session: protocol violation")
)

const (
	defaultSlots     = 64
	minRequestSize   = 1024
	maxCachedReply   = 64 << 10
	maxOperations    = 64
	maxRecoveries    = 3
	maxSlotRetries   = 4
	initialBackoff   = 50 * time.Millisecond
	maxBackoff       = 2 * time.Second
	minRenewInterval = 100 * time.Millisecond

	// renewFraction: the session renews after lease/renewFraction of idle
	// time, well before the half-lease the specification suggests.
	renewFraction = 3
)

// Caller sends one COMPOUND and returns its decoded reply. The error
// covers transport and decode failures only; server statuses are in the
// [nfs4.Result].
type Caller interface {
	Call(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error)
}

// CallerFunc adapts a function to [Caller].
type CallerFunc func(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error)

// Call implements [Caller].
func (f CallerFunc) Call(ctx context.Context, c *nfs4.Compound) (*nfs4.Result, error) {
	return f(ctx, c)
}

// Hooks are called when an event invalidates state held above the session.
// Each field may be nil. Hooks run on the goroutine that noticed the event
// and must not block or call back into the [Session].
type Hooks struct {
	// StateRevoked is called with the SEQ4_STATUS_* flags when a SEQUENCE
	// reply reports that the server revoked or lost state: an expired
	// lease, administratively or recallably revoked state, a moved lease or
	// a restart that needs reclaim. Stateids from before are suspect.
	StateRevoked func(flags uint32)

	// SessionReplaced is called after a new session replaced one the server
	// lost. Stateids remain valid because the client ID survived.
	SessionReplaced func()

	// ClientIDReplaced is called after the server forgot the client ID and
	// a new one was established. All stateids are gone.
	ClientIDReplaced func()

	// RecoveryFailed is called when re-creating the session failed. The
	// session keeps its old state and retries on the next request.
	RecoveryFailed func(err error)
}

// Config configures [Create].
type Config struct {
	// Caller sends compounds. Required.
	Caller Caller

	// Minor is the minor version, 1 or 2.
	Minor uint32

	// MaxSlots caps the slot table; zero means 64.
	MaxSlots int

	// MaxRequestSize and MaxResponseSize are the largest RPC messages
	// proposed for the fore channel; zero means no preference (1 MiB).
	MaxRequestSize, MaxResponseSize uint32

	// CallTimeout bounds the compounds the session sends on its own:
	// setup, recovery, lease renewal and teardown. Zero means no bound.
	CallTimeout time.Duration

	// RetryTimeout bounds retries of NFS4ERR_DELAY from SEQUENCE.
	RetryTimeout time.Duration
	Logger       logx.Logger
	Hooks        Hooks

	// Reconnect replaces a broken connection under the [Caller]. It must be
	// a no-op when the connection is healthy, so that several goroutines
	// may call it for the same failure. When nil, a lost connection is
	// reported to the caller of Do.
	Reconnect func(ctx context.Context) error

	// Owner overrides the generated client owner string. Tests only.
	Owner string
}

// generation is one server session and its slot table.
type generation struct {
	id     nfs4.Sessionid4
	seq    *Sequencer
	fore   nfs4.ChannelAttrs4
	number int
}

// Session is a client ID with one session on the fore channel. It is safe
// for concurrent use.
type Session struct {
	cfg   Config
	log   logx.Logger
	owner nfs4.ClientOwner4
	slots int

	mu       sync.RWMutex
	cur      *generation
	clientID nfs4.Clientid4
	csSeq    nfs4.Sequenceid4 // sequence ID for the next CREATE_SESSION
	nextGen  int

	recMu     sync.Mutex // serializes recovery and reconnects
	connEpoch atomic.Uint64

	// bindDone counts the BIND_CONN_TO_SESSION calls that succeeded. A
	// request that finds its connection unbound while a bind is under way
	// can tell, by this count, that the bind has finished since.
	bindDone atomic.Uint64

	closed    atomic.Bool
	stop      <-chan struct{}
	stopCtx   context.Context
	stopFn    context.CancelFunc
	renewOnce sync.Once
	renewDone chan struct{}
	lastUse   atomic.Int64 // unix nanoseconds of the last reply
	lastFlags atomic.Uint32
	closeOnce sync.Once
	closeErr  error
}

// Create establishes a client ID and a session and tells the server that
// the client has nothing to reclaim.
func Create(ctx context.Context, cfg Config) (*Session, error) {
	if cfg.Caller == nil {
		return nil, errors.New("session: nil Caller")
	}
	if cfg.Minor < 1 || cfg.Minor > 2 {
		return nil, fmt.Errorf("session: minor version %d has no sessions", cfg.Minor)
	}
	s := &Session{cfg: cfg, log: cfg.Logger}
	s.slots = cfg.MaxSlots
	if s.slots <= 0 {
		s.slots = defaultSlots
	}
	s.stopCtx, s.stopFn = context.WithCancel(context.Background())
	s.stop = s.stopCtx.Done()
	s.touch()
	owner, err := newOwner(cfg.Owner)
	if err != nil {
		return nil, err
	}
	s.owner = owner
	if err := s.establish(ctx, true); err != nil {
		s.stopFn()
		return nil, err
	}
	return s, nil
}

func newOwner(override string) (nfs4.ClientOwner4, error) {
	var o nfs4.ClientOwner4
	if _, err := rand.Read(o.Verifier[:]); err != nil {
		return o, fmt.Errorf("session: random verifier: %w", err)
	}
	if override != "" {
		o.Ownerid = []byte(override)
		return o, nil
	}
	var r [16]byte
	if _, err := rand.Read(r[:]); err != nil {
		return o, fmt.Errorf("session: random owner: %w", err)
	}
	host, _ := os.Hostname()
	if len(host) > 64 {
		host = host[:64]
	}
	o.Ownerid = []byte("github.com/BeatGlow/fs nfs client " + host + " " + hex.EncodeToString(r[:]))
	return o, nil
}

// withCallTimeout bounds ctx by the configured call timeout.
func (s *Session) withCallTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if s.cfg.CallTimeout > 0 {
		return context.WithTimeout(ctx, s.cfg.CallTimeout)
	}
	return ctx, func() {}
}

func (s *Session) touch() { s.lastUse.Store(time.Now().UnixNano()) }

// call sends a compound without SEQUENCE under the call timeout.
func (s *Session) call(ctx context.Context, cp *nfs4.Compound) (*nfs4.Result, error) {
	ctx, cancel := s.withCallTimeout(ctx)
	defer cancel()
	cp.Minor = s.cfg.Minor
	return s.cfg.Caller.Call(ctx, cp)
}

// callRetry is like call but repeats a compound the server answers with
// NFS4ERR_DELAY or NFS4ERR_GRACE, within the retry timeout. A server that
// has just restarted answers EXCHANGE_ID and CREATE_SESSION with GRACE.
func (s *Session) callRetry(ctx context.Context, cp *nfs4.Compound) (*nfs4.Result, error) {
	deadline := time.Now().Add(s.cfg.RetryTimeout)
	backoff := initialBackoff
	for {
		res, err := s.call(ctx, cp)
		if err != nil || !res.Status.Retryable() {
			return res, err
		}
		wait := jitter(backoff)
		if s.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(deadline) {
			return res, nil
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func opStatus(err error) nfs4.Nfsstat4 {
	var oe *nfs4.OpError
	if errors.As(err, &oe) {
		return oe.Status
	}
	return nfs4.NFS4_OK
}

// establish runs EXCHANGE_ID (when newClient or when the server forgot the
// client ID), CREATE_SESSION and RECLAIM_COMPLETE, and installs the result.
func (s *Session) establish(ctx context.Context, newClient bool) error {
	replacedClient := false
	for attempt := 0; ; attempt++ {
		if newClient {
			if err := s.exchangeID(ctx); err != nil {
				return err
			}
		}
		g, err := s.createSession(ctx)
		if err != nil {
			if !newClient && attempt == 0 && isClientGone(opStatus(err)) {
				newClient, replacedClient = true, true
				continue
			}
			return err
		}
		if err := s.reclaimComplete(ctx, g); err != nil {
			g.seq.Close()
			return err
		}
		s.mu.Lock()
		if s.closed.Load() {
			// Close ran while the new session was being made. It has
			// destroyed the session it found, so this one would outlive the
			// Session on the server.
			s.mu.Unlock()
			g.seq.Close()
			s.abandon(ctx, g, newClient)
			return ErrClosed
		}
		old := s.cur
		s.cur = g
		s.mu.Unlock()
		if old != nil {
			old.seq.Close()
		}
		if replacedClient {
			s.log.Warn(ctx, "nfs: server forgot the client ID; established a new one")
			if h := s.cfg.Hooks.ClientIDReplaced; h != nil {
				h()
			}
		}
		return nil
	}
}

// abandon destroys the session g that [Session.Close] left behind, and the
// client ID when this establish made a new one. It is best effort and runs
// even if ctx has ended, within the call timeout.
func (s *Session) abandon(ctx context.Context, g *generation, newClient bool) {
	ctx, cancel := s.withCallTimeout(context.WithoutCancel(ctx))
	defer cancel()
	if _, err := s.call(ctx, new(nfs4.Compound).DestroySession(g.id)); err != nil {
		s.log.Debug(ctx, "nfs: destroying a session made while closing", slog.Any(logx.KeyErr, err))
	}
	if !newClient {
		return
	}
	s.mu.RLock()
	cid := s.clientID
	s.mu.RUnlock()
	if _, err := s.call(ctx, new(nfs4.Compound).DestroyClientID(cid)); err != nil {
		s.log.Debug(ctx, "nfs: destroying a client ID made while closing", slog.Any(logx.KeyErr, err))
	}
}

func isClientGone(st nfs4.Nfsstat4) bool {
	return st == nfs4.NFS4ERR_STALE_CLIENTID || st == nfs4.NFS4ERR_EXPIRED || st == nfs4.NFS4ERR_BADSESSION
}

func (s *Session) exchangeID(ctx context.Context) error {
	// A fresh verifier tells the server that a re-established client has
	// restarted and that its old state may be dropped.
	if _, err := rand.Read(s.owner.Verifier[:]); err != nil {
		return fmt.Errorf("session: random verifier: %w", err)
	}
	args := nfs4.EXCHANGEID4args{
		Clientowner:  s.owner,
		Flags:        nfs4.EXCHGID4_FLAG_USE_NON_PNFS,
		StateProtect: nfs4.StateProtect4A{How: nfs4.SP4_NONE},
	}
	res, err := s.callRetry(ctx, new(nfs4.Compound).ExchangeID(args))
	if err != nil {
		return fmt.Errorf("session: EXCHANGE_ID: %w", err)
	}
	if res.Status == nfs4.NFS4ERR_MINOR_VERS_MISMATCH {
		return ErrMinorVersion
	}
	ok, err := res.ExchangeID(0)
	if err != nil {
		return fmt.Errorf("session: EXCHANGE_ID: %w", err)
	}
	if ok.StateProtect.How != nfs4.SP4_NONE {
		return fmt.Errorf("%w: EXCHANGE_ID chose state protection %v, asked for SP4_NONE", ErrProtocol, ok.StateProtect.How)
	}
	if ok.Flags&nfs4.EXCHGID4_FLAG_MASK_PNFS == nfs4.EXCHGID4_FLAG_USE_PNFS_DS {
		return fmt.Errorf("%w: server is a pNFS data server only", ErrProtocol)
	}
	s.mu.Lock()
	s.clientID, s.csSeq = ok.Clientid, ok.Sequenceid
	s.mu.Unlock()
	return nil
}

// forePropose returns the fore channel attributes to ask for.
func (s *Session) forePropose() nfs4.ChannelAttrs4 {
	req, resp := s.cfg.MaxRequestSize, s.cfg.MaxResponseSize
	if req == 0 {
		req = 1 << 20
	}
	if resp == 0 {
		resp = 1 << 20
	}
	return nfs4.ChannelAttrs4{
		Maxrequestsize:        nfs4.Count4(req),
		Maxresponsesize:       nfs4.Count4(resp),
		MaxresponsesizeCached: nfs4.Count4(min(resp, maxCachedReply)),
		Maxoperations:         maxOperations,
		Maxrequests:           nfs4.Count4(s.slots), //nolint:gosec // small
	}
}

func (s *Session) createSession(ctx context.Context) (*generation, error) {
	s.mu.RLock()
	cid, seq := s.clientID, s.csSeq
	s.mu.RUnlock()
	args := nfs4.CREATESESSION4args{
		Clientid:      cid,
		Sequence:      seq,
		Flags:         0, // no back channel, no persistence, no RDMA
		ForeChanAttrs: s.forePropose(),
		// Without CREATE_SESSION4_FLAG_CONN_BACK_CHAN the server sets up no
		// back channel, but the attributes are still checked, so they must
		// look plausible.
		BackChanAttrs: nfs4.ChannelAttrs4{
			Maxrequestsize: 4096, Maxresponsesize: 4096, MaxresponsesizeCached: 4096,
			Maxoperations: 2, Maxrequests: 1,
		},
		SecParms: []nfs4.CallbackSecParms4{{CbSecflavor: nfs4.AUTH_NONE}},
	}
	res, err := s.callRetry(ctx, new(nfs4.Compound).CreateSession(args))
	if err != nil {
		return nil, fmt.Errorf("session: CREATE_SESSION: %w", err)
	}
	ok, err := res.CreateSession(0)
	if err != nil {
		return nil, fmt.Errorf("session: CREATE_SESSION: %w", err)
	}
	s.mu.Lock()
	s.csSeq = seq + 1
	s.nextGen++
	number := s.nextGen
	s.mu.Unlock()
	fore := ok.ForeChanAttrs
	if fore.Maxrequests == 0 {
		return nil, fmt.Errorf("%w: server granted no slots", ErrProtocol)
	}
	if fore.Maxrequestsize < minRequestSize || fore.Maxresponsesize < minRequestSize {
		return nil, fmt.Errorf("%w: server granted unusable message sizes (request %d, response %d)",
			ErrProtocol, fore.Maxrequestsize, fore.Maxresponsesize)
	}
	n := int(min(uint64(fore.Maxrequests), uint64(max(s.slots, 1)))) //nolint:gosec // slots is positive
	s.log.Debug(ctx, "nfs: session created", slog.Int("slots", n), slog.Uint64("maxrequest", uint64(fore.Maxrequestsize)),
		slog.Uint64("maxresponse", uint64(fore.Maxresponsesize)), slog.Uint64("maxops", uint64(fore.Maxoperations)))
	return &generation{id: ok.Sessionid, seq: NewSequencer(n), fore: fore, number: number}, nil
}

// reclaimComplete tells the server that this client has nothing to
// reclaim. It runs on g before g is installed.
func (s *Session) reclaimComplete(ctx context.Context, g *generation) error {
	cp := new(nfs4.Compound).ReclaimComplete(false)
	res, err := s.exchange(ctx, g, cp)
	if err != nil {
		return fmt.Errorf("session: RECLAIM_COMPLETE: %w", err)
	}
	if err := res.Err(); err != nil && opStatus(err) != nfs4.NFS4ERR_COMPLETE_ALREADY {
		return fmt.Errorf("session: RECLAIM_COMPLETE: %w", err)
	}
	return nil
}

// exchange sends cp with SEQUENCE on a slot of g, once, and reports the
// full reply (SEQUENCE included). It is the setup variant of [Session.Do]: no
// recovery, no retries. SEQUENCE problems come back as an error.
func (s *Session) exchange(ctx context.Context, g *generation, cp *nfs4.Compound) (*nfs4.Result, error) {
	ctx, cancel := s.withCallTimeout(ctx)
	defer cancel()
	sl, err := g.seq.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	res, st, err := s.send(ctx, g, sl, cp, false)
	if err != nil {
		g.seq.Release(sl, Unknown)
		return nil, err
	}
	if st != nfs4.NFS4_OK {
		g.seq.Release(sl, Keep)
		return nil, &nfs4.OpError{Index: 0, Op: nfs4.OP_SEQUENCE, Status: st}
	}
	g.seq.Release(sl, Advance)
	return stripSequence(res), nil
}

// send transmits cp prefixed with SEQUENCE for slot sl. It returns the full
// reply and the status of SEQUENCE. A reply with no operations (a
// compound-level rejection) reports that status as the SEQUENCE status.
func (s *Session) send(ctx context.Context, g *generation, sl Slot, cp *nfs4.Compound, cache bool) (*nfs4.Result, nfs4.Nfsstat4, error) {
	full := cp.WithSequence(nfs4.SEQUENCE4args{
		Sessionid:     g.id,
		Sequenceid:    nfs4.Sequenceid4(sl.Seq),
		Slotid:        nfs4.Slotid4(sl.ID),
		HighestSlotid: nfs4.Slotid4(sl.Highest),
		Cachethis:     cache,
	})
	full.Minor = s.cfg.Minor
	res, err := s.cfg.Caller.Call(ctx, full)
	if err != nil {
		return nil, 0, err
	}
	if len(res.Ops) == 0 {
		if res.Status == nfs4.NFS4_OK {
			return nil, 0, fmt.Errorf("%w: empty reply with status OK", ErrProtocol)
		}
		return res, res.Status, nil
	}
	seqRes := res.Ops[0].Opsequence
	if res.Ops[0].Resop != nfs4.OP_SEQUENCE || seqRes == nil {
		return nil, 0, fmt.Errorf("%w: first result is not SEQUENCE", ErrProtocol)
	}
	if seqRes.Status != nfs4.NFS4_OK {
		return res, seqRes.Status, nil
	}
	ok := seqRes.Resok4
	if ok == nil || ok.Sessionid != g.id || uint32(ok.Sequenceid) != sl.Seq || uint32(ok.Slotid) != sl.ID {
		return nil, 0, fmt.Errorf("%w: SEQUENCE reply does not match the request", ErrProtocol)
	}
	s.touch()
	s.applyReply(g, ok)
	return res, nfs4.NFS4_OK, nil
}

// stripSequence removes the SEQUENCE result so callers see the results of
// their own operations at their own indexes.
func stripSequence(res *nfs4.Result) *nfs4.Result {
	out := *res
	out.Ops = res.Ops[1:]
	return &out
}

// revokedFlags are the SEQ4_STATUS flags that mean state is gone or must
// be reclaimed.
const revokedFlags = nfs4.SEQ4_STATUS_EXPIRED_ALL_STATE_REVOKED |
	nfs4.SEQ4_STATUS_EXPIRED_SOME_STATE_REVOKED |
	nfs4.SEQ4_STATUS_ADMIN_STATE_REVOKED |
	nfs4.SEQ4_STATUS_RECALLABLE_STATE_REVOKED |
	nfs4.SEQ4_STATUS_LEASE_MOVED |
	nfs4.SEQ4_STATUS_RESTART_RECLAIM_NEEDED

// expectedFlags are reported by every server for a session without a back
// channel.
const expectedFlags = nfs4.SEQ4_STATUS_CB_PATH_DOWN |
	nfs4.SEQ4_STATUS_CB_PATH_DOWN_SESSION |
	nfs4.SEQ4_STATUS_BACKCHANNEL_FAULT |
	nfs4.SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRING |
	nfs4.SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRED

// applyReply adopts the slot target and status flags of a SEQUENCE reply.
func (s *Session) applyReply(g *generation, ok *nfs4.SEQUENCE4resok) {
	g.seq.SetTarget(int(min(uint64(ok.TargetHighestSlotid)+1, uint64(g.seq.Size())))) //nolint:gosec // Size is positive
	flags := ok.StatusFlags
	old := s.lastFlags.Swap(flags)
	if old != flags {
		if flags == 0 {
			s.log.Debug(context.Background(), "nfs: SEQUENCE status flags cleared")
		} else {
			// The client has no back channel, so servers always report
			// the callback path as down; that is not worth a warning.
			attrs := []slog.Attr{slog.String("flags", fmt.Sprintf("%#x", flags)), slog.Any("set", flagNames(flags))}
			if flags&^expectedFlags == 0 {
				s.log.Debug(context.Background(), "nfs: SEQUENCE status flags", attrs...)
			} else {
				s.log.Warn(context.Background(), "nfs: SEQUENCE status flags", attrs...)
			}
		}
	}
	// Servers keep reporting revoked state until the client frees it, so
	// the hook fires when a flag appears, not on every reply.
	if rev := flags & revokedFlags &^ old; rev != 0 {
		if h := s.cfg.Hooks.StateRevoked; h != nil {
			h(rev)
		}
	}
}

var flagLabels = [...]string{
	"CB_PATH_DOWN", "CB_GSS_CONTEXTS_EXPIRING", "CB_GSS_CONTEXTS_EXPIRED",
	"EXPIRED_ALL_STATE_REVOKED", "EXPIRED_SOME_STATE_REVOKED", "ADMIN_STATE_REVOKED",
	"RECALLABLE_STATE_REVOKED", "LEASE_MOVED", "RESTART_RECLAIM_NEEDED",
	"CB_PATH_DOWN_SESSION", "BACKCHANNEL_FAULT", "DEVID_CHANGED", "DEVID_DELETED",
}

func flagNames(flags uint32) []string {
	var out []string
	for f := flags; f != 0; f &= f - 1 {
		i := bits.TrailingZeros32(f)
		if i < len(flagLabels) {
			out = append(out, flagLabels[i])
		} else {
			out = append(out, fmt.Sprintf("bit%d", i))
		}
	}
	return out
}

func (s *Session) generation() (*generation, error) {
	if s.closed.Load() {
		return nil, ErrClosed
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur, nil
}

// MaxRequestSize returns the largest request the server accepts, in bytes
// of RPC message.
func (s *Session) MaxRequestSize() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint32(s.cur.fore.Maxrequestsize)
}

// MaxResponseSize returns the largest reply the server sends.
func (s *Session) MaxResponseSize() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint32(s.cur.fore.Maxresponsesize)
}

// MaxOps returns the most operations the server accepts in a compound,
// SEQUENCE included.
func (s *Session) MaxOps() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return int(s.cur.fore.Maxoperations)
}

// Slots returns the size of the current slot table.
func (s *Session) Slots() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.seq.Size()
}

// SessionID returns the current session ID.
func (s *Session) SessionID() [16]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.id
}

// ClientID returns the current client ID.
func (s *Session) ClientID() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint64(s.clientID)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func jitter(d time.Duration) time.Duration { return d/2 + mrand.N(d/2+1) } //nolint:gosec // jitter only

// Do sends cp with SEQUENCE prepended and returns the reply without the
// SEQUENCE result. An empty compound is valid and renews the lease.
//
// The error covers transport failures, cancellation and [ErrClosed].
// Server failures are in the result. A SEQUENCE failure that Do cannot
// repair is returned as a result whose first operation is SEQUENCE.
func (s *Session) Do(ctx context.Context, cp *nfs4.Compound) (*nfs4.Result, error) {
	if err := cp.Err(); err != nil {
		return nil, err
	}
	recoveries, slotRetries, resumes := 0, 0, 0
	var deadline time.Time
	for {
		g, err := s.generation()
		if err != nil {
			return nil, err
		}
		res, again, err := s.attempt(ctx, g, cp, &deadline)
		switch again {
		case retryNow:
			slotRetries++
			if slotRetries > maxSlotRetries {
				if res == nil && err == nil {
					err = fmt.Errorf("%w: no usable slot after %d tries", ErrProtocol, maxSlotRetries)
				}
				return res, err
			}
			continue
		case resumed:
			resumes++
			if resumes > maxResumes {
				return nil, fmt.Errorf("%w: request kept being interrupted", ErrProtocol)
			}
			continue
		case recreate:
			recoveries++
			if recoveries > maxRecoveries {
				return res, err
			}
			if rerr := s.recover(ctx, g); rerr != nil {
				return nil, rerr
			}
			continue
		}
		return res, err
	}
}

type next int

const (
	done     next = iota // return what attempt returned
	retryNow             // try again on another slot
	resumed              // a probe settled a slot; try again without penalty
	recreate             // the session is gone: replace it, then try again
)

// attempt makes one trip through the slot table.
func (s *Session) attempt(ctx context.Context, g *generation, cp *nfs4.Compound, deadline *time.Time) (*nfs4.Result, next, error) {
	sl, err := g.seq.Acquire(ctx)
	switch {
	case errors.Is(err, ErrSequencerClosed):
		if s.closed.Load() {
			return nil, done, ErrClosed
		}
		return nil, retryNow, nil // replaced under us; pick up the new one
	case errors.Is(err, ErrNoSlots):
		return nil, recreate, err
	case err != nil:
		return nil, done, err
	}
	if sl.Uncertain {
		return s.probe(ctx, g, sl, deadline)
	}
	backoff := initialBackoff
	cache := cacheable(cp)
	replay := false
	reconnects := 0
	for {
		epoch, binds := s.connEpoch.Load(), s.bindDone.Load()
		res, st, err := s.send(ctx, g, sl, cp, cache)
		if err != nil {
			if replace, ok, rerr := s.lostConn(ctx, g, err, epoch, &reconnects); ok {
				if rerr != nil {
					g.seq.Release(sl, Unknown)
					return nil, done, rerr
				}
				if replace {
					g.seq.Release(sl, Keep)
					return nil, resumed, nil
				}
				// Repeat the request on the same slot and sequence ID: the
				// server either runs it now or answers from its reply cache.
				replay = true
				continue
			}
			g.seq.Release(sl, Unknown)
			return nil, done, err
		}
		if replay && (st == nfs4.NFS4ERR_RETRY_UNCACHED_REP || st == nfs4.NFS4ERR_SEQ_FALSE_RETRY) {
			// The server ran the original and kept no reply. The sequence ID
			// is spent; the caller sends the request again as a new one.
			g.seq.Release(sl, Advance)
			return nil, resumed, nil
		}
		switch st {
		case nfs4.NFS4_OK:
			g.seq.Release(sl, Advance)
			return stripSequence(res), done, nil
		case nfs4.NFS4ERR_DELAY:
			// The slot is untouched: wait, then repeat the same slot and
			// sequence ID.
			if deadline.IsZero() {
				*deadline = time.Now().Add(s.cfg.RetryTimeout)
			}
			wait := jitter(backoff)
			if s.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(*deadline) {
				g.seq.Release(sl, Keep)
				return res, done, nil
			}
			if err := sleep(ctx, wait); err != nil {
				g.seq.Release(sl, Keep)
				return nil, done, err
			}
			backoff = min(backoff*2, maxBackoff)
		case nfs4.NFS4ERR_SEQ_MISORDERED, nfs4.NFS4ERR_SEQ_FALSE_RETRY:
			s.log.Warn(ctx, "nfs: slot out of sync; retiring it", slog.Any("slot", sl.ID), slog.Any(logx.KeyStatus, st))
			g.seq.Release(sl, Retire)
			return res, retryNow, nil
		case nfs4.NFS4ERR_BADSLOT:
			// The server's table is smaller than ours: shrink to below
			// this slot and use another.
			s.log.Warn(ctx, "nfs: server rejected slot; shrinking table", slog.Any("slot", sl.ID))
			g.seq.Release(sl, Keep)
			if sl.ID == 0 {
				return res, recreate, nil
			}
			g.seq.SetTarget(int(sl.ID))
			return res, retryNow, nil
		case nfs4.NFS4ERR_CONN_NOT_BOUND_TO_SESSION:
			g.seq.Release(sl, Keep)
			return res, s.afterNotBound(binds), nil
		case nfs4.NFS4ERR_BADSESSION, nfs4.NFS4ERR_DEADSESSION:
			g.seq.Release(sl, Keep)
			return res, recreate, nil
		default:
			g.seq.Release(sl, Keep)
			return res, done, nil
		}
	}
}

// afterNotBound decides what to do with NFS4ERR_CONN_NOT_BOUND_TO_SESSION for
// a request sent when bindDone was binds. Right after a reconnect the new
// connection is unbound until BIND_CONN_TO_SESSION succeeds, and a request
// that runs in that window gets this status although the session is fine.
// So wait for a reconnect in progress to finish, and if a bind succeeded
// since the request was sent, send the request again. If none did, the
// server really dropped the binding or the session, and it is replaced.
func (s *Session) afterNotBound(binds uint64) next {
	s.recMu.Lock()
	s.recMu.Unlock() //nolint:staticcheck // waiting for the holder is the point
	if s.bindDone.Load() != binds {
		return retryNow
	}
	return recreate
}

// maxReconnects bounds how often one request replaces the connection.
const (
	maxReconnects = 4
	maxResumes    = 32
)

// cacheable reports whether the server may keep the reply to cp in its
// reply cache: the operations with bulk replies stay out, because a reply
// over the cached size limit fails the request.
func cacheable(cp *nfs4.Compound) bool {
	return !cp.HasOp(nfs4.OP_READ, nfs4.OP_READ_PLUS, nfs4.OP_READDIR)
}

// lostConn handles a [Caller] error. ok is false when err is not a lost
// connection, or reconnecting is not possible or has been tried too often;
// the caller then reports err. Otherwise the connection has been replaced
// (err is nil) and bound to the session, or the session itself had to be
// replaced (replaced is true), or reconnecting failed (rerr).
func (s *Session) lostConn(ctx context.Context, g *generation, err error, epoch uint64, tries *int) (replaced, ok bool, rerr error) {
	if !errors.Is(err, ErrConnLost) || s.cfg.Reconnect == nil || ctx.Err() != nil || *tries >= maxReconnects {
		return false, false, nil
	}
	*tries++
	replaced, rerr = s.reconnect(ctx, g, epoch)
	return replaced, true, rerr
}

// reconnect replaces the connection and binds it to g's session. epoch is
// the connection epoch the failed request ran in; if another goroutine
// has reconnected since, there is nothing to do. When the server no longer
// has the session, a new one is created and replaced is true.
func (s *Session) reconnect(ctx context.Context, g *generation, epoch uint64) (replaced bool, err error) {
	s.recMu.Lock()
	defer s.recMu.Unlock()
	if s.closed.Load() {
		return false, ErrClosed
	}
	s.mu.RLock()
	cur := s.cur
	s.mu.RUnlock()
	if cur != g {
		return true, nil
	}
	if s.connEpoch.Load() != epoch {
		return false, nil
	}
	s.log.Warn(ctx, "nfs: connection lost; reconnecting")
	if err := s.cfg.Reconnect(ctx); err != nil {
		return false, fmt.Errorf("session: reconnect: %w", err)
	}
	s.connEpoch.Add(1)
	res, err := s.call(ctx, new(nfs4.Compound).BindConnToSession(g.id))
	if err != nil {
		return false, fmt.Errorf("session: BIND_CONN_TO_SESSION: %w", err)
	}
	if err := res.BindConnToSession(0); err != nil {
		switch opStatus(err) {
		case nfs4.NFS4ERR_BADSESSION, nfs4.NFS4ERR_DEADSESSION, nfs4.NFS4ERR_STALE_CLIENTID, nfs4.NFS4ERR_EXPIRED:
			if err := s.recoverLocked(ctx, g); err != nil {
				return false, err
			}
			return true, nil
		}
		return false, fmt.Errorf("session: BIND_CONN_TO_SESSION: %w", err)
	}
	s.bindDone.Add(1)
	return false, nil
}

// probe settles an uncertain slot. It repeats the unanswered sequence ID
// with a SEQUENCE-only compound. If the server executed the original, it
// answers from its reply cache, with NFS4ERR_RETRY_UNCACHED_REP or with
// NFS4ERR_SEQ_FALSE_RETRY. If it never saw the original, it executes the
// probe. Either way the sequence ID is consumed and the slot is usable.
func (s *Session) probe(ctx context.Context, g *generation, sl Slot, deadline *time.Time) (*nfs4.Result, next, error) {
	backoff := initialBackoff
	reconnects := 0
	for {
		epoch, binds := s.connEpoch.Load(), s.bindDone.Load()
		res, st, err := s.send(ctx, g, sl, new(nfs4.Compound), false)
		if err != nil {
			if replace, ok, rerr := s.lostConn(ctx, g, err, epoch, &reconnects); ok && rerr == nil {
				if replace {
					g.seq.Release(sl, Keep)
					return nil, resumed, nil
				}
				continue
			}
			g.seq.Release(sl, Unknown)
			return nil, done, err
		}
		switch st {
		case nfs4.NFS4_OK, nfs4.NFS4ERR_RETRY_UNCACHED_REP, nfs4.NFS4ERR_SEQ_FALSE_RETRY:
			g.seq.Release(sl, Advance)
			return nil, resumed, nil
		case nfs4.NFS4ERR_DELAY:
			// The original is still running at the server.
			if deadline.IsZero() {
				*deadline = time.Now().Add(s.cfg.RetryTimeout)
			}
			wait := jitter(backoff)
			if s.cfg.RetryTimeout <= 0 || time.Now().Add(wait).After(*deadline) {
				g.seq.Release(sl, Unknown)
				return res, done, nil
			}
			if err := sleep(ctx, wait); err != nil {
				g.seq.Release(sl, Unknown)
				return nil, done, err
			}
			backoff = min(backoff*2, maxBackoff)
		case nfs4.NFS4ERR_CONN_NOT_BOUND_TO_SESSION:
			g.seq.Release(sl, Keep)
			return res, s.afterNotBound(binds), nil
		case nfs4.NFS4ERR_BADSESSION, nfs4.NFS4ERR_DEADSESSION:
			g.seq.Release(sl, Keep)
			return res, recreate, nil
		default:
			g.seq.Release(sl, Retire)
			return res, retryNow, nil
		}
	}
}

// recover replaces the session g, which the server lost. Concurrent
// callers share one recovery: whoever comes second finds a newer session
// and returns at once.
func (s *Session) recover(ctx context.Context, failed *generation) error {
	s.recMu.Lock()
	defer s.recMu.Unlock()
	return s.recoverLocked(ctx, failed)
}

// recoverLocked is Session.recover with recMu held.
func (s *Session) recoverLocked(ctx context.Context, failed *generation) error {
	if s.closed.Load() {
		return ErrClosed
	}
	s.mu.RLock()
	cur := s.cur
	s.mu.RUnlock()
	if cur != failed {
		return nil
	}
	s.log.Warn(ctx, "nfs: session lost; creating a new one", slog.String("session", fmt.Sprintf("%x", failed.id)))
	rctx, cancel := s.withCallTimeout(ctx)
	defer cancel()
	if err := s.establish(rctx, false); err != nil {
		s.log.Warn(ctx, "nfs: session recovery failed", slog.Any(logx.KeyErr, err))
		if h := s.cfg.Hooks.RecoveryFailed; h != nil {
			h(err)
		}
		return fmt.Errorf("session: recovery: %w", err)
	}
	if h := s.cfg.Hooks.SessionReplaced; h != nil {
		h()
	}
	return nil
}

// SetLease starts lease renewal for a server lease of d. Later calls have
// no effect. Without a call, the session never renews on its own.
func (s *Session) SetLease(d time.Duration) {
	if d <= 0 {
		return
	}
	s.renewOnce.Do(func() {
		s.renewDone = make(chan struct{})
		go s.renewLoop(max(d/renewFraction, minRenewInterval))
	})
}

func (s *Session) renewLoop(interval time.Duration) {
	defer close(s.renewDone)
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-timer.C:
		}
		idle := time.Since(time.Unix(0, s.lastUse.Load()))
		if idle < interval {
			timer.Reset(interval - idle)
			continue
		}
		ctx, cancel := s.withCallTimeout(s.stopCtx)
		_, err := s.Do(ctx, new(nfs4.Compound))
		cancel()
		if err != nil && !errors.Is(err, ErrClosed) && s.stopCtx.Err() == nil {
			s.log.Warn(ctx, "nfs: lease renewal failed", slog.Any(logx.KeyErr, err))
		}
		timer.Reset(interval)
	}
}

// Close stops lease renewal and ends the session and client ID on the
// server. Both are best effort within ctx and the call timeout; the error
// reports what failed. Close is safe to call more than once.
func (s *Session) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.stopFn()
		s.mu.RLock()
		g, cid := s.cur, s.clientID
		s.mu.RUnlock()
		g.seq.Close()
		s.renewOnce.Do(func() {}) // no renewal can start from now on
		if s.renewDone != nil {
			<-s.renewDone
		}
		var errs []error
		if res, err := s.call(ctx, new(nfs4.Compound).DestroySession(g.id)); err != nil {
			errs = append(errs, fmt.Errorf("session: DESTROY_SESSION: %w", err))
		} else if err := res.StatusOnly(0, nfs4.OP_DESTROY_SESSION); err != nil {
			errs = append(errs, fmt.Errorf("session: DESTROY_SESSION: %w", err))
		}
		if res, err := s.call(ctx, new(nfs4.Compound).DestroyClientID(cid)); err != nil {
			errs = append(errs, fmt.Errorf("session: DESTROY_CLIENTID: %w", err))
		} else if err := res.StatusOnly(0, nfs4.OP_DESTROY_CLIENTID); err != nil {
			errs = append(errs, fmt.Errorf("session: DESTROY_CLIENTID: %w", err))
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}
