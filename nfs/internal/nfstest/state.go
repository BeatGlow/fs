package nfstest

import (
	"encoding/binary"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// state is everything the server remembers about clients. Server.mu guards it.
type state struct {
	boot        uint32
	counter     uint64
	compounds   int
	nullCalls   int
	connections int
	opCount     map[nfs4.NfsOpnum4]int
	calls       map[string]int // per v3, mount and portmapper procedure

	clients  map[uint64]*client
	sessions map[nfs4.Sessionid4]*session
	opens    map[[nfs4.NFS4_OTHER_SIZE]byte]*openState

	// expired remembers the stateids of clients whose lease lapsed, so the
	// server can answer NFS4ERR_EXPIRED rather than NFS4ERR_BAD_STATEID.
	expired map[[nfs4.NFS4_OTHER_SIZE]byte]struct{}
}

func newState(seed int64) state {
	return state{
		boot:     uint32(seed) | 1, //nolint:gosec // truncation is intended: any 32 bits do
		opCount:  make(map[nfs4.NfsOpnum4]int),
		calls:    make(map[string]int),
		clients:  make(map[uint64]*client),
		sessions: make(map[nfs4.Sessionid4]*session),
		opens:    make(map[[nfs4.NFS4_OTHER_SIZE]byte]*openState),
		expired:  make(map[[nfs4.NFS4_OTHER_SIZE]byte]struct{}),
	}
}

// next returns a fresh nonzero counter value.
func (st *state) next() uint64 {
	st.counter++
	return st.counter
}

func (st *state) newVerifier() (v nfs4.Verifier4) {
	binary.BigEndian.PutUint32(v[:4], st.boot)
	binary.BigEndian.PutUint32(v[4:], uint32(st.next())) //nolint:gosec // counter stays small
	return v
}

func (st *state) newClientID() uint64 { return uint64(st.boot)<<32 | st.next()&0xffffffff }

// client is a client record: a SETCLIENTID/SETCLIENTID_CONFIRM client for
// NFSv4.0, an EXCHANGE_ID/CREATE_SESSION client for 4.1 and later.
type client struct {
	id        uint64
	v40       bool // created by SETCLIENTID
	owner     string
	verifier  nfs4.Verifier4
	confirmed bool
	lapsed    bool
	created   time.Time
	lastRenew time.Time

	// NFSv4.0
	confirmVerf    nfs4.Verifier4 // setclientid_confirm
	pendingConfirm *nfs4.Verifier4
	owners         map[string]*openOwner

	// NFSv4.1+
	csSeq           uint32 // next expected CREATE_SESSION sequence id
	csReply         *nfs4.CREATESESSION4resok
	sessions        map[nfs4.Sessionid4]*session
	reclaimComplete bool
}

func (c *client) deadline(lease time.Duration) time.Time { return c.lastRenew.Add(lease) }

// openOwner tracks the seqid sequence of one NFSv4.0 open-owner (RFC 7530
// section 9.1.7).
type openOwner struct {
	seqid     uint32
	confirmed bool
	last      *nfs4.NfsResop4 // reply to the request that set seqid, for replays
	lastOp    nfs4.NfsOpnum4
	lastOther [nfs4.NFS4_OTHER_SIZE]byte // stateid of the last OPEN_CONFIRM or CLOSE
}

// openState is one open of a regular file by one owner.
type openState struct {
	other     [nfs4.NFS4_OTHER_SIZE]byte
	seqid     uint32
	client    *client
	ownerKey  string
	node      *node
	access    uint32
	deny      uint32
	confirmed bool
}

// session is an NFSv4.1+ session.
type session struct {
	id     nfs4.Sessionid4
	client *client
	fore   nfs4.ChannelAttrs4
	slots  []slot
}

// slot is one entry of a session's slot table.
type slot struct {
	seqid  uint32
	reply  []byte   // cached COMPOUND result, nil if not cached
	digest [32]byte // of the request that produced it
	used   bool
}

func (s *Server) leaseSeconds() uint32 { return uint32(s.opts.LeaseTime / time.Second) } //nolint:gosec // small

// reap lapses clients whose lease ran out. Callers hold s.mu.
func (s *Server) reap(now time.Time) {
	for id, c := range s.st.clients {
		if c.lapsed || now.Before(c.deadline(s.opts.LeaseTime)) {
			continue
		}
		if !c.confirmed {
			delete(s.st.clients, id)
			continue
		}
		s.lapse(c)
	}
}

// lapse drops a confirmed client's state but remembers it, so clients that
// come back learn NFS4ERR_EXPIRED rather than a generic error.
func (s *Server) lapse(c *client) {
	c.lapsed = true
	s.dropState(c)
}

// dropState forgets the opens and sessions of c and remembers its stateids as expired.
func (s *Server) dropState(c *client) {
	for k, o := range s.st.opens {
		if o.client == c {
			delete(s.st.opens, k)
			s.st.expired[k] = struct{}{}
		}
	}
	for id := range c.sessions {
		delete(s.st.sessions, id)
	}
	c.sessions = nil
}

// purge removes a client record entirely, as when a new incarnation of the
// same client is confirmed.
func (s *Server) purge(c *client) {
	s.dropState(c)
	delete(s.st.clients, c.id)
}

// findOwner returns the confirmed and unconfirmed records for an owner string.
func (s *Server) findOwner(owner string, v40 bool) (conf, unconf *client) {
	for _, c := range s.st.clients {
		if c.owner != owner || c.v40 != v40 || c.lapsed {
			continue
		}
		if c.confirmed {
			conf = c
		} else {
			unconf = c
		}
	}
	return conf, unconf
}

// clientByID returns the live client record for id, or a status: STALE_CLIENTID
// for an unknown or unconfirmed ID and EXPIRED for a lapsed one.
func (s *Server) clientByID(id uint64) (*client, nfs4.Nfsstat4) {
	c, ok := s.st.clients[id]
	switch {
	case !ok:
		return nil, nfs4.NFS4ERR_STALE_CLIENTID
	case c.lapsed:
		return nil, nfs4.NFS4ERR_EXPIRED
	}
	return c, nfs4.NFS4_OK
}

// stateidOther builds the "other" field of a new stateid.
func (st *state) stateidOther() (o [nfs4.NFS4_OTHER_SIZE]byte) {
	binary.BigEndian.PutUint32(o[:4], st.boot)
	binary.BigEndian.PutUint64(o[4:], st.next())
	return o
}

func isAnonymous(sid nfs4.Stateid4) bool {
	return sid.Seqid == 0 && sid.Other == [nfs4.NFS4_OTHER_SIZE]byte{}
}

func isBypass(sid nfs4.Stateid4) bool {
	if sid.Seqid != 0xffffffff {
		return false
	}
	for _, b := range sid.Other {
		if b != 0xff {
			return false
		}
	}
	return true
}

// lookupOpen validates a real stateid against the open state table. For
// NFSv4.0 an older seqid is NFS4ERR_OLD_STATEID; later minor versions accept
// any seqid up to the current one, and seqid 0 always means the current one.
func (s *Server) lookupOpen(minor uint32, sid nfs4.Stateid4) (*openState, nfs4.Nfsstat4) {
	if boot := binary.BigEndian.Uint32(sid.Other[:4]); boot != s.st.boot {
		return nil, nfs4.NFS4ERR_STALE_STATEID
	}
	o, ok := s.st.opens[sid.Other]
	if !ok {
		if _, gone := s.st.expired[sid.Other]; gone {
			return nil, nfs4.NFS4ERR_EXPIRED
		}
		return nil, nfs4.NFS4ERR_BAD_STATEID
	}
	if o.client.lapsed {
		return nil, nfs4.NFS4ERR_EXPIRED
	}
	if sid.Seqid != 0 {
		switch {
		case sid.Seqid > o.seqid:
			return nil, nfs4.NFS4ERR_BAD_STATEID
		case sid.Seqid < o.seqid && minor == 0:
			return nil, nfs4.NFS4ERR_OLD_STATEID
		}
	}
	return o, nfs4.NFS4_OK
}
