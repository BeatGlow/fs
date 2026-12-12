package nfstest

import (
	"maps"
	"sync"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// Faults injects failures into a [Server]. All methods are safe for
// concurrent use, and every knob can be changed while the server runs. The
// zero value injects nothing.
//
// Faults are consumed in the order the server meets them: connection-level
// faults when a reply is written, compound-level faults before the compound
// is executed.
type Faults struct {
	mu sync.Mutex

	delayCompounds int // remaining compounds to answer with NFS4ERR_DELAY
	delayOps       map[nfs4.NfsOpnum4]int
	failOps        map[nfs4.NfsOpnum4]opFail
	graceUntil     time.Time
	dropAfter      int // replies left before the connection is dropped; <0 means off
	dropArmed      bool
	replyDelay     time.Duration
	truncate       int // replies left to truncate
	oversize       int // replies left to send oversized
	wrongXID       int
	badSession     int
	staleClientID  int
	expired        int
	minorMismatch  map[uint32]int
	renameEntries  map[string]string
	failProcs      map[string]procFail
	dropProcs      map[string]int
	stallProcs     map[string]int
	failMount      procFail
	clock          func() time.Time // set by NewServer
}

// procFail is a status to answer the next n calls of a procedure with.
type procFail struct {
	status int32
	n      int
}

// opFail is a status to answer the next n executions of an operation with.
type opFail struct {
	status nfs4.Nfsstat4
	n      int
}

func (f *Faults) now() time.Time {
	if f.clock != nil {
		return f.clock()
	}
	return time.Now()
}

// DelayCompounds makes the next n COMPOUND calls fail with NFS4ERR_DELAY.
// Each reply has the failing status and no results.
func (f *Faults) DelayCompounds(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delayCompounds = n
}

// DelayOp makes the next n executions of op fail with NFS4ERR_DELAY. The
// compound stops at the failing operation as usual.
func (f *Faults) DelayOp(op nfs4.NfsOpnum4, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.delayOps == nil {
		f.delayOps = make(map[nfs4.NfsOpnum4]int)
	}
	f.delayOps[op] = n
}

// FailOp makes the next n executions of op fail with status. The compound
// stops at the failing operation as usual. It plays a server that refuses
// one step, such as NFS4ERR_PERM on a LOOKUP into the export. A zero n
// clears it.
func (f *Faults) FailOp(op nfs4.NfsOpnum4, status nfs4.Nfsstat4, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOps == nil {
		f.failOps = make(map[nfs4.NfsOpnum4]opFail)
	}
	f.failOps[op] = opFail{status: status, n: n}
}

// Grace puts the server into its grace period for d, counted from now on the
// server's clock. While it lasts, SETCLIENTID_CONFIRM, EXCHANGE_ID,
// CREATE_SESSION, OPEN and READ with a real stateid fail with NFS4ERR_GRACE;
// RENEW, SEQUENCE, RECLAIM_COMPLETE and read-only filehandle operations keep
// working. A zero d ends the grace period.
func (f *Faults) Grace(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if d <= 0 {
		f.graceUntil = time.Time{}
		return
	}
	f.graceUntil = f.now().Add(d)
}

// DropAfter makes the server close the connection after it has written n more
// replies on any connection, counted across connections. The nth reply is
// delivered; the connection is closed right after it. n of 0 closes the
// connection without answering the next call. A negative n disarms the knob.
func (f *Faults) DropAfter(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropAfter = n
	f.dropArmed = n >= 0
}

// DelayReplies makes the server wait d before writing each reply. A zero d
// turns the delay off.
func (f *Faults) DelayReplies(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replyDelay = d
}

// TruncateReplies makes the next n replies end in the middle of the record:
// the fragment header promises the full length, half of the payload follows,
// and the connection is closed.
func (f *Faults) TruncateReplies(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.truncate = n
}

// OversizeReplies makes the next n replies claim a fragment of 1 GiB. The
// server sends the header and a little payload, then closes the connection.
func (f *Faults) OversizeReplies(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.oversize = n
}

// WrongXID makes the next n replies carry an XID that differs from the
// call's (the call's XID plus one).
func (f *Faults) WrongXID(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wrongXID = n
}

// BadSessionOnce makes the next 4.1+ compound that starts with SEQUENCE fail
// with NFS4ERR_BADSESSION, once. The session itself stays intact.
func (f *Faults) BadSessionOnce() { f.setCount(&f.badSession, 1) }

// StaleClientIDOnce makes the next operation that names a client ID
// (RENEW, SETCLIENTID_CONFIRM, OPEN with a client ID, CREATE_SESSION,
// DESTROY_CLIENTID) fail with NFS4ERR_STALE_CLIENTID, once.
func (f *Faults) StaleClientIDOnce() { f.setCount(&f.staleClientID, 1) }

// ExpiredOnce makes the next RENEW, OPEN or READ with a real stateid fail
// with NFS4ERR_EXPIRED, once.
func (f *Faults) ExpiredOnce() { f.setCount(&f.expired, 1) }

// RejectMinor makes the next n compounds that use minor version v fail with
// NFS4ERR_MINOR_VERS_MISMATCH even though the server supports v.
func (f *Faults) RejectMinor(v uint32, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.minorMismatch == nil {
		f.minorMismatch = make(map[uint32]int)
	}
	f.minorMismatch[v] = n
}

// The faults below act on NFSv3, MOUNT and portmapper procedures. A procedure
// is named by its program and its name without the NFSPROC3_, MOUNTPROC3_ or
// PMAPPROC_ prefix: "v3:READ", "v3:READDIRPLUS", "mount:MNT", "pmap:GETPORT".
// A name that matches no procedure never triggers. The counts in
// [Stats.Calls] use the same names.

// FailProc makes the next n calls of the NFSv3 procedure proc (for example
// "v3:LOOKUP") answer with status instead of running. The reply has the
// failing status and no attributes. NULL has no failure result and ignores
// the fault. A zero n clears it.
func (f *Faults) FailProc(proc string, status nfs3.Nfsstat3, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failProcs == nil {
		f.failProcs = make(map[string]procFail)
	}
	f.failProcs[proc] = procFail{status: int32(status), n: n}
}

// JukeboxProc makes the next n calls of the NFSv3 procedure proc answer
// NFS3ERR_JUKEBOX, the status that asks the client to retry later.
func (f *Faults) JukeboxProc(proc string, n int) { f.FailProc(proc, nfs3.NFS3ERR_JUKEBOX, n) }

// FailMount makes the next n MNT calls answer with status instead of the
// root handle.
func (f *Faults) FailMount(status nfs3.Mountstat3, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failMount = procFail{status: int32(status), n: n}
}

// DropProc makes the server close the connection, without answering, on
// each of the next n calls of proc, for example "v3:READ" or "pmap:GETPORT".
func (f *Faults) DropProc(proc string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dropProcs == nil {
		f.dropProcs = make(map[string]int)
	}
	f.dropProcs[proc] = n
}

// StallProc makes the next n calls of proc never get an answer: the server
// keeps the connection open and stops serving it until the server closes.
// It plays a server that hangs, for call timeouts.
func (f *Faults) StallProc(proc string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stallProcs == nil {
		f.stallProcs = make(map[string]int)
	}
	f.stallProcs[proc] = n
}

func (f *Faults) takeFailProc(proc string) (nfs3.Nfsstat3, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pf := f.failProcs[proc]
	if pf.n <= 0 {
		return 0, false
	}
	pf.n--
	f.failProcs[proc] = pf
	return nfs3.Nfsstat3(pf.status), true
}

func (f *Faults) takeFailMount() (nfs3.Mountstat3, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failMount.n <= 0 {
		return 0, false
	}
	f.failMount.n--
	return nfs3.Mountstat3(f.failMount.status), true
}

func (f *Faults) takeDropProc(proc string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dropProcs[proc] > 0 {
		f.dropProcs[proc]--
		return true
	}
	return false
}

func (f *Faults) takeStallProc(proc string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stallProcs[proc] > 0 {
		f.stallProcs[proc]--
		return true
	}
	return false
}

// RenameDirEntries makes READDIR (and, for NFSv3, READDIRPLUS) report the entry named k as v, for every
// pair in names, until it is called again. The name need not be valid: it
// lets a test play a server that sends empty names, names with a slash or
// NUL, "." and "..", or the same name twice. Cookies are unchanged.
func (f *Faults) RenameDirEntries(names map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renameEntries = maps.Clone(names)
}

// dirEntryName returns the name READDIR reports for the entry called name.
func (f *Faults) dirEntryName(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.renameEntries[name]; ok {
		return v
	}
	return name
}

func (f *Faults) setCount(p *int, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*p = n
}

// take decrements *p if it is positive and reports whether it was.
func (f *Faults) take(p *int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if *p > 0 {
		*p--
		return true
	}
	return false
}

func (f *Faults) takeDelayCompound() bool { return f.take(&f.delayCompounds) }
func (f *Faults) takeBadSession() bool    { return f.take(&f.badSession) }
func (f *Faults) takeStaleClientID() bool { return f.take(&f.staleClientID) }
func (f *Faults) takeExpired() bool       { return f.take(&f.expired) }
func (f *Faults) takeTruncate() bool      { return f.take(&f.truncate) }
func (f *Faults) takeOversize() bool      { return f.take(&f.oversize) }
func (f *Faults) takeWrongXID() bool      { return f.take(&f.wrongXID) }

func (f *Faults) takeDelayOp(op nfs4.NfsOpnum4) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.delayOps[op] > 0 {
		f.delayOps[op]--
		return true
	}
	return false
}

func (f *Faults) takeFailOp(op nfs4.NfsOpnum4) (nfs4.Nfsstat4, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	of := f.failOps[op]
	if of.n <= 0 {
		return 0, false
	}
	of.n--
	f.failOps[op] = of
	return of.status, true
}

func (f *Faults) takeMinorMismatch(v uint32) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.minorMismatch[v] > 0 {
		f.minorMismatch[v]--
		return true
	}
	return false
}

func (f *Faults) inGrace(now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return now.Before(f.graceUntil)
}

func (f *Faults) replyDelayValue() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.replyDelay
}

// afterReply reports whether the connection must be closed after a reply was
// written. It counts the reply against the [Faults.DropAfter] budget.
func (f *Faults) afterReply() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.dropArmed {
		return false
	}
	f.dropAfter--
	if f.dropAfter <= 0 {
		f.dropArmed = false
		return true
	}
	return false
}

// beforeReply reports whether the connection must be closed before the
// reply is written ([Faults.DropAfter](0)).
func (f *Faults) beforeReply() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dropArmed && f.dropAfter == 0 {
		f.dropArmed = false
		return true
	}
	return false
}
