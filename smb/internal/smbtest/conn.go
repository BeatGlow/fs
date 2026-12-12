package smbtest

import (
	"io"
	"io/fs"
	"net"
	"sync"
	"time"
)

// maxSmallRequest is the request size limit of 3.3.5.2: 68 KiB for any
// request on a connection without multi-credit support, and for most
// commands on one with it.
const maxSmallRequest = 68 * 1024

// conn is the state of one client connection ([MS-SMB2] 3.3.1.7). mu
// guards every field below it and every write to nc: the connection's
// goroutine holds it while it processes a frame and sends the response, and
// the goroutines that complete pending requests hold it while they process
// and answer theirs.
type conn struct {
	s     *Server
	nc    net.Conn
	index int

	// done is closed when the connection has ended, to stop the goroutines
	// waiting on its pending requests.
	done chan struct{}

	mu sync.Mutex

	negotiated  bool
	dialect     uint16
	multiCredit bool // Connection.SupportsMultiCredit
	win         window
	neg         negotiateResult // what NEGOTIATE settled, for signing and validation
	preauth     [64]byte        // Connection.PreauthIntegrityHashValue (3.1.1)

	// cipher is the cipher that encrypts messages on this connection, or 0
	// if it cannot encrypt: Connection.CipherId on 3.1.1 and AES-128-CCM
	// on 3.0 and 3.0.2 when both sides announced SMB2_GLOBAL_CAP_ENCRYPTION.
	cipher uint16

	sessions map[uint64]*session

	// pending is Connection.AsyncCommandList (3.3.1.7): the requests that
	// got an interim response and await their final one, by AsyncId.
	pending   map[uint64]*pendingReq
	nextAsync uint64 // the last AsyncId handed out
	ended     bool   // the connection is over; pending requests are dropped
}

// window is Connection.CommandSequenceWindow (3.3.1.1): every ID below lo
// has been used, IDs in [lo, hi) are granted and used holds the ones among
// them that have been used out of order.
type window struct {
	lo, hi uint64
	used   map[uint64]bool
}

// take removes the n IDs starting at id from the window. It returns false if
// any of them is outside the window or already used.
func (w *window) take(id, n uint64) bool {
	if id < w.lo || id >= w.hi || n > w.hi-id {
		return false
	}
	for i := id; i < id+n; i++ {
		if w.used[i] {
			return false
		}
	}
	for i := id; i < id+n; i++ {
		w.used[i] = true
	}
	for w.used[w.lo] {
		delete(w.used, w.lo)
		w.lo++
	}
	return true
}

// grant extends the window by up to n IDs, keeping the number of IDs the
// client holds at or below limit and above zero, and returns the number
// granted.
func (w *window) grant(n, limit uint16) uint16 {
	held := w.hi - w.lo - uint64(len(w.used))
	g, lim := uint64(n), uint64(limit)
	if held+g > lim {
		g = lim - min(held, lim)
	}
	if held+g == 0 {
		g = 1 // 3.3.1.2: the client's credits never drop to zero
	}
	if w.hi+g < w.hi {
		g = 0 // the 64-bit sequence would wrap; the next request disconnects
	}
	w.hi += g
	return uint16(g) //nolint:gosec // g <= max(n, 1)
}

// session is a Session ([MS-SMB2] 3.3.1.8), local to its connection.
type session struct {
	id        uint64
	valid     bool // Session.State is Valid
	anonymous bool
	guest     bool
	user      string // the Options.Users key of a user session
	stage     int    // authInit, authNTLMNegotiate or authNTLMAuth

	// signer signs and verifies messages; nil for anonymous, guest and
	// unauthenticated sessions.
	signer          *signer
	signingRequired bool     // Session.SigningRequired
	preauth         [64]byte // Session.PreauthIntegrityHashValue (3.1.1)

	// sealer holds Session.EncryptionKey and Session.DecryptionKey; nil
	// for anonymous, guest and unauthenticated sessions and for
	// connections without a cipher.
	sealer      *sealer
	encryptData bool // Session.EncryptData

	ntlm      ntlmExchange
	mechList  []byte // the client's DER MechTypeList
	ntlmFirst bool   // NTLM was the client's first mechanism

	trees    map[uint32]*tree
	nextTree uint32
	opens    map[uint64]*open // by FileId.Volatile
}

// tree is a TreeConnect (3.3.1.9).
type tree struct {
	id     uint32
	server string // host part of the path the client sent
	share  string // share name as configured in Options.Shares
	fsys   fs.FS

	encrypt bool // Share.EncryptData, from Options.EncryptShares
	ipc     bool // the tree connect is to IPC$; fsys is nil
}

// reqCtx is one request being processed.
type reqCtx struct {
	msg  []byte
	h    header
	body []byte

	related   bool
	chain     *chain
	encrypted bool // Request.IsEncrypted

	// sessionID and treeID are the IDs the request uses: its own, or the
	// previous operation's in a related chain.
	sessionID uint64
	treeID    uint32

	// usedFile records the FileId the request used or created, for the
	// next operation of a related chain.
	usedFile  [16]byte
	fileValid bool

	// asyncID is Request.AsyncId: non-zero once the request has had an
	// interim response, so that its final response is an async one.
	asyncID uint64

	// alone is set when the request is the only one of its frame.
	alone bool
}

// result is the outcome of one request. A nil body makes an ERROR response
// (2.2.2) carrying errData.
type result struct {
	status  uint32
	body    []byte
	errData []byte
	errCtx  bool // 3.1.1 only: send errData in one error context even if empty
	hangup  bool // close the connection without a reply

	sign    *signer  // sign the response with this signer even if the request was not signed
	preauth *session // hash the response into this session's preauthentication hash

	// notify is set by an accepted CHANGE_NOTIFY request: the open it
	// watches. The request goes async instead of getting a response.
	notify *open
}

func fail(status uint32) result { return result{status: status} }

func ok(body []byte) result { return result{body: body} }

// chain carries the identifiers of a related compound chain
// (3.3.5.2.7.2) from one operation to the next.
type chain struct {
	sessionID uint64
	treeID    uint32
	idsOK     bool // the previous operation did not fail to create a SessionId or TreeId

	fileID     [16]byte
	hasFile    bool // the previous operation contained or generated a FileId
	prevFailed bool
	prevStatus uint32

	abort uint32 // non-zero: fail this and every later operation with it
}

// serve answers requests on the connection until it fails or is closed.
func (c *conn) serve() {
	var hdr [transportHeaderSize]byte
	for frame := 0; ; frame++ {
		if _, err := io.ReadFull(c.nc, hdr[:]); err != nil {
			return
		}
		// 2.1: Zero, then a 3-byte big-endian length.
		if hdr[0] != 0 {
			return
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		if n > maxFrame {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c.nc, msg); err != nil {
			return
		}
		if !c.serveFrame(msg, frame) {
			return
		}
	}
}

// serveFrame processes one frame and sends its response, holding c.mu. It
// returns false if the connection must be closed.
func (c *conn) serveFrame(msg []byte, frame int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	var resp []byte
	var enc *session
	var keep bool
	switch {
	case c.negotiated && isTransform(msg):
		// 3.3.5.2.1.1: decrypt, then process the message inside.
		plain, tsess, ok := c.openTransform(msg)
		if !ok {
			return false
		}
		resp, enc, keep = c.handleFrame(plain, frame, tsess)
	case c.negotiated:
		resp, enc, keep = c.handleFrame(msg, frame, nil)
	default:
		resp, keep = c.handleNegotiate(msg, frame)
	}
	if !keep {
		return false
	}
	if resp == nil {
		return true // only CANCEL requests, which get no response
	}
	return c.s.send(c.nc, resp, enc) == nil
}

// handleNegotiate processes a frame on a connection that has not negotiated
// yet. Only a NEGOTIATE request is answered (3.3.5.2.2); its MessageId is not
// checked against the sequence window, so that tests can resend one after a
// failure. A successful NEGOTIATE starts the window right after its
// MessageId.
func (c *conn) handleNegotiate(msg []byte, frame int) ([]byte, bool) {
	h, valid := parseHeader(msg)
	if !valid {
		return nil, false
	}
	req := c.s.record(c.index, frame, h, msg, false, false, false)
	if h.command != CommandNegotiate {
		return nil, false // 3.3.5.2.2: disconnect without a reply
	}
	o := &c.s.opts
	status := o.Status
	if st := c.s.failHook(req); st != 0 {
		status = st
	}
	if status != 0 {
		return errorResponse(msg, h, status, o.Credits), true
	}
	r := o.negotiate(msg, time.Now())
	if r.status != 0 {
		return errorResponse(msg, h, r.status, o.Credits), true
	}
	c.negotiated = true
	c.dialect = r.dialect
	c.neg = r
	c.multiCredit = r.dialect != Dialect202 && r.caps&CapLargeMTU != 0
	switch {
	case r.dialect == Dialect311:
		c.cipher = r.contexts.cipher
	case r.caps&CapEncryption != 0:
		c.cipher = CipherAES128CCM // 3.0 and 3.0.2 (3.1.4.3)
	}
	c.win = window{lo: h.messageID + 1, hi: h.messageID + 1, used: map[uint64]bool{}}
	resp := responseHeader(msg, h, 0, c.win.grant(o.Credits, o.MaxCredits))
	clear(resp[36:48]) // 2.2.1: TreeId and SessionId are 0
	resp = append(resp, r.body...)
	if r.dialect == Dialect311 {
		// 3.3.5.4: the hash starts from zero and takes in the request and
		// the response.
		c.preauth = preauthHash(preauthHash([64]byte{}, msg), resp)
	}
	return resp, true
}

// splitChain splits a frame into the requests of a compound chain
// (3.3.5.2.7). ok is false if a header is invalid or a NextCommand does not
// point at an 8-byte aligned offset inside the frame.
func splitChain(msg []byte) (parts [][]byte, headers []header, ok bool) {
	off := 0
	for {
		h, valid := parseHeader(msg[off:])
		if !valid {
			return nil, nil, false
		}
		next := int(h.nextCommand)
		if next == 0 {
			parts = append(parts, msg[off:])
			headers = append(headers, h)
			return parts, headers, true
		}
		if next < headerSize || next%8 != 0 || next > len(msg)-off {
			return nil, nil, false
		}
		parts = append(parts, msg[off:off+next])
		headers = append(headers, h)
		off += next
	}
}

// handleFrame processes every request of a frame on a negotiated
// connection and returns the (possibly compounded) response. tsess is the
// transform session if the frame arrived encrypted, and enc is the session
// whose keys must encrypt the response, or nil to send it in the clear.
// keep is false if the connection must be closed without a reply.
func (c *conn) handleFrame(msg []byte, frame int, tsess *session) (resp []byte, enc *session, keep bool) {
	parts, headers, valid := splitChain(msg)
	if !valid {
		return nil, nil, false
	}
	if tsess != nil && !checkTransformChain(headers, tsess.id) {
		return nil, nil, false // 3.3.5.2.1.1
	}
	related, mixed := false, false
	for i, h := range headers {
		r := h.flags&flagRelated != 0
		switch {
		case i == 0 && r:
			mixed = true // 3.3.5.2.7.2 <269>: fail the whole chain
		case i == 1:
			related = r
		case i > 1 && r != related:
			mixed = true // 3.3.5.2.7: the two styles must not be mixed
		}
	}

	ch := &chain{idsOK: true}
	type part struct {
		msg     []byte
		signer  *signer
		preauth *session
	}
	var out []part
	for i, p := range parts {
		h := headers[i]
		isRelated := i > 0 && related && !mixed
		sid := h.sessionID
		if isRelated {
			sid = ch.sessionID
		}
		// 3.3.5.2.4: an encrypted request is not checked for a signature.
		var sigOK bool
		var sigStatus uint32
		var verified *signer
		if tsess == nil {
			sigOK, sigStatus, verified = c.checkSignature(p, h, sid)
		}
		tid := h.treeID
		if isRelated {
			tid = ch.treeID
		}
		req := c.s.record(c.index, frame, h, p, sigOK, tsess != nil, c.isIPC(sid, tid))
		if h.command == CommandNegotiate || h.command > CommandOplockBreak {
			return nil, nil, false // 3.3.5.4 and 3.3.5.2.6
		}
		if h.command == CommandCancel {
			// 3.3.5.16: no response, no sequence number.
			if !c.cancel(h, sid, sigStatus, tsess != nil) {
				return nil, nil, false
			}
			continue
		}
		if len(p) > maxSmallRequest && (!c.multiCredit || !largeCommand(h.command)) {
			return nil, nil, false // 3.3.5.2
		}
		n := uint64(1)
		if c.multiCredit && h.creditCharge > 0 {
			n = uint64(h.creditCharge)
		}
		if !c.win.take(h.messageID, n) {
			return nil, nil, false // 3.3.5.2.3
		}

		ctx := &reqCtx{msg: p, h: h, body: p[headerSize:], chain: ch, sessionID: h.sessionID, treeID: h.treeID}
		ctx.related, ctx.encrypted, ctx.alone = isRelated, tsess != nil, len(parts) == 1
		if ctx.related {
			ctx.sessionID, ctx.treeID = ch.sessionID, ch.treeID
		}
		var res result
		injected := c.s.failHook(req)
		switch {
		case mixed:
			res = fail(StatusInvalidParameter)
		case sigStatus != 0:
			res = fail(sigStatus)
		case injected != 0:
			res = fail(injected)
		case ctx.related && ch.abort != 0:
			res = fail(ch.abort)
		case ctx.related && !ch.idsOK && h.command != CommandEcho:
			ch.abort = StatusInvalidParameter
			res = fail(ch.abort)
		case len(parts) == 1 && pendable(h.command):
			if d := c.s.pendHook(req); d != 0 {
				// 3.3.4.2: answer with an interim response now and with
				// the final one later.
				interim, ienc := c.pend(ctx, d, verified, tsess)
				return interim, ienc, true
			}
			res = c.dispatch(ctx)
		default:
			res = c.dispatch(ctx)
		}
		if res.notify != nil {
			// 3.3.5.19: nothing to report yet; answer with an interim
			// response and wait for a change.
			interim, ienc := c.pend(ctx, -1, verified, tsess)
			c.s.addNotify(&notifyWait{c: c, asyncID: ctx.asyncID, o: res.notify})
			return interim, ienc, true
		}
		if res.hangup {
			return nil, nil, false
		}
		// 3.3.4.1.1: a response is signed when its request was, with the
		// key that verified it; 3.3.5.5.3 step 12 adds the final
		// SESSION_SETUP response of a user session.
		sgn := verified
		if res.sign != nil {
			sgn = res.sign
		}
		out = append(out, part{msg: c.encode(ctx, res), signer: sgn, preauth: res.preauth})
		// 3.3.4.1.4: the whole frame is encrypted if any response in it
		// must be, with the first such response's session.
		if enc == nil {
			enc = c.encryptionFor(h.command, ctx.sessionID, ctx.treeID, tsess)
		}

		ch.sessionID, ch.treeID = ctx.sessionID, ctx.treeID
		failed := res.body == nil
		if failed && (h.command == CommandSessionSetup || h.command == CommandTreeConnect) {
			ch.idsOK = false
		}
		if ctx.fileValid || usesFileID(h.command) || h.command == CommandCreate {
			ch.hasFile = true
			ch.fileID = ctx.usedFile
		}
		ch.prevFailed, ch.prevStatus = failed, res.status
	}
	if len(out) == 0 {
		return nil, nil, true
	}
	var b []byte
	for i, o := range out {
		r := o.msg
		if i > 0 && related && !mixed {
			le.PutUint32(r[16:], le.Uint32(r[16:])|flagRelated)
		}
		if i < len(out)-1 {
			r = append(r, make([]byte, align8(len(r))-len(r))...)
			le.PutUint32(r[20:], len32(len(r)))
		}
		// 3.1.4.1: the signature of a compounded response covers its
		// padding. An encrypted response is not signed (3.3.4.1.1).
		if o.signer != nil && enc == nil {
			o.signer.sign(r)
		}
		if o.preauth != nil {
			o.preauth.preauth = preauthHash(o.preauth.preauth, r)
		}
		b = append(b, r...)
	}
	return b, enc, true
}

// isIPC reports whether tid names a tree connect to IPC$ in session sid.
func (c *conn) isIPC(sid uint64, tid uint32) bool {
	if sess := c.sessions[sid]; sess != nil {
		if tr := sess.trees[tid]; tr != nil {
			return tr.ipc
		}
	}
	return false
}

// checkSignature applies 3.3.5.2.4 to the request msg of session sid. ok
// reports a valid signature, and verified is then the signer that checked
// it. A non-zero status fails the request: STATUS_USER_SESSION_DELETED for
// a signed request of an unknown session, STATUS_NOT_SUPPORTED when the
// session has no key, STATUS_ACCESS_DENIED for a bad signature or for an
// unsigned request of a session with Session.SigningRequired. The server
// keeps the connection open in both STATUS_ACCESS_DENIED cases, as
// Windows does (<263>, <264>).
func (c *conn) checkSignature(msg []byte, h header, sid uint64) (ok bool, status uint32, verified *signer) {
	if h.command == CommandNegotiate {
		return false, 0, nil // 3.3.5.4 rejects a second NEGOTIATE
	}
	sess := c.sessions[sid]
	if h.flags&flagSigned == 0 {
		if sess != nil && sess.signingRequired && h.command != CommandCancel {
			return false, StatusAccessDenied, nil
		}
		return false, 0, nil
	}
	switch {
	case sess == nil:
		return false, StatusUserSessionDeleted, nil
	case sess.signer == nil:
		return false, StatusNotSupported, nil
	case !sess.signer.verify(msg):
		return false, StatusAccessDenied, nil
	}
	return true, 0, sess.signer
}

// largeCommand reports whether 3.3.5.2 allows requests of this command to
// exceed 68 KiB on a multi-credit connection.
func largeCommand(cmd uint16) bool {
	switch cmd {
	case CommandRead, CommandWrite, CommandIoctl, CommandQueryDirectory, CommandChangeNotify, CommandQueryInfo, CommandSetInfo:
		return true
	}
	return false
}

// usesFileID reports whether a request of this command carries a FileId.
func usesFileID(cmd uint16) bool {
	switch cmd {
	case CommandClose, CommandFlush, CommandRead, CommandWrite, CommandLock, CommandIoctl,
		CommandQueryDirectory, CommandChangeNotify, CommandQueryInfo, CommandSetInfo, CommandOplockBreak:
		return true
	}
	return false
}

// encode builds the response message for one request. A request with an
// AsyncId gets the final async response of 3.3.4.3 and 3.3.4.4: the ASYNC
// flag, its AsyncId and no credits, which its interim response granted.
func (c *conn) encode(ctx *reqCtx, res result) []byte {
	h := ctx.h
	var credits uint16
	if ctx.asyncID != 0 {
		h.asyncID = ctx.asyncID
	} else {
		credits = c.win.grant(c.s.opts.Credits, c.s.opts.MaxCredits)
	}
	out := responseHeader(ctx.msg, h, res.status, credits)
	if ctx.asyncID != 0 {
		le.PutUint64(out[32:], ctx.asyncID)
	}
	if res.body == nil {
		return append(out, c.errorBody(res)...)
	}
	le.PutUint64(out[40:], ctx.sessionID)
	if h.asyncID == 0 {
		le.PutUint32(out[36:], ctx.treeID)
	}
	return append(out, res.body...)
}

// errorBody builds an SMB2 ERROR Response body (2.2.2) as 3.3.4.4
// describes: for 3.1.1 the data goes into one SMB2 ERROR Context with
// ErrorId 0 (2.2.2.1), for other dialects it is the ErrorData itself.
func (c *conn) errorBody(res result) []byte {
	b := make([]byte, 8, 8+8+len(res.errData))
	le.PutUint16(b[0:], errorResponseSize)
	switch {
	case c.dialect == Dialect311 && (res.errCtx || len(res.errData) > 0):
		b[2] = 1 // ErrorContextCount
		le.PutUint32(b[4:], len32(8+len(res.errData)))
		b = le.AppendUint32(b, len32(len(res.errData)))
		b = le.AppendUint32(b, 0) // SMB2_ERROR_ID_DEFAULT
		b = append(b, res.errData...)
	case len(res.errData) > 0:
		le.PutUint32(b[4:], len32(len(res.errData)))
		b = append(b, res.errData...)
	}
	if len(b) == 8 {
		b = append(b, 0) // StructureSize 9 counts one byte of ErrorData
	}
	return b
}

// dispatch processes one request after the transport-level checks.
func (c *conn) dispatch(ctx *reqCtx) result {
	switch ctx.h.command {
	case CommandSessionSetup:
		return c.sessionSetup(ctx)
	case CommandEcho:
		return c.echo(ctx)
	}

	// 3.3.5.2.9: locate the session.
	sess := c.sessions[ctx.sessionID]
	if sess == nil {
		return fail(StatusUserSessionDeleted)
	}
	cmd := ctx.h.command
	if !sess.valid && cmd != CommandLogoff && cmd != CommandClose && cmd != CommandLock {
		return fail(SecUnsupportedFunction) // 3.3.5.2.9 <272>
	}
	if sessionDenied(sess, ctx.encrypted) {
		return fail(StatusAccessDenied) // 3.3.5.2.9
	}
	switch cmd {
	case CommandLogoff:
		return c.logoff(ctx, sess)
	case CommandTreeConnect:
		return c.treeConnect(ctx, sess)
	case CommandClose:
		return c.closeFile(ctx, sess)
	}

	// 3.3.5.2.11: locate the tree connect.
	tr := sess.trees[ctx.treeID]
	if tr == nil {
		return fail(StatusNetworkNameDeleted)
	}
	if c.treeDenied(tr, ctx.encrypted) {
		return fail(StatusAccessDenied)
	}
	switch {
	case tr.ipc && cmd == CommandCreate:
		return c.pipeCreate(ctx, sess, tr)
	case tr.ipc && cmd == CommandWrite:
		return c.pipeWriteReq(ctx, sess)
	}
	switch cmd {
	case CommandTreeDisconnect:
		return c.treeDisconnect(ctx, sess, tr)
	case CommandCreate:
		return c.create(ctx, sess, tr)
	case CommandRead:
		return c.read(ctx, sess)
	case CommandIoctl:
		return c.ioctl(ctx, sess)
	case CommandQueryDirectory:
		return c.queryDirectory(ctx, sess)
	case CommandQueryInfo:
		return c.queryInfo(ctx, sess)
	case CommandChangeNotify:
		return c.changeNotify(ctx, sess)
	case CommandWrite, CommandSetInfo:
		return fail(StatusAccessDenied) // the server is read-only
	default: // FLUSH, LOCK, OPLOCK_BREAK
		return fail(StatusNotSupported)
	}
}

// checkBody reports whether body holds the fixed part of a request whose
// StructureSize is size, and carries that StructureSize (3.3.5.2.6). An odd
// size counts one byte of the variable part, which may be absent.
func checkBody(body []byte, size uint16) bool {
	return len(body) >= int(size&^1) && le.Uint16(body) == size
}

// fileID resolves the FileId at body[off:] for the request, applying the
// related-operation rules of 3.3.5.2.7.2 when it is all 0xFF. status is
// non-zero if the request must fail.
func (ctx *reqCtx) fileID(off int) (fid [16]byte, status uint32) {
	copy(fid[:], ctx.body[off:off+16])
	if ctx.related && fid == allOnes {
		ch := ctx.chain
		switch {
		case !ch.hasFile:
			ch.abort = StatusInvalidHandle
			return fid, ch.abort
		case ch.prevFailed:
			return fid, ch.prevStatus
		}
		fid = ch.fileID
	}
	ctx.usedFile, ctx.fileValid = fid, true
	return fid, 0
}

var allOnes = [16]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
}

// lookupOpen finds the open for fid in the session (3.3.5.12 and others):
// by FileId.Volatile, with FileId.Persistent matching.
func lookupOpen(sess *session, fid [16]byte) (*open, uint32) {
	o := sess.opens[le.Uint64(fid[8:])]
	if o == nil || o.persistent != le.Uint64(fid[:8]) {
		return nil, StatusFileClosed
	}
	return o, 0
}

// checkCharge applies 3.3.5.2.5 to a request whose payload or maximum
// response is size bytes. Without multi-credit support the limit is 64 KiB.
func (c *conn) checkCharge(h header, size uint64) bool {
	const unit = 65536
	if !c.multiCredit || h.creditCharge == 0 {
		return size <= unit
	}
	need := uint64(1)
	if size > 0 {
		need = (size-1)/unit + 1
	}
	return need <= uint64(h.creditCharge)
}

// echo answers ECHO (3.3.5.17).
func (c *conn) echo(ctx *reqCtx) result {
	if len(c.sessions) == 0 {
		return result{hangup: true} // SHOULD<405> disconnect
	}
	if !checkBody(ctx.body, 4) {
		return fail(StatusInvalidParameter)
	}
	// 3.3.5.17: the session is verified (3.3.5.2.9) for a signed request
	// and for an unencrypted one with a SessionId.
	if ctx.h.flags&flagSigned != 0 || (!ctx.encrypted && ctx.sessionID != 0) {
		sess := c.sessions[ctx.sessionID]
		if sess == nil {
			return fail(StatusUserSessionDeleted)
		}
		if sessionDenied(sess, ctx.encrypted) {
			return fail(StatusAccessDenied)
		}
	}
	return ok([]byte{4, 0, 0, 0})
}
