package smbtest

import (
	"bytes"
	"strings"
	"time"
)

// SESSION_SETUP, LOGOFF, TREE_CONNECT and TREE_DISCONNECT ([MS-SMB2] 3.3.5.5
// to 3.3.5.8).

const (
	sessionFlagBinding = 0x01   // 2.2.5 SMB2_SESSION_FLAG_BINDING
	sessionFlagIsGuest = 0x0001 // 2.2.6 SMB2_SESSION_FLAG_IS_GUEST
	sessionFlagIsNull  = 0x0002 // 2.2.6 SMB2_SESSION_FLAG_IS_NULL

	shareTypeDisk = 0x01 // 2.2.10 SMB2_SHARE_TYPE_DISK
)

// Authentication stages of a session.
const (
	authInit          = iota // expecting a NegTokenInit
	authNTLMNegotiate        // expecting a NegTokenResp with an NTLM NEGOTIATE_MESSAGE
	authNTLMAuth             // expecting a NegTokenResp with an NTLM AUTHENTICATE_MESSAGE
)

// sessionSetup processes SESSION_SETUP (3.3.5.5). The GSS token must be
// SPNEGO and the only mechanism is NTLM: anonymous logons, NTLMv2 logons of
// Options.Users and, with Options.MapToGuest, guest logons succeed.
func (c *conn) sessionSetup(ctx *reqCtx) result {
	if !checkBody(ctx.body, 25) {
		return fail(StatusInvalidParameter)
	}
	token, valid := span(ctx.msg, int(le.Uint16(ctx.body[12:])), int(le.Uint16(ctx.body[14:])))
	if !valid {
		return fail(StatusInvalidParameter)
	}
	// 3.3.5.5 steps 1 and 2: with EncryptData and RejectUnencryptedAccess,
	// a client that cannot encrypt may not log on at all.
	if o := &c.s.opts; o.EncryptData && !o.AllowUnencrypted && o.implements3x() && c.cipher == 0 {
		return fail(StatusAccessDenied)
	}

	var sess *session
	if ctx.sessionID == 0 {
		// 3.3.5.5.1: a new session, InProgress, whose preauthentication
		// hash starts from the connection's.
		sess = &session{id: c.s.newID(), trees: map[uint32]*tree{}, opens: map[uint64]*open{}, preauth: c.preauth}
		c.sessions[sess.id] = sess
	} else {
		if ctx.body[2]&sessionFlagBinding != 0 {
			// Step 4: the server is not multichannel capable (<290>).
			return fail(StatusRequestNotAccepted)
		}
		sess = c.sessions[ctx.sessionID]
		if sess == nil {
			return fail(StatusUserSessionDeleted)
		}
	}
	ctx.sessionID = sess.id
	reauth := sess.valid

	// 3.3.5.5.3: on 3.1.1 every SESSION_SETUP request of a new session
	// goes into Session.PreauthIntegrityHashValue, and so does every
	// response except the final successful one. Reauthentication leaves
	// the hash alone.
	track := c.dialect == Dialect311 && !reauth
	if track {
		sess.preauth = preauthHash(sess.preauth, ctx.msg)
	}
	more := func(token []byte) result {
		r := sessionResponse(StatusMoreProcessingRequired, 0, token)
		if track {
			r.preauth = sess
		}
		return r
	}
	// 3.3.5.5.3: a GSS failure removes the session.
	reject := func(status uint32) result {
		c.closeSession(sess)
		return fail(status)
	}
	switch sess.stage {
	case authInit:
		init, err := parseInitialToken(token)
		if err != nil {
			return reject(SecInvalidToken)
		}
		if !containsOID(init.mechTypes, oidNTLM) {
			return reject(StatusNotSupported)
		}
		sess.mechList = bytes.Clone(init.mechList)
		sess.ntlmFirst = bytes.Equal(init.mechTypes[0], oidNTLM)
		if !sess.ntlmFirst || init.mechToken == nil {
			// The optimistic token, if any, is for another mechanism:
			// select NTLM and wait for its first token (RFC 4178 3.2).
			sess.stage = authNTLMNegotiate
			return more(negTokenResp(negAcceptIncomplete, oidNTLM, nil, nil))
		}
		challenge, err := ntlmChallenge(init.mechToken, time.Now())
		if err != nil {
			return reject(SecInvalidToken)
		}
		sess.ntlm = ntlmExchange{negotiate: bytes.Clone(init.mechToken), challenge: challenge}
		sess.stage = authNTLMAuth
		state := byte(negAcceptIncomplete)
		if c.s.opts.RequestMIC {
			state = negRequestMIC
		}
		return more(negTokenResp(state, oidNTLM, challenge, nil))
	case authNTLMNegotiate:
		mt, _, err := parseNegTokenResp(token)
		if err != nil {
			return reject(SecInvalidToken)
		}
		challenge, err := ntlmChallenge(mt, time.Now())
		if err != nil {
			return reject(SecInvalidToken)
		}
		sess.ntlm = ntlmExchange{negotiate: bytes.Clone(mt), challenge: challenge}
		sess.stage = authNTLMAuth
		return more(negTokenResp(negAcceptIncomplete, nil, challenge, nil))
	default:
		mt, mic, err := parseNegTokenResp(token)
		if err != nil {
			return reject(SecInvalidToken)
		}
		out := sess.ntlm.authenticate(mt, &c.s.opts)
		if out.status != 0 {
			return reject(out.status)
		}
		var serverMIC []byte
		if out.sessionKey != nil {
			// RFC 4178 5: the MIC exchange is mandatory when NTLM was not
			// the client's first choice; [MS-SPNG] <8>: also when the
			// AUTHENTICATE_MESSAGE carries a MIC. A MIC that is sent is
			// always checked ([MS-SPNG] 3.2.5.1: sequence number 0 and a
			// fresh RC4 state).
			switch {
			case mic == nil && (out.micPresent || !sess.ntlmFirst):
				return reject(SecInvalidToken)
			case mic != nil:
				if !verifyNTLMMAC(out.sessionKey, out.flags, sess.mechList, mic) {
					return reject(SecInvalidToken)
				}
				if !c.s.opts.OmitMechListMIC {
					serverMIC, _ = ntlmMAC(out.sessionKey, out.flags, sess.mechList, false)
				}
			}
		}
		return c.finishSession(ctx, sess, out, serverMIC, reauth)
	}
}

// finishSession completes a successful logon (3.3.5.5.3 steps 4 to 14):
// it sets the session's identity and, for a user session, its signing key
// and Session.SigningRequired, and signs the final response.
func (c *conn) finishSession(ctx *reqCtx, sess *session, out ntlmOutcome, mic []byte, reauth bool) result {
	sess.stage = authInit
	sess.valid = true
	sess.anonymous, sess.guest, sess.user = out.anonymous, out.guest, out.user
	var flags uint16
	switch {
	case out.anonymous:
		flags = sessionFlagIsNull
	case out.guest:
		flags = sessionFlagIsGuest
	}
	var token []byte
	if !c.s.opts.OmitFinalToken {
		token = negTokenResp(negAcceptCompleted, nil, nil, mic)
	}
	res := sessionResponse(0, flags, token)
	if out.sessionKey == nil {
		// Anonymous and guest sessions have no session security
		// ([MS-NLMP] 3.4) and are never signed or encrypted.
		sess.signer, sess.signingRequired = nil, false
		sess.sealer, sess.encryptData = nil, false
		return res
	}
	if !reauth || sess.signer == nil {
		// Step 6 and 3.3.1.8: Session.SessionKey is the first 16 bytes of
		// the NTLM ExportedSessionKey. Step 7 derives the signing key.
		key := make([]byte, 16)
		copy(key, out.sessionKey)
		cc := c.neg.contexts
		sess.signer = newSigner(c.dialect, cc.signing, cc.sawSigning, key, sess.preauth[:])
		// Step 11: the encryption and decryption keys. NTLM has no key
		// longer than the ExportedSessionKey, so Session.FullSessionKey is
		// all of it.
		if c.cipher != 0 {
			sess.sealer = newSealer(c.dialect, c.cipher, out.sessionKey, sess.preauth[:])
		}
	}
	// Step 5: the client's SecurityMode, or the server's own policy for a
	// session that is neither anonymous nor guest. Step 10's "otherwise"
	// branch, which would require signing on every session, is not
	// applied: a client only signs when the negotiate response or its own
	// configuration requires it (3.2.5.3.1), so it would lock out
	// conforming clients.
	sess.signingRequired = ctx.body[3]&signingRequired != 0 || c.s.opts.SigningRequired
	// Step 10: global EncryptData marks the session for encryption, which
	// replaces signing.
	sess.encryptData = false
	if o := &c.s.opts; o.EncryptData && !o.AllowUnencrypted && c.cipher != 0 {
		le.PutUint16(res.body[2:], flags|sessionFlagEncryptData)
		sess.encryptData, sess.signingRequired = true, false
	}
	// Step 12: the final response of a user session is signed.
	res.sign = sess.signer
	return res
}

// sessionResponse builds a SESSION_SETUP response (2.2.6).
func sessionResponse(status uint32, flags uint16, token []byte) result {
	b := make([]byte, 8, 8+len(token))
	le.PutUint16(b[0:], 9)
	le.PutUint16(b[2:], flags)
	le.PutUint16(b[4:], headerSize+8)
	le.PutUint16(b[6:], len16(len(token)))
	return result{status: status, body: append(b, token...)}
}

// containsOID reports whether list holds oid.
func containsOID(list [][]byte, oid []byte) bool {
	for _, o := range list {
		if bytes.Equal(o, oid) {
			return true
		}
	}
	return false
}

// closeSession removes a session with its tree connects and opens.
func (c *conn) closeSession(sess *session) {
	delete(c.sessions, sess.id)
}

// logoff processes LOGOFF (3.3.5.6).
func (c *conn) logoff(ctx *reqCtx, sess *session) result {
	if !checkBody(ctx.body, 4) {
		return fail(StatusInvalidParameter)
	}
	c.closeSession(sess)
	return ok([]byte{4, 0, 0, 0})
}

// treeConnect processes TREE_CONNECT (3.3.5.7). The host part of the path
// is not checked; the share name is matched ignoring case. IPC$ is a pipe
// share (see pipeCreate) that every server has.
func (c *conn) treeConnect(ctx *reqCtx, sess *session) result {
	if !checkBody(ctx.body, 9) {
		return fail(StatusInvalidParameter)
	}
	raw, valid := span(ctx.msg, int(le.Uint16(ctx.body[4:])), int(le.Uint16(ctx.body[6:])))
	if !valid || len(raw)%2 != 0 {
		return fail(StatusInvalidParameter)
	}
	// 2.2.9: "\\server\share".
	rest, found := strings.CutPrefix(fromUTF16le(raw), `\\`)
	host, share, sep := strings.Cut(rest, `\`)
	if !found || !sep || host == "" || share == "" || strings.Contains(share, `\`) {
		return fail(StatusInvalidParameter)
	}
	o := &c.s.opts
	tr := &tree{server: host}
	switch {
	case strings.EqualFold(share, ipcShare):
		tr.share, tr.ipc = ipcShare, true
	default:
		for name, fsys := range o.Shares {
			if strings.EqualFold(name, share) {
				tr.share, tr.fsys = name, fsys
				break
			}
		}
		if tr.share == "" {
			return fail(StatusBadNetworkName)
		}
	}
	// 3.3.5.7: with RejectUnencryptedAccess, a share that requires
	// encryption (or any share under global EncryptData) refuses a
	// connection that cannot encrypt.
	tr.encrypt = o.shareEncrypted(tr.share)
	if (o.EncryptData || tr.encrypt) && !o.AllowUnencrypted && o.implements3x() && c.cipher == 0 {
		return fail(StatusAccessDenied)
	}
	if tr.ipc && o.DenyAnonymousIPC && sess.anonymous {
		return fail(StatusAccessDenied)
	}
	if !o.shareAllows(tr.share, sess) {
		if o.HideDeniedShares {
			return fail(StatusBadNetworkName)
		}
		return fail(StatusAccessDenied)
	}
	sess.nextTree++
	tr.id = sess.nextTree
	sess.trees[tr.id] = tr
	ctx.treeID = tr.id

	b := make([]byte, 16)
	le.PutUint16(b[0:], 16)
	// ShareFlags: manual caching on disk shares and no caching on IPC$,
	// plus ENCRYPT_DATA on 3.x for a share with Share.EncryptData.
	// Capabilities 0.
	var flags uint32
	b[2] = shareTypeDisk
	access := maximalAccess
	if tr.ipc {
		b[2], flags, access = shareTypePipe, shareFlagNoCaching, pipeAccess
	}
	if tr.encrypt && c.dialect >= Dialect300 {
		flags |= shareFlagEncryptData
	}
	le.PutUint32(b[4:], flags)
	le.PutUint32(b[12:], access)
	return ok(b)
}

// treeDisconnect processes TREE_DISCONNECT (3.3.5.8).
func (c *conn) treeDisconnect(ctx *reqCtx, sess *session, tr *tree) result {
	if !checkBody(ctx.body, 4) {
		return fail(StatusInvalidParameter)
	}
	for id, o := range sess.opens {
		if o.tree == tr {
			delete(sess.opens, id)
		}
	}
	delete(sess.trees, tr.id)
	return ok([]byte{4, 0, 0, 0})
}

// shareAllows reports whether Options.ShareUsers lets sess connect to the
// share name (a key of Options.Shares).
func (o *Options) shareAllows(name string, sess *session) bool {
	for share, users := range o.ShareUsers {
		if !strings.EqualFold(share, name) {
			continue
		}
		if sess.user == "" {
			return false // anonymous and guest sessions
		}
		for _, u := range users {
			if strings.EqualFold(u, sess.user) {
				return true
			}
		}
		return false
	}
	return true
}
