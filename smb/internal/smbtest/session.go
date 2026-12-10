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
// SPNEGO; the only mechanism is NTLM, and only anonymous logons succeed.
func (c *conn) sessionSetup(ctx *reqCtx) result {
	if !checkBody(ctx.body, 25) {
		return fail(StatusInvalidParameter)
	}
	token, valid := span(ctx.msg, int(le.Uint16(ctx.body[12:])), int(le.Uint16(ctx.body[14:])))
	if !valid {
		return fail(StatusInvalidParameter)
	}

	var sess *session
	if ctx.sessionID == 0 {
		// 3.3.5.5.1: a new session, InProgress.
		sess = &session{id: c.s.newID(), trees: map[uint32]*tree{}, opens: map[uint64]*open{}}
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
		if !bytes.Equal(init.mechTypes[0], oidNTLM) || init.mechToken == nil {
			// The optimistic token, if any, is for another mechanism:
			// select NTLM and wait for its first token (RFC 4178 3.2).
			sess.stage = authNTLMNegotiate
			return sessionResponse(StatusMoreProcessingRequired, 0, negTokenResp(negAcceptIncomplete, oidNTLM, nil))
		}
		challenge, err := ntlmChallenge(init.mechToken, time.Now())
		if err != nil {
			return reject(SecInvalidToken)
		}
		sess.stage = authNTLMAuth
		return sessionResponse(StatusMoreProcessingRequired, 0, negTokenResp(negAcceptIncomplete, oidNTLM, challenge))
	case authNTLMNegotiate:
		mt, err := parseNegTokenResp(token)
		if err != nil {
			return reject(SecInvalidToken)
		}
		challenge, err := ntlmChallenge(mt, time.Now())
		if err != nil {
			return reject(SecInvalidToken)
		}
		sess.stage = authNTLMAuth
		return sessionResponse(StatusMoreProcessingRequired, 0, negTokenResp(negAcceptIncomplete, nil, challenge))
	default:
		mt, err := parseNegTokenResp(token)
		if err != nil {
			return reject(SecInvalidToken)
		}
		anon, err := ntlmIsAnonymous(mt)
		switch {
		case err != nil:
			return reject(SecInvalidToken)
		case !anon:
			return reject(StatusLogonFailure)
		case c.s.opts.DenyAnonymous:
			return reject(StatusAccessDenied)
		}
		sess.valid, sess.anonymous, sess.stage = true, true, authInit
		return sessionResponse(0, sessionFlagIsNull, negTokenResp(negAcceptCompleted, nil, nil))
	}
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
// is not checked; the share name is matched ignoring case.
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
	for name, fsys := range c.s.opts.Shares {
		if !strings.EqualFold(name, share) {
			continue
		}
		sess.nextTree++
		tr := &tree{id: sess.nextTree, server: host, share: name, fsys: fsys}
		sess.trees[tr.id] = tr
		ctx.treeID = tr.id

		b := make([]byte, 16)
		le.PutUint16(b[0:], 16)
		b[2] = shareTypeDisk
		// ShareFlags 0 (manual caching), Capabilities 0.
		le.PutUint32(b[12:], maximalAccess)
		return ok(b)
	}
	return fail(StatusBadNetworkName)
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
