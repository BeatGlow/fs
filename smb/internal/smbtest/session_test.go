package smbtest

import (
	"bytes"
	"io/fs"
	"testing"
	"testing/fstest"
)

// parseRespToken decodes a NegTokenResp (RFC 4178 4.2.2) and returns its
// negState (-1 if absent), supportedMech and responseToken.
func parseRespToken(t *testing.T, tok []byte) (state int, mech, rt []byte) {
	t.Helper()
	tag, c, _ := readTLV(t, tok)
	if tag != 0xa1 {
		t.Fatalf("NegTokenResp tag %#x, want 0xa1", tag)
	}
	tag, seq, _ := readTLV(t, c)
	if tag != 0x30 {
		t.Fatalf("NegTokenResp SEQUENCE tag %#x", tag)
	}
	state = -1
	for len(seq) > 0 {
		var f []byte
		tag, f, seq = readTLV(t, seq)
		_, v, _ := readTLV(t, f)
		switch tag {
		case 0xa0:
			state = int(v[0])
		case 0xa1:
			mech = v
		case 0xa2:
			rt = v
		}
	}
	return state, mech, rt
}

// secBuf returns the security buffer of a SESSION_SETUP response (2.2.6).
func secBuf(t *testing.T, r resp) (flags uint16, buf []byte) {
	t.Helper()
	if len(r.body) < 8 || le16.Uint16(r.body) != 9 {
		t.Fatalf("SESSION_SETUP response body %x", r.body)
	}
	off, n := int(le16.Uint16(r.body[4:])), int(le16.Uint16(r.body[6:]))
	if n > 0 && (off != 72 || off+n > len(r.raw)) {
		t.Fatalf("SecurityBufferOffset %d length %d in %d-byte message", off, n, len(r.raw))
	}
	return le16.Uint16(r.body[2:]), r.raw[off : off+n]
}

func TestSessionSetupAnonymous(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Credits: 8})
	k := dialClient(t, s, Dialect311)

	r := k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0x02000000))))
	if r.status != StatusMoreProcessingRequired || r.sessionID == 0 {
		t.Fatalf("first leg = status %#x session %#x", r.status, r.sessionID)
	}
	_, buf := secBuf(t, r)
	state, mech, challenge := parseRespToken(t, buf)
	if state != 1 || !bytes.Equal(mech, ntlmOID) {
		t.Errorf("first leg negState %d mech %x, want 1 (accept-incomplete) and NTLM", state, mech)
	}
	// CHALLENGE_MESSAGE ([MS-NLMP] 2.2.1.2).
	if len(challenge) < 56 || string(challenge[:8]) != "NTLMSSP\x00" || le16.Uint32(challenge[8:]) != 2 {
		t.Fatalf("CHALLENGE_MESSAGE %x", challenge)
	}
	flags := le16.Uint32(challenge[20:])
	if flags&0x00000001 == 0 || flags&0x00800000 == 0 || flags&0x02000000 == 0 {
		t.Errorf("CHALLENGE NegotiateFlags %#x: want UNICODE, TARGET_INFO and VERSION", flags)
	}
	tiLen, tiOff := int(le16.Uint16(challenge[40:])), int(le16.Uint32(challenge[44:]))
	if tiOff+tiLen > len(challenge) || tiLen < 4 {
		t.Fatalf("TargetInfo %d bytes at %d in %d", tiLen, tiOff, len(challenge))
	}
	ti := challenge[tiOff : tiOff+tiLen]
	seen := map[uint16]bool{}
	for len(ti) >= 4 {
		id, n := le16.Uint16(ti), int(le16.Uint16(ti[2:]))
		seen[id] = true
		if id == 0 {
			break
		}
		ti = ti[4+n:]
	}
	for _, id := range []uint16{0, 1, 2, 3, 7} {
		if !seen[id] {
			t.Errorf("TargetInfo lacks AV pair %d", id)
		}
	}

	k.sid = r.sessionID
	r = k.do(CommandSessionSetup, sessionSetupBody(respToken(ntlmAuthenticate(nil, nil, ""))))
	if r.status != 0 || r.sessionID != k.sid {
		t.Fatalf("second leg = status %#x session %#x", r.status, r.sessionID)
	}
	sflags, buf := secBuf(t, r)
	if sflags != 0x0002 {
		t.Errorf("SessionFlags %#x, want IS_NULL", sflags)
	}
	if state, _, _ := parseRespToken(t, buf); state != 0 {
		t.Errorf("final negState %d, want 0 (accept-completed)", state)
	}
	// The session works: TREE_CONNECT to an unknown share reaches the share check.
	if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\none`)); r.status != StatusBadNetworkName {
		t.Errorf("TREE_CONNECT after logon = %#x, want BAD_NETWORK_NAME", r.status)
	}
}

func TestSessionSetupMechSelection(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Credits: 8})
	k := dialClient(t, s, Dialect210)
	// Kerberos is preferred with an optimistic token: the server picks
	// NTLM and asks for its first token.
	r := k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{krbOID, ntlmOID}, []byte{1, 2, 3})))
	if r.status != StatusMoreProcessingRequired {
		t.Fatalf("NegTokenInit = %#x", r.status)
	}
	_, buf := secBuf(t, r)
	if state, mech, rt := parseRespToken(t, buf); state != 1 || !bytes.Equal(mech, ntlmOID) || rt != nil {
		t.Fatalf("NegTokenResp = state %d mech %x token %x", state, mech, rt)
	}
	k.sid = r.sessionID
	r = k.do(CommandSessionSetup, sessionSetupBody(respToken(ntlmNegotiate(0))))
	if r.status != StatusMoreProcessingRequired {
		t.Fatalf("NEGOTIATE leg = %#x", r.status)
	}
	r = k.do(CommandSessionSetup, sessionSetupBody(respToken(ntlmAuthenticate([]byte{0}, nil, ""))))
	if r.status != 0 {
		t.Fatalf("AUTHENTICATE leg = %#x", r.status)
	}
}

func TestSessionSetupFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		opts   Options
		first  []byte // NegTokenInit; nil means a valid NTLM one
		second []byte // NegTokenResp payload, if the first leg succeeds
		want   uint32
	}{
		{name: "raw NTLM without SPNEGO", first: ntlmNegotiate(0), want: SecInvalidToken},
		{name: "no NTLM offered", first: initToken([][]byte{krbOID}, nil), want: StatusNotSupported},
		{name: "garbage", first: []byte{0x60, 0x05, 1}, want: SecInvalidToken},
		{name: "user logon", second: ntlmAuthenticate(make([]byte, 24), make([]byte, 24), "alice"), want: StatusLogonFailure},
		{name: "anonymous denied", opts: Options{DenyAnonymous: true}, second: ntlmAuthenticate(nil, nil, ""), want: StatusAccessDenied},
		{name: "wrong NTLM message", second: ntlmNegotiate(0), want: SecInvalidToken},
		{name: "not a NegTokenResp", second: nil, want: SecInvalidToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.opts.Credits = 8
			s := mustServer(t, tc.opts)
			k := dialClient(t, s, Dialect302)
			first := tc.first
			if first == nil {
				first = initToken([][]byte{ntlmOID}, ntlmNegotiate(0))
			}
			r := k.do(CommandSessionSetup, sessionSetupBody(first))
			if r.status == StatusMoreProcessingRequired {
				k.sid = r.sessionID
				tok := []byte{0x04, 0x00}
				if tc.second != nil {
					tok = respToken(tc.second)
				}
				r = k.do(CommandSessionSetup, sessionSetupBody(tok))
			}
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			// 3.3.5.5.3: the failed session is gone.
			if k.sid != 0 {
				if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\s`)); r.status != StatusUserSessionDeleted {
					t.Errorf("request on the failed session = %#x, want USER_SESSION_DELETED", r.status)
				}
			}
		})
	}
}

func TestSessionStates(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Credits: 8, Shares: map[string]fs.FS{"s": fstest.MapFS{}}})
	k := dialClient(t, s, Dialect311)

	// Unknown session.
	k.sid = 0x1234
	if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\s`)); r.status != StatusUserSessionDeleted {
		t.Errorf("unknown session = %#x", r.status)
	}
	if r := k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0)))); r.status != StatusUserSessionDeleted {
		t.Errorf("SESSION_SETUP on an unknown session = %#x", r.status)
	}
	// Binding is refused.
	b := sessionSetupBody(nil)
	b[2] = 1
	if r := k.do(CommandSessionSetup, b); r.status != StatusRequestNotAccepted {
		t.Errorf("binding = %#x, want REQUEST_NOT_ACCEPTED", r.status)
	}

	// In progress: only LOGOFF, CLOSE and LOCK are allowed.
	k.sid = 0
	r := k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0))))
	k.sid = r.sessionID
	if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\s`)); r.status != SecUnsupportedFunction {
		t.Errorf("TREE_CONNECT on an in-progress session = %#x", r.status)
	}
	if r := k.do(CommandLogoff, []byte{4, 0, 0, 0}); r.status != 0 {
		t.Errorf("LOGOFF of an in-progress session = %#x", r.status)
	}

	k.sid = 0
	k.login()
	k.connect("S")
	// Reauthentication keeps the tree connect.
	k.login()
	if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\s`)); r.status != 0 || r.treeID == k.tid {
		t.Errorf("second TREE_CONNECT = %#x tree %d, want a new tree", r.status, r.treeID)
	}
	// ECHO with and without the session.
	if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.status != 0 || !bytes.Equal(r.body, []byte{4, 0, 0, 0}) {
		t.Errorf("ECHO = %#x %x", r.status, r.body)
	}
	if r := k.do(CommandEcho, []byte{3, 0, 0, 0}); r.status != StatusInvalidParameter {
		t.Errorf("ECHO with a bad StructureSize = %#x", r.status)
	}
	// LOGOFF ends the session and its trees.
	if r := k.do(CommandLogoff, []byte{4, 0, 0, 0}); r.status != 0 || !bytes.Equal(r.body, []byte{4, 0, 0, 0}) {
		t.Errorf("LOGOFF = %#x %x", r.status, r.body)
	}
	if r := k.do(CommandCreate, createReq{access: genRead, disposition: dispOpen}.body()); r.status != StatusUserSessionDeleted {
		t.Errorf("CREATE after LOGOFF = %#x", r.status)
	}
	if r := k.do(CommandLogoff, []byte{4, 0, 0, 0}); r.status != StatusUserSessionDeleted {
		t.Errorf("second LOGOFF = %#x", r.status)
	}
}

func TestEchoWithoutSessionDisconnects(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{})
	k := dialClient(t, s, Dialect210)
	if _, err := k.c.Write(frame(k.msg(CommandEcho, []byte{4, 0, 0, 0}))); err != nil {
		t.Fatalf("Write: %v", err)
	}
	expectClosed(t, k.c)
}

func TestTreeConnect(t *testing.T) {
	t.Parallel()
	shares := map[string]fs.FS{"Music": fstest.MapFS{}}
	tests := []struct {
		name string
		path string
		body []byte // overrides the body built from path
		want uint32
	}{
		{name: "exact", path: `\\127.0.0.1\Music`},
		{name: "case-insensitive", path: `\\server\mUSIC`},
		{name: "unknown share", path: `\\server\Video`, want: StatusBadNetworkName},
		{name: "IPC$", path: `\\server\IPC$`, want: StatusBadNetworkName},
		{name: "no share", path: `\\server`, want: StatusInvalidParameter},
		{name: "no host", path: `\\\Music`, want: StatusInvalidParameter},
		{name: "not UNC", path: `Music`, want: StatusInvalidParameter},
		{name: "extra component", path: `\\server\Music\dir`, want: StatusInvalidParameter},
		{name: "path out of bounds", body: []byte{9, 0, 0, 0, 72, 0, 200, 0, 0}, want: StatusInvalidParameter},
		{name: "short body", body: []byte{9, 0}, want: StatusInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: 8, Shares: shares})
			k := dialClient(t, s, Dialect311)
			k.login()
			b := tc.body
			if b == nil {
				b = treeConnectBody(tc.path)
			}
			r := k.do(CommandTreeConnect, b)
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			if tc.want != 0 {
				return
			}
			// 2.2.10: disk share, MaximalAccess read and execute.
			if len(r.body) != 16 || le16.Uint16(r.body) != 16 || r.body[2] != 1 || le16.Uint32(r.body[4:]) != 0 ||
				le16.Uint32(r.body[8:]) != 0 || le16.Uint32(r.body[12:]) != 0x001200A9 || r.treeID == 0 {
				t.Errorf("response tree %d body %x", r.treeID, r.body)
			}
			reqs := s.Requests()
			if last := reqs[len(reqs)-1]; last.Path != tc.path || last.SessionID != k.sid {
				t.Errorf("logged Path %q session %#x, want %q %#x", last.Path, last.SessionID, tc.path, k.sid)
			}
		})
	}
}

func TestTreeDisconnect(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	fid := k.mustOpen("dir", 0)
	if r := k.do(CommandTreeDisconnect, []byte{4, 0, 0, 0}); r.status != 0 || !bytes.Equal(r.body, []byte{4, 0, 0, 0}) {
		t.Fatalf("TREE_DISCONNECT = %#x %x", r.status, r.body)
	}
	if r := k.do(CommandTreeDisconnect, []byte{4, 0, 0, 0}); r.status != StatusNetworkNameDeleted {
		t.Errorf("second TREE_DISCONNECT = %#x", r.status)
	}
	if r := k.do(CommandQueryInfo, queryInfoBody(1, 5, fid, 64)); r.status != StatusNetworkNameDeleted {
		t.Errorf("QUERY_INFO after TREE_DISCONNECT = %#x", r.status)
	}
	k.connect("DATA")
	if r := k.do(CommandQueryInfo, queryInfoBody(1, 5, fid, 64)); r.status != StatusFileClosed {
		t.Errorf("QUERY_INFO on an open of the old tree = %#x, want FILE_CLOSED", r.status)
	}
	if r := k.do(CommandTreeDisconnect, []byte{5, 0, 0, 0}); r.status != StatusInvalidParameter {
		t.Errorf("TREE_DISCONNECT with a bad StructureSize = %#x", r.status)
	}
}

func TestSPNEGOHint(t *testing.T) {
	t.Parallel()
	tag, c, rest := readTLV(t, SPNEGOHint())
	if tag != 0x60 || len(rest) != 0 {
		t.Fatalf("hint tag %#x with %d trailing bytes", tag, len(rest))
	}
	tag, oid, c := readTLV(t, c)
	if tag != 0x06 || !bytes.Equal(oid, spnegoOID) {
		t.Fatalf("hint OID %x", oid)
	}
	_, c, _ = readTLV(t, c)    // [0]
	_, seq, _ := readTLV(t, c) // NegTokenInit2 SEQUENCE
	_, mt, seq := readTLV(t, seq)
	_, list, _ := readTLV(t, mt)
	_, first, _ := readTLV(t, list)
	if !bytes.Equal(first, ntlmOID) {
		t.Errorf("mechTypes[0] = %x, want NTLM", first)
	}
	if tag, _, _ := readTLV(t, seq); tag != 0xa3 {
		t.Errorf("second field tag %#x, want [3] negHints", tag)
	}
}
