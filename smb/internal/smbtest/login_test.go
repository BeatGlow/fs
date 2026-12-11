package smbtest

import (
	"bytes"
	"io/fs"
	"testing"
	"testing/fstest"
)

var testUsers = map[string]string{"alice": "Wonderland", "Bob": "builder"}

// strp returns a pointer to s.
func strp(s string) *string { return &s }

func TestUserLogon(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		dialect uint16
		algs    []uint16 // 3.1.1 signing context; nil sends none
		wantAlg int
		l       login
	}{
		{name: "2.0.2", dialect: Dialect202, l: login{user: "alice", password: "Wonderland"}},
		{name: "2.1", dialect: Dialect210, l: login{user: "alice", password: "Wonderland"}},
		{name: "3.0", dialect: Dialect300, l: login{user: "alice", password: "Wonderland"}},
		{name: "3.0.2", dialect: Dialect302, l: login{user: "alice", password: "Wonderland"}},
		{name: "3.1.1 no signing context", dialect: Dialect311, wantAlg: -1, l: login{user: "alice", password: "Wonderland"}},
		{name: "3.1.1 HMAC-SHA256", dialect: Dialect311, algs: []uint16{0}, wantAlg: 0, l: login{user: "alice", password: "Wonderland"}},
		{name: "3.1.1 AES-CMAC", dialect: Dialect311, algs: []uint16{1}, wantAlg: 1, l: login{user: "alice", password: "Wonderland"}},
		{name: "3.1.1 AES-GMAC", dialect: Dialect311, algs: []uint16{2, 1}, wantAlg: 2, l: login{user: "alice", password: "Wonderland"}},
		{name: "MIC and mechListMIC", dialect: Dialect311, algs: []uint16{2}, wantAlg: 2,
			l: login{user: "alice", password: "Wonderland", mic: true, mechMIC: mechMICGood}},
		{name: "mechListMIC without NTLM MIC", dialect: Dialect302, l: login{user: "alice", password: "Wonderland", mechMIC: mechMICGood}},
		{name: "Kerberos offered first", dialect: Dialect311, algs: []uint16{1}, wantAlg: 1,
			l: login{user: "alice", password: "Wonderland", krbFirst: true, mechMIC: mechMICGood}},
		{name: "user name case", dialect: Dialect311, wantAlg: -1, l: login{user: "ALICE", password: "Wonderland"}},
		{name: "any domain", dialect: Dialect311, wantAlg: -1, l: login{user: "bob", domain: "SOMEWHERE", password: "builder"}},
		{name: "NIL domain in the key", dialect: Dialect311, wantAlg: -1,
			l: login{user: "bob", domain: "SOMEWHERE", keyDomain: strp(""), password: "builder"}},
		{name: "no key exchange", dialect: Dialect300, l: login{user: "alice", password: "Wonderland", noKeyExch: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: 16, Users: testUsers, Shares: map[string]fs.FS{"Data": testShare()}})
			k, h := tDial(t, s, tc.dialect, tc.algs)
			res := k.logon(tc.l, h)
			r := res.final
			if r.status != 0 {
				t.Fatalf("logon status %#x", r.status)
			}
			if flags, _ := secBuf(t, r); flags != 0 {
				t.Errorf("SessionFlags %#x, want 0", flags)
			}
			key, alg := signingKey(tc.dialect, tc.wantAlg, res)
			// [MS-SMB2] 3.3.5.5.3 step 12: the final response is signed.
			checkSigned(t, alg, key, r.raw)
			if tc.l.mechMIC == mechMICGood {
				if want := ntlmSig(t, res.exported, res.mechList, false); !bytes.Equal(res.serverMIC, want) {
					t.Errorf("server mechListMIC %x, want %x", res.serverMIC, want)
				}
			} else if res.serverMIC != nil {
				t.Errorf("server sent mechListMIC %x without one from the client", res.serverMIC)
			}

			// Signed requests are verified and their responses signed.
			k.signKey, k.signAlg = key, alg
			r = k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`))
			if r.status != 0 {
				t.Fatalf("signed TREE_CONNECT = %#x", r.status)
			}
			checkSigned(t, alg, key, r.raw)
			k.tid = r.treeID
			fid := k.mustOpen(`dir\file.txt`, 0)
			r = k.do(CommandRead, readBody(fid, 0, 5, 0))
			if r.status != 0 || !bytes.Contains(r.body, []byte("hello")) {
				t.Fatalf("signed READ = %#x %x", r.status, r.body)
			}
			checkSigned(t, alg, key, r.raw)

			log := s.Requests()
			var sawMIC bool
			for _, q := range log {
				if q.Command == CommandSessionSetup && q.MechListMIC {
					sawMIC = true
				}
			}
			if want := tc.l.mechMIC != mechMICNone; sawMIC != want {
				t.Errorf("Request.MechListMIC seen = %v, want %v", sawMIC, want)
			}
			if last := log[len(log)-1]; !last.Signed || !last.SignatureOK {
				t.Errorf("last request Signed %v SignatureOK %v, want both", last.Signed, last.SignatureOK)
			}
		})
	}
}

func TestLogonFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		mapToGuest bool
		l          login
		want       uint32
		wantFlags  uint16 // SessionFlags on success
	}{
		{name: "wrong password", l: login{user: "alice", password: "wonderland"}, want: StatusLogonFailure},
		{name: "unknown user", l: login{user: "carol", password: "x"}, want: StatusLogonFailure},
		{name: "unknown user mapped to guest", mapToGuest: true, l: login{user: "carol", password: "x"}, wantFlags: 0x0001},
		{name: "wrong password not mapped to guest", mapToGuest: true, l: login{user: "alice", password: "x"}, want: StatusLogonFailure},
		{name: "NTLMv1 response", l: login{user: "alice", password: "Wonderland", ntv1: true}, want: StatusLogonFailure},
		{name: "bad NTLM MIC", l: login{user: "alice", password: "Wonderland", mic: true, corruptMIC: true, mechMIC: mechMICGood},
			want: StatusLogonFailure},
		{name: "MIC without mechListMIC", l: login{user: "alice", password: "Wonderland", mic: true}, want: SecInvalidToken},
		{name: "bad mechListMIC", l: login{user: "alice", password: "Wonderland", mechMIC: mechMICBad}, want: SecInvalidToken},
		{name: "Kerberos first without mechListMIC", l: login{user: "alice", password: "Wonderland", krbFirst: true},
			want: SecInvalidToken},
		{name: "KEY_EXCH without a key", l: login{user: "alice", password: "Wonderland", dropEncKey: true}, want: SecInvalidToken},
		{name: "mechListMIC without NEGOTIATE_SIGN", l: login{user: "alice", password: "Wonderland", noSign: true, noKeyExch: true,
			mechMIC: mechMICGood}, want: SecInvalidToken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: 16, Users: testUsers, MapToGuest: tc.mapToGuest})
			k, h := tDial(t, s, Dialect311, nil)
			r := k.logon(tc.l, h).final
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			if tc.want != 0 {
				// 3.3.5.5.3: the failed session is gone.
				if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\x`)); r.status != StatusUserSessionDeleted {
					t.Errorf("TREE_CONNECT after failure = %#x, want USER_SESSION_DELETED", r.status)
				}
				return
			}
			if flags, _ := secBuf(t, r); flags != tc.wantFlags {
				t.Errorf("SessionFlags %#x, want %#x", flags, tc.wantFlags)
			}
			if le16.Uint32(r.raw[16:])&0x8 != 0 {
				t.Error("guest SESSION_SETUP response is signed")
			}
		})
	}
}

// userSession logs alice on at dialect and returns the signing client.
func userSession(t *testing.T, opts Options, dialect uint16, l login) (*Server, *client) {
	t.Helper()
	if opts.Users == nil {
		opts.Users = testUsers
	}
	if opts.Shares == nil {
		opts.Shares = map[string]fs.FS{"Data": testShare()}
	}
	opts.Credits = 16
	s := mustServer(t, opts)
	k, h := tDial(t, s, dialect, []uint16{1})
	res := k.logon(l, h)
	if res.final.status != 0 {
		t.Fatalf("logon = %#x", res.final.status)
	}
	if res.final.status == 0 {
		k.signKey, k.signAlg = signingKey(dialect, 1, res)
	}
	return s, k
}

func TestSigningEnforcement(t *testing.T) {
	t.Parallel()
	alice := login{user: "alice", password: "Wonderland"}
	tests := []struct {
		name     string
		opts     Options
		l        login
		unsigned bool // send the request unsigned
		flip     bool // flip one bit of the signature
		sid      uint64
		want     uint32
		wantOK   bool // Request.SignatureOK
	}{
		{name: "signed", l: alice, wantOK: true},
		{name: "unsigned, not required", l: alice, unsigned: true},
		{name: "unsigned, server requires", opts: Options{SigningRequired: true}, l: alice, unsigned: true, want: StatusAccessDenied},
		{name: "unsigned, client requires", l: login{user: "alice", password: "Wonderland", secMode: 2}, unsigned: true,
			want: StatusAccessDenied},
		{name: "flipped bit", l: alice, flip: true, want: StatusAccessDenied},
		{name: "flipped bit, required", opts: Options{SigningRequired: true}, l: alice, flip: true, want: StatusAccessDenied},
		{name: "signed, unknown session", l: alice, sid: 0x7777, want: StatusUserSessionDeleted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := userSession(t, tc.opts, Dialect311, tc.l)
			key := k.signKey
			if tc.unsigned {
				k.signKey = nil
			}
			if tc.sid != 0 {
				k.sid = tc.sid
			}
			m := k.msg(CommandTreeConnect, treeConnectBody(`\\h\Data`))
			if tc.flip {
				m[50] ^= 0x04
			}
			r := decodeResp(t, roundTrip(t, k.c, m))
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			signed := le16.Uint32(r.raw[16:])&0x8 != 0
			if want := tc.wantOK; signed != want {
				t.Errorf("response signed = %v, want %v", signed, want)
			}
			if signed {
				checkSigned(t, k.signAlg, key, r.raw)
			}
			log := s.Requests()
			if last := log[len(log)-1]; last.SignatureOK != tc.wantOK || last.Signed == tc.unsigned {
				t.Errorf("logged Signed %v SignatureOK %v", last.Signed, last.SignatureOK)
			}
			// 3.3.5.2.4: the connection stays open (<263>, <264>); a correct
			// request still works.
			k.signKey, k.sid = key, r.sessionID
			if tc.sid != 0 {
				k.sid = log[len(log)-2].SessionID
			}
			if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`)); r.status != 0 {
				t.Errorf("signed TREE_CONNECT afterwards = %#x", r.status)
			}
		})
	}
}

func TestSigningPerDialect(t *testing.T) {
	t.Parallel()
	for _, d := range []uint16{Dialect202, Dialect210, Dialect300, Dialect302} {
		s, k := userSession(t, Options{SigningRequired: true}, d, login{user: "alice", password: "Wonderland"})
		_ = s
		if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.status != 0 {
			t.Errorf("dialect %#x: signed ECHO = %#x", d, r.status)
		} else {
			checkSigned(t, k.signAlg, k.signKey, r.raw)
		}
		key := k.signKey
		k.signKey = nil
		if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.status != StatusAccessDenied {
			t.Errorf("dialect %#x: unsigned ECHO = %#x, want ACCESS_DENIED", d, r.status)
		}
		k.signKey = key
	}
}

func TestGuestAndAnonymousAreNotSigned(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		guest bool
	}{
		{name: "guest", guest: true},
		{name: "anonymous"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: 16, SigningRequired: true, MapToGuest: true, Shares: map[string]fs.FS{"Data": testShare()}})
			k, h := tDial(t, s, Dialect311, nil)
			if tc.guest {
				if r := k.logon(login{user: "nobody", password: "x", secMode: 2}, h).final; r.status != 0 {
					t.Fatalf("guest logon = %#x", r.status)
				}
			} else {
				k.login()
			}
			// [MS-SMB2] 3.3.5.5.3 step 5: no SigningRequired for these
			// sessions, so unsigned requests pass.
			if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`)); r.status != 0 || le16.Uint32(r.raw[16:])&0x8 != 0 {
				t.Fatalf("unsigned TREE_CONNECT = %#x flags %#x", r.status, r.flags)
			}
			// 3.3.5.2.4: a signed request of a session without a key.
			k.signKey, k.signAlg = make([]byte, 16), 1
			if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.status != StatusNotSupported {
				t.Errorf("signed ECHO = %#x, want NOT_SUPPORTED", r.status)
			}
		})
	}
}

func TestSignedCompound(t *testing.T) {
	t.Parallel()
	_, k := userSession(t, Options{SigningRequired: true}, Dialect311, login{user: "alice", password: "Wonderland"})
	k.connect("Data")
	key := k.signKey
	k.signKey = nil
	create := k.msg(CommandCreate, createReq{name: `dir\file.txt`, access: genRead, disposition: dispOpen}.body())
	read := related(k.msg(CommandRead, readBody(allFF, 0, 5, 0)))
	closeReq := related(k.msg(CommandClose, closeBody(allFF, 0)))
	// Pad and link the chain, then sign every part over its padding
	// ([MS-SMB2] 3.1.4.1).
	msgs := [][]byte{create, read, closeReq}
	var f []byte
	for i, m := range msgs {
		if i < len(msgs)-1 {
			for len(m)%8 != 0 {
				m = append(m, 0)
			}
			le16.PutUint32(m[20:], u32(len(m)))
		}
		tSignMsg(k.signAlg, key, m)
		f = append(f, m...)
	}
	raw := roundTrip(t, k.c, f)
	for i := 0; ; i++ {
		r := decodeResp(t, raw)
		part := raw
		if r.next != 0 {
			part = raw[:r.next]
		}
		if r.status != 0 {
			t.Fatalf("part %d status %#x", i, r.status)
		}
		checkSigned(t, k.signAlg, key, part)
		if r.next == 0 {
			break
		}
		raw = raw[r.next:]
	}
}

func TestShareUsers(t *testing.T) {
	t.Parallel()
	shares := map[string]fs.FS{"Music": fstest.MapFS{}, "Private": fstest.MapFS{}}
	acl := map[string][]string{"private": {"ALICE"}}
	tests := []struct {
		name  string
		who   string // "alice", "bob", "guest" or "anonymous"
		share string
		hide  bool
		want  uint32
	}{
		{name: "open share, anonymous", who: "anonymous", share: "Music"},
		{name: "open share, guest", who: "guest", share: "Music"},
		{name: "open share, bob", who: "bob", share: "music"},
		{name: "listed user", who: "alice", share: "PRIVATE"},
		{name: "unlisted user", who: "bob", share: "Private", want: StatusAccessDenied},
		{name: "unlisted user, hidden", who: "bob", share: "Private", hide: true, want: StatusBadNetworkName},
		{name: "guest", who: "guest", share: "Private", want: StatusAccessDenied},
		{name: "anonymous, hidden", who: "anonymous", share: "Private", hide: true, want: StatusBadNetworkName},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: 16, Shares: shares, ShareUsers: acl, HideDeniedShares: tc.hide,
				Users: testUsers, MapToGuest: true})
			k, h := tDial(t, s, Dialect302, nil)
			switch tc.who {
			case "anonymous":
				k.login()
			default:
				pw := map[string]string{"alice": "Wonderland", "bob": "builder", "guest": ""}[tc.who]
				res := k.logon(login{user: tc.who, password: pw}, h)
				if res.final.status != 0 {
					t.Fatalf("logon = %#x", res.final.status)
				}
			}
			if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\`+tc.share)); r.status != tc.want {
				t.Errorf("TREE_CONNECT %s = %#x, want %#x", tc.share, r.status, tc.want)
			}
		})
	}
}

func TestPreauthHashChain(t *testing.T) {
	t.Parallel()
	// Two logons on one connection: each session's hash starts from the
	// connection's, so both derive keys from their own exchange only.
	s := mustServer(t, Options{Credits: 16, Users: testUsers})
	k, h := tDial(t, s, Dialect311, []uint16{1})
	first := k.logon(login{user: "alice", password: "Wonderland"}, h)
	k.sid = 0
	second := k.logon(login{user: "bob", password: "builder", krbFirst: true, mechMIC: mechMICGood}, h)
	for i, res := range []loginResult{first, second} {
		if res.final.status != 0 {
			t.Fatalf("logon %d = %#x", i, res.final.status)
		}
		key, alg := signingKey(Dialect311, 1, res)
		checkSigned(t, alg, key, res.final.raw)
	}
	if bytes.Equal(first.preauth, second.preauth) {
		t.Error("two sessions share a preauthentication hash")
	}
	// A key derived from the connection hash alone does not verify.
	wrong := loginResult{exported: first.exported, preauth: h}
	key, _ := signingKey(Dialect311, 1, wrong)
	if bytes.Equal(tSign(1, key, first.final.raw, true), first.final.raw[48:64]) {
		t.Error("final response verifies with a key from the connection hash alone")
	}
}

func TestReauthenticate(t *testing.T) {
	t.Parallel()
	s, k := userSession(t, Options{}, Dialect311, login{user: "alice", password: "Wonderland"})
	key := k.signKey
	// A second logon on the valid session keeps its signing key
	// (3.3.5.5.3 step 7 applies to new sessions only).
	res := k.logon(login{user: "alice", password: "Wonderland"}, nil)
	if res.final.status != 0 {
		t.Fatalf("reauthentication = %#x", res.final.status)
	}
	checkSigned(t, k.signAlg, key, res.final.raw)
	k.connect("Data")
	_ = s
}
