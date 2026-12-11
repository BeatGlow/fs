package smbtest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"slices"
	"sync/atomic"
	"testing"
)

// This file is the encrypting side of the test client, written from
// [MS-SMB2] 2.2.41, 3.1.4.2, 3.1.4.3 and 3.2.5.3.1 separately from the
// server code. Its AES-CCM comes from the server (newCCM), which TestCCM
// checks against RFC 3610 and an outside implementation on its own.

// tKDFBits is the [MS-SMB2] 3.1.4.2 KDF with L = bits (128 or 256).
func tKDFBits(key []byte, label, context string, bits int) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{0, 0, 0, 1})
	m.Write([]byte(label))
	m.Write([]byte{0})
	m.Write([]byte(context))
	m.Write([]byte{0, 0, byte(bits >> 8), byte(bits)}) //nolint:gosec // bits is 128 or 256
	return m.Sum(nil)[:bits/8]
}

// tAEAD returns the AEAD of an [MS-SMB2] 2.2.3.1.2 cipher ID.
func tAEAD(t *testing.T, id uint16, key []byte) cipher.AEAD {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	var a cipher.AEAD
	if id == 1 || id == 3 {
		a, err = newCCM(b, 11, 16)
	} else {
		a, err = cipher.NewGCM(b)
	}
	if err != nil {
		t.Fatalf("AEAD for cipher %d: %v", id, err)
	}
	return a
}

// tCrypt is the client side of an encrypted session.
type tCrypt struct {
	sid      uint64
	c2s, s2c cipher.AEAD
	nonce    uint64
	on       bool              // encrypt requests
	seen     map[[16]byte]bool // response nonces, which must not repeat
	reserved int               // Nonce bytes after AES_CCM_Nonce or AES_GCM_Nonce
	cipherID uint16            // 1 to 4
	keys     [2][]byte         // client-to-server and server-to-client keys
}

// newTCrypt derives the client's keys for session sid after the logon r
// (3.2.5.3.1): its EncryptionKey is the server's DecryptionKey and the
// other way round.
func newTCrypt(t *testing.T, dialect, cipherID uint16, r loginResult, sid uint64) *tCrypt {
	t.Helper()
	key := r.exported
	var c2s, s2c []byte
	if dialect == Dialect311 {
		bits := 128
		if cipherID == 3 || cipherID == 4 {
			bits = 256
		}
		c2s = tKDFBits(key, "SMBC2SCipherKey\x00", string(r.preauth), bits)
		s2c = tKDFBits(key, "SMBS2CCipherKey\x00", string(r.preauth), bits)
	} else {
		cipherID = 1
		c2s = tKDFBits(key, "SMB2AESCCM\x00", "ServerIn \x00", 128)
		s2c = tKDFBits(key, "SMB2AESCCM\x00", "ServerOut\x00", 128)
	}
	x := &tCrypt{
		sid: sid, cipherID: cipherID, keys: [2][]byte{c2s, s2c},
		c2s: tAEAD(t, cipherID, c2s), s2c: tAEAD(t, cipherID, s2c),
		seen: map[[16]byte]bool{},
	}
	x.reserved = 16 - x.c2s.NonceSize()
	return x
}

// seal wraps msg in a TRANSFORM_HEADER (2.2.41) for the session.
func (x *tCrypt) seal(msg []byte) []byte {
	return x.sealRaw(msg, u32(len(msg)), 1, x.sid)
}

// sealRaw is seal with the OriginalMessageSize, Flags and SessionId given,
// all of them authenticated.
func (x *tCrypt) sealRaw(msg []byte, size uint32, flags uint16, sid uint64) []byte {
	x.nonce++
	h := make([]byte, 52)
	copy(h, "\xfdSMB")
	le16.PutUint64(h[20:], x.nonce)
	h[28] = 0xA5 // more nonce bytes than the counter, to cover them
	le16.PutUint32(h[36:], size)
	le16.PutUint16(h[42:], flags)
	le16.PutUint64(h[44:], sid)
	n := x.c2s.NonceSize()
	out := x.c2s.Seal(nil, h[20:20+n], msg, h[20:52])
	copy(h[4:20], out[len(out)-16:])
	return append(h, out[:len(out)-16]...)
}

// open checks and decrypts a response in a TRANSFORM_HEADER as 3.2.5.1.1.1
// describes, and also that its nonce is new and its Reserved bytes zero.
func (x *tCrypt) open(f []byte) ([]byte, error) {
	if len(f) <= 52 || !bytes.Equal(f[:4], []byte("\xfdSMB")) {
		return nil, fmt.Errorf("%d-byte frame is not a transform", len(f))
	}
	if fl := le16.Uint16(f[42:]); fl != 1 {
		return nil, fmt.Errorf("Flags %#x, want 1", fl)
	}
	if sid := le16.Uint64(f[44:]); sid != x.sid {
		return nil, fmt.Errorf("SessionId %#x, want %#x", sid, x.sid)
	}
	var nonce [16]byte
	copy(nonce[:], f[20:36])
	if !bytes.Equal(nonce[16-x.reserved:], make([]byte, x.reserved)) {
		return nil, fmt.Errorf("nonce %x: Reserved bytes are not zero", nonce)
	}
	if x.seen[nonce] {
		return nil, fmt.Errorf("nonce %x used twice", nonce)
	}
	x.seen[nonce] = true
	n := x.s2c.NonceSize()
	plain, err := x.s2c.Open(nil, f[20:20+n], slices.Concat(f[52:], f[4:20]), f[20:52])
	if err != nil {
		return nil, err
	}
	if size := le16.Uint32(f[36:]); int(size) != len(plain) {
		return nil, fmt.Errorf("OriginalMessageSize %d, decrypted %d bytes", size, len(plain))
	}
	return plain, nil
}

// encSetup describes an encrypted logon.
type encSetup struct {
	opts    Options
	dialect uint16
	cipher  uint16   // 3.1.1 cipher to offer; 3.0 and 3.0.2 use AES-128-CCM
	algs    []uint16 // 3.1.1 signing algorithms; nil offers AES-CMAC
}

// encLogon negotiates with encryption, logs alice on and returns the
// client with its keys (not yet encrypting requests) and the logon.
func encLogon(t *testing.T, e encSetup) (*Server, *client, loginResult) {
	t.Helper()
	o := e.opts
	if o.Users == nil {
		o.Users = testUsers
	}
	if o.Shares == nil {
		o.Shares = map[string]fs.FS{"Data": testShare(), "Secret": testShare()}
	}
	o.Credits = 16
	s := mustServer(t, o)
	algs := e.algs
	if algs == nil {
		algs = []uint16{1}
	}
	var ciphers []uint16
	if e.dialect == Dialect311 {
		ciphers = []uint16{e.cipher}
	}
	k, h, nr := tDialCiphers(t, s, e.dialect, 0x44, algs, ciphers)
	if e.dialect == Dialect311 {
		if got := negCipher(t, nr); got != e.cipher {
			t.Fatalf("negotiated cipher %d, want %d", got, e.cipher)
		}
	} else if nr.caps&CapEncryption == 0 {
		t.Fatalf("dialect %#x: Capabilities %#x without ENCRYPTION", e.dialect, nr.caps)
	}
	res := k.logon(login{user: "alice", password: "Wonderland"}, h)
	if res.final.status != 0 {
		t.Fatalf("logon = %#x", res.final.status)
	}
	k.crypt = newTCrypt(t, e.dialect, e.cipher, res, k.sid)
	return s, k, res
}

// negCipher returns the cipher of the SMB2_ENCRYPTION_CAPABILITIES context
// in a 3.1.1 NEGOTIATE response, or 0 without one.
func negCipher(t *testing.T, r negResp) uint16 {
	t.Helper()
	for _, c := range r.contexts {
		if c.typ == 2 {
			if len(c.data) != 4 || le16.Uint16(c.data) != 1 {
				t.Fatalf("encryption context %x: want one cipher", c.data)
			}
			return le16.Uint16(c.data[2:])
		}
	}
	return 0
}

func TestEncryptedSession(t *testing.T) {
	t.Parallel()
	type row struct {
		name string
		e    encSetup
		alg  int // signing algorithm of the final SESSION_SETUP response
	}
	tests := []row{
		{name: "3.0", e: encSetup{dialect: Dialect300}, alg: 1},
		{name: "3.0.2", e: encSetup{dialect: Dialect302}, alg: 1},
	}
	for _, c := range []uint16{CipherAES128CCM, CipherAES128GCM, CipherAES256CCM, CipherAES256GCM} {
		for _, a := range []uint16{SigningHMACSHA256, SigningAESCMAC, SigningAESGMAC} {
			tests = append(tests, row{
				name: fmt.Sprintf("3.1.1 cipher %d signing %d", c, a),
				e:    encSetup{dialect: Dialect311, cipher: c, algs: []uint16{a}},
				alg:  int(a),
			})
		}
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.e.opts.EncryptData = true
			s, k, res := encLogon(t, tc.e)
			r := res.final
			// 3.3.5.5.3 step 10: the flag; step 12: the final response is
			// signed and, as a SESSION_SETUP response, not encrypted.
			if flags, _ := secBuf(t, r); flags != sessionFlagEncryptData {
				t.Errorf("SessionFlags %#x, want ENCRYPT_DATA", flags)
			}
			key, alg := signingKey(tc.e.dialect, tc.alg, res)
			checkSigned(t, alg, key, r.raw)

			k.crypt.on = true
			r = k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`))
			if r.status != 0 || !k.lastEncrypted {
				t.Fatalf("encrypted TREE_CONNECT = %#x, response encrypted %v", r.status, k.lastEncrypted)
			}
			if r.flags&flagSigned != 0 {
				t.Error("encrypted response is also signed")
			}
			k.tid = r.treeID
			// A related compound with placeholder IDs in the later
			// requests (3.3.5.2.1.1 allows them).
			create := k.msg(CommandCreate, createReq{name: `dir\file.txt`, access: genRead, disposition: dispOpen}.body())
			read := related(k.msg(CommandRead, readBody(allFF, 0, 5, 0)))
			closeReq := related(k.msg(CommandClose, closeBody(allFF, 0)))
			for _, m := range [][]byte{read, closeReq} {
				le16.PutUint64(m[40:], ^uint64(0))
				le16.PutUint32(m[36:], ^uint32(0))
			}
			rs := k.compound(create, read, closeReq)
			if len(rs) != 3 || !k.lastEncrypted {
				t.Fatalf("compound: %d responses, encrypted %v", len(rs), k.lastEncrypted)
			}
			for i, p := range rs {
				if p.status != 0 {
					t.Errorf("compound part %d status %#x", i, p.status)
				}
			}
			if !bytes.Contains(rs[1].body, []byte("hello")) {
				t.Errorf("READ body %x, want hello", rs[1].body)
			}
			// Every response nonce so far was new (tCrypt.open checks).
			if len(k.crypt.seen) != 2 {
				t.Errorf("%d distinct response nonces, want 2", len(k.crypt.seen))
			}

			log := s.Requests()
			var encrypted int
			for _, q := range log {
				if q.Encrypted {
					encrypted++
					if q.SignatureOK {
						t.Errorf("encrypted %#x request logged SignatureOK", q.Command)
					}
				}
			}
			if encrypted != 4 {
				t.Errorf("%d requests logged Encrypted, want 4", encrypted)
			}
		})
	}
}

func TestUnencryptedRequestDenied(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		e    encSetup
	}{
		{name: "3.0", e: encSetup{dialect: Dialect300}},
		{name: "3.1.1 AES-256-GCM", e: encSetup{dialect: Dialect311, cipher: CipherAES256GCM}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.e.opts.EncryptData = true
			s, k, _ := encLogon(t, tc.e)
			for _, cmd := range []struct {
				code uint16
				body []byte
			}{
				{code: CommandTreeConnect, body: treeConnectBody(`\\h\Data`)},
				{code: CommandEcho, body: []byte{4, 0, 0, 0}},
			} {
				// 3.3.5.2.9 fails the request; 3.3.4.1.4 still encrypts the
				// response because the session has Session.EncryptData.
				r := k.do(cmd.code, cmd.body)
				if r.status != StatusAccessDenied || !k.lastEncrypted {
					t.Errorf("unencrypted command %#x = %#x, response encrypted %v; want ACCESS_DENIED, encrypted",
						cmd.code, r.status, k.lastEncrypted)
				}
			}
			log := s.Requests()
			if last := log[len(log)-1]; last.Encrypted {
				t.Error("unencrypted request logged as Encrypted")
			}
			// The connection stays open.
			k.crypt.on = true
			if r := k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`)); r.status != 0 {
				t.Errorf("encrypted TREE_CONNECT afterwards = %#x", r.status)
			}
		})
	}
}

func TestEncryptedRequestSignatureIgnored(t *testing.T) {
	t.Parallel()
	s, k, _ := encLogon(t, encSetup{opts: Options{EncryptData: true}, dialect: Dialect311, cipher: CipherAES128CCM})
	k.crypt.on = true
	m := k.msg(CommandEcho, []byte{4, 0, 0, 0})
	m[16] |= flagSigned
	copy(m[48:64], "not a signature!")
	// 3.3.5.2.4: the signature of an encrypted request is not verified.
	if r := decodeResp(t, k.exchange(m)); r.status != 0 {
		t.Fatalf("signed encrypted ECHO = %#x", r.status)
	}
	log := s.Requests()
	if last := log[len(log)-1]; !last.Encrypted || !last.Signed || last.SignatureOK {
		t.Errorf("logged Encrypted %v Signed %v SignatureOK %v, want true, true, false", last.Encrypted, last.Signed, last.SignatureOK)
	}
}

func TestShareEncryption(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		e    encSetup

		// wantDenied: an unencrypted CREATE on the share fails.
		wantDenied bool
	}{
		{name: "3.1.1 AES-128-GCM", e: encSetup{dialect: Dialect311, cipher: CipherAES128GCM}, wantDenied: true},
		{name: "3.0.2", e: encSetup{dialect: Dialect302}, wantDenied: true},
		{name: "3.0.2 server without 3.1.1", e: encSetup{dialect: Dialect302, opts: Options{Dialects: []uint16{Dialect302}}},
			wantDenied: true},
		{name: "3.0.2 server without 3.1.1, AllowUnencrypted",
			e: encSetup{dialect: Dialect302, opts: Options{Dialects: []uint16{Dialect302}, AllowUnencrypted: true}}},
		{name: "3.1.1 AllowUnencrypted", e: encSetup{dialect: Dialect311, cipher: CipherAES256CCM, opts: Options{AllowUnencrypted: true}},
			wantDenied: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.e.opts.EncryptShares = []string{"SECRET"}
			s, k, res := encLogon(t, tc.e)
			if flags, _ := secBuf(t, res.final); flags != 0 {
				t.Errorf("SessionFlags %#x, want 0", flags)
			}
			// TREE_CONNECT itself is not encrypted (3.3.4.1.4).
			r := k.do(CommandTreeConnect, treeConnectBody(`\\h\secret`))
			if r.status != 0 || k.lastEncrypted {
				t.Fatalf("TREE_CONNECT secret = %#x, encrypted %v", r.status, k.lastEncrypted)
			}
			if flags := le16.Uint32(r.body[4:]); flags != shareFlagEncryptData {
				t.Errorf("ShareFlags %#x, want ENCRYPT_DATA", flags)
			}
			secret := r.treeID
			r = k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`))
			if r.status != 0 || le16.Uint32(r.body[4:]) != 0 {
				t.Fatalf("TREE_CONNECT Data = %#x, ShareFlags %#x", r.status, le16.Uint32(r.body[4:]))
			}
			data := r.treeID

			// The plain share works in the clear.
			k.tid = data
			if r, _ := k.open(createReq{name: "dir", access: genRead, disposition: dispOpen}); r.status != 0 || k.lastEncrypted {
				t.Errorf("CREATE on Data = %#x, encrypted %v", r.status, k.lastEncrypted)
			}

			// An unencrypted request on the encrypted share.
			k.tid = secret
			r, _ = k.open(createReq{name: "dir", access: genRead, disposition: dispOpen})
			want := uint32(0)
			if tc.wantDenied {
				want = StatusAccessDenied
			}
			if r.status != want || !k.lastEncrypted {
				t.Errorf("unencrypted CREATE on secret = %#x, encrypted %v; want %#x, encrypted", r.status, k.lastEncrypted, want)
			}

			k.crypt.on = true
			fid := k.mustOpen(`dir\file.txt`, 0)
			if !k.lastEncrypted {
				t.Error("response to encrypted CREATE not encrypted")
			}
			if r := k.do(CommandClose, closeBody(fid, 0)); r.status != 0 {
				t.Errorf("encrypted CLOSE = %#x", r.status)
			}
			_ = s
		})
	}
}

func TestShareEncryptionCloseDenied(t *testing.T) {
	t.Parallel()
	_, k, _ := encLogon(t, encSetup{opts: Options{EncryptShares: []string{"secret"}}, dialect: Dialect311, cipher: CipherAES128GCM})
	k.crypt.on = true
	k.connect("Secret")
	fid := k.mustOpen("dir", 0)
	k.crypt.on = false
	if r := k.do(CommandClose, closeBody(fid, 0)); r.status != StatusAccessDenied {
		t.Errorf("unencrypted CLOSE on secret = %#x, want ACCESS_DENIED", r.status)
	}
	k.crypt.on = true
	if r := k.do(CommandClose, closeBody(fid, 0)); r.status != 0 {
		t.Errorf("encrypted CLOSE = %#x", r.status)
	}
}

func TestClientCannotEncrypt(t *testing.T) {
	t.Parallel()
	setup := func(k *client) resp {
		return k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0))))
	}
	tests := []struct {
		name    string
		opts    Options
		dialect uint16
		caps    uint32
		ciphers []uint16
		want    uint32
	}{
		{name: "2.1", opts: Options{EncryptData: true}, dialect: Dialect210, want: StatusAccessDenied},
		{name: "2.1 AllowUnencrypted", opts: Options{EncryptData: true, AllowUnencrypted: true}, dialect: Dialect210,
			want: StatusMoreProcessingRequired},
		{name: "2.1 server without 3.x", opts: Options{EncryptData: true, Dialects: []uint16{Dialect210}}, dialect: Dialect210,
			want: StatusMoreProcessingRequired},
		{name: "3.0 without CAP_ENCRYPTION", opts: Options{EncryptData: true}, dialect: Dialect300, caps: 0x04,
			want: StatusAccessDenied},
		{name: "3.0 server without AES-128-CCM", opts: Options{EncryptData: true, Ciphers: []uint16{CipherAES128GCM}},
			dialect: Dialect300, caps: 0x44, want: StatusAccessDenied},
		{name: "3.1.1 without cipher context", opts: Options{EncryptData: true}, dialect: Dialect311, caps: 0x44,
			want: StatusAccessDenied},
		{name: "3.1.1 no common cipher", opts: Options{EncryptData: true, Ciphers: []uint16{CipherAES256GCM}},
			dialect: Dialect311, caps: 0x44, ciphers: []uint16{CipherAES128CCM}, want: StatusAccessDenied},
		{name: "3.1.1 cipher without CAP_ENCRYPTION", opts: Options{EncryptData: true}, dialect: Dialect311,
			ciphers: []uint16{CipherAES128CCM}, want: StatusMoreProcessingRequired},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.opts.Credits = 16
			s := mustServer(t, tc.opts)
			k, _, nr := tDialCiphers(t, s, tc.dialect, tc.caps, nil, tc.ciphers)
			if tc.dialect == Dialect300 && nr.caps&CapEncryption != 0 && tc.want == StatusAccessDenied {
				t.Errorf("Capabilities %#x announce encryption", nr.caps)
			}
			if r := setup(k); r.status != tc.want {
				t.Errorf("SESSION_SETUP = %#x, want %#x", r.status, tc.want)
			}
		})
	}
}

func TestEncryptedShareWithoutCipher(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		opts      Options
		dialect   uint16
		want      uint32
		wantFlags uint32
	}{
		{name: "2.1", dialect: Dialect210, want: StatusAccessDenied},
		{name: "2.1 AllowUnencrypted", opts: Options{AllowUnencrypted: true}, dialect: Dialect210},
		{name: "3.0 without CAP_ENCRYPTION", dialect: Dialect300, want: StatusAccessDenied},
		{name: "3.0 AllowUnencrypted", opts: Options{AllowUnencrypted: true}, dialect: Dialect300, wantFlags: shareFlagEncryptData},
		{name: "2.1 server without 3.x", opts: Options{Dialects: []uint16{Dialect210}}, dialect: Dialect210},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.opts.EncryptShares = []string{"Data"}
			tc.opts.Shares = map[string]fs.FS{"Data": testShare()}
			tc.opts.Credits = 16
			s := mustServer(t, tc.opts)
			k := dialClient(t, s, tc.dialect)
			k.login()
			r := k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`))
			if r.status != tc.want {
				t.Fatalf("TREE_CONNECT = %#x, want %#x", r.status, tc.want)
			}
			if r.status != 0 {
				return
			}
			if flags := le16.Uint32(r.body[4:]); flags != tc.wantFlags {
				t.Errorf("ShareFlags %#x, want %#x", flags, tc.wantFlags)
			}
			// Requests on the tree are not denied: the connection cannot
			// encrypt and RejectUnencryptedAccess is off (3.3.5.2.11).
			k.tid = r.treeID
			k.mustOpen("dir", 0)
		})
	}
}

func TestGuestAndAnonymousAreNotEncrypted(t *testing.T) {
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
			s := mustServer(t, Options{
				Credits: 16, EncryptData: true, MapToGuest: true, EncryptShares: []string{"secret"},
				Shares: map[string]fs.FS{"Data": testShare(), "Secret": testShare()},
			})
			k, h, _ := tDialCiphers(t, s, Dialect311, 0x44, nil, []uint16{CipherAES128GCM})
			var flags uint16
			if tc.guest {
				r := k.logon(login{user: "nobody", password: "x"}, h).final
				if r.status != 0 {
					t.Fatalf("guest logon = %#x", r.status)
				}
				flags, _ = secBuf(t, r)
			} else {
				k.login()
				flags = sessionFlagIsNull
			}
			if flags&sessionFlagEncryptData != 0 {
				t.Errorf("SessionFlags %#x set ENCRYPT_DATA", flags)
			}
			r := k.do(CommandTreeConnect, treeConnectBody(`\\h\Data`))
			if r.status != 0 || k.lastEncrypted {
				t.Fatalf("TREE_CONNECT = %#x, encrypted %v", r.status, k.lastEncrypted)
			}
			k.tid = r.treeID
			k.mustOpen("dir", 0)
			if k.lastEncrypted {
				t.Error("CREATE response encrypted")
			}
			// An encrypted share is out of reach: requests must be
			// encrypted and the session has no keys. The refusal goes out
			// in the clear.
			k.connect("secret")
			if r, _ := k.open(createReq{name: "dir", access: genRead, disposition: dispOpen}); r.status != StatusAccessDenied || k.lastEncrypted {
				t.Errorf("CREATE on secret = %#x, encrypted %v", r.status, k.lastEncrypted)
			}
			// 3.3.5.2.1.1 SHOULD<259>: an encrypted request of a guest or
			// anonymous session disconnects.
			x := &tCrypt{sid: k.sid, c2s: tAEAD(t, CipherAES128GCM, make([]byte, 16))}
			if _, err := k.c.Write(frame(x.seal(k.msg(CommandEcho, []byte{4, 0, 0, 0})))); err != nil {
				t.Fatal(err)
			}
			expectClosed(t, k.c)
		})
	}
}

func TestTamperedTransform(t *testing.T) {
	t.Parallel()
	echo := []byte{4, 0, 0, 0}
	tests := []struct {
		name string
		f    func(k *client) []byte
	}{
		{name: "ciphertext bit", f: func(k *client) []byte {
			f := k.crypt.seal(k.msg(CommandEcho, echo))
			f[60] ^= 1
			return f
		}},
		{name: "tag bit", f: func(k *client) []byte {
			f := k.crypt.seal(k.msg(CommandEcho, echo))
			f[4] ^= 0x80
			return f
		}},
		{name: "nonce bit", f: func(k *client) []byte {
			f := k.crypt.seal(k.msg(CommandEcho, echo))
			f[20] ^= 1
			return f
		}},
		{name: "session id bit", f: func(k *client) []byte {
			f := k.crypt.seal(k.msg(CommandEcho, echo))
			f[44] ^= 1
			return f
		}},
		{name: "OriginalMessageSize bit", f: func(k *client) []byte {
			f := k.crypt.seal(k.msg(CommandEcho, echo))
			f[36] ^= 1
			return f
		}},
		{name: "unknown session", f: func(k *client) []byte {
			m := k.msg(CommandEcho, echo)
			return k.crypt.sealRaw(m, u32(len(m)), 1, k.sid+1000)
		}},
		{name: "Flags 0", f: func(k *client) []byte {
			m := k.msg(CommandEcho, echo)
			return k.crypt.sealRaw(m, u32(len(m)), 0, k.sid)
		}},
		{name: "Flags 2", f: func(k *client) []byte {
			m := k.msg(CommandEcho, echo)
			return k.crypt.sealRaw(m, u32(len(m)), 2, k.sid)
		}},
		{name: "OriginalMessageSize mismatch", f: func(k *client) []byte {
			m := k.msg(CommandEcho, echo)
			return k.crypt.sealRaw(m, u32(len(m))+1, 1, k.sid)
		}},
		{name: "header only", f: func(k *client) []byte {
			return k.crypt.seal(k.msg(CommandEcho, echo))[:52]
		}},
		{name: "nested transform", f: func(k *client) []byte {
			return k.crypt.seal(k.crypt.seal(k.msg(CommandEcho, echo)))
		}},
		{name: "compressed inside", f: func(k *client) []byte {
			m := k.msg(CommandEcho, echo)
			copy(m, "\xfcSMB")
			return k.crypt.seal(m)
		}},
		{name: "shorter than a header", f: func(k *client) []byte {
			return k.crypt.seal([]byte("\xfeSMB@\x00"))
		}},
		{name: "header names another session", f: func(k *client) []byte {
			m := k.msg(CommandEcho, echo)
			le16.PutUint64(m[40:], k.sid+1)
			return k.crypt.seal(m)
		}},
		{name: "first request related", f: func(k *client) []byte {
			return k.crypt.seal(related(k.msg(CommandEcho, echo)))
		}},
		{name: "unrelated request of another session", f: func(k *client) []byte {
			a := k.msg(CommandEcho, echo)
			le16.PutUint32(a[20:], u32(len(a)+4))
			a = append(a, 0, 0, 0, 0)
			b := k.msg(CommandEcho, echo)
			le16.PutUint64(b[40:], 0)
			return k.crypt.seal(slices.Concat(a, b))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, k, _ := encLogon(t, encSetup{opts: Options{EncryptData: true}, dialect: Dialect311, cipher: CipherAES128CCM})
			if _, err := k.c.Write(frame(tc.f(k))); err != nil {
				t.Fatal(err)
			}
			expectClosed(t, k.c)
		})
	}
}

func TestTransformWithoutCipher(t *testing.T) {
	t.Parallel()
	_, k := userSession(t, Options{}, Dialect210, login{user: "alice", password: "Wonderland"})
	x := &tCrypt{sid: k.sid, c2s: tAEAD(t, CipherAES128CCM, make([]byte, 16))}
	if _, err := k.c.Write(frame(x.seal(k.msg(CommandEcho, []byte{4, 0, 0, 0})))); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, k.c)
}

func TestMutateWire(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	var flip atomic.Bool
	opts := Options{
		EncryptData: true,
		Mutate: func(m []byte) []byte {
			// Mutate sees the plaintext, before encryption.
			if len(m) >= 64 && le16.Uint16(m[12:]) == CommandEcho {
				le16.PutUint16(m[14:], 77)
			}
			return m
		},
		MutateWire: func(f []byte) []byte {
			calls.Add(1)
			if f[0] != 0xFD {
				panic("MutateWire got a frame that is not a transform")
			}
			if flip.Load() {
				f[10] ^= 1 // the tag
			}
			return f
		},
	}
	_, k, _ := encLogon(t, encSetup{opts: opts, dialect: Dialect311, cipher: CipherAES256GCM})
	if n := calls.Load(); n != 0 {
		t.Errorf("MutateWire called %d times for unencrypted responses", n)
	}
	k.crypt.on = true
	r := k.do(CommandEcho, []byte{4, 0, 0, 0})
	if r.status != 0 || r.credits != 77 {
		t.Errorf("ECHO = %#x, credits %d; want 0 and 77 from Mutate", r.status, r.credits)
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("MutateWire called %d times, want 1", n)
	}
	flip.Store(true)
	raw := roundTrip(t, k.c, k.crypt.seal(k.msg(CommandEcho, []byte{4, 0, 0, 0})))
	if _, err := k.crypt.open(raw); err == nil {
		t.Error("response with a flipped tag bit decrypted")
	}
}

func TestEncryptionOptions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		ciphers []uint16
		wantErr bool
	}{
		{name: "all four", ciphers: []uint16{1, 2, 3, 4}},
		{name: "empty", ciphers: []uint16{}},
		{name: "zero", ciphers: []uint16{0}, wantErr: true},
		{name: "five", ciphers: []uint16{2, 5}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Options{Ciphers: tc.ciphers}.resolved()
			if (err != nil) != tc.wantErr {
				t.Errorf("resolved() error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

// TestSealerKeys checks newSealer's key choice against the client's
// derivation: what the server encrypts the client decrypts, and the
// other way round, for each dialect and cipher.
func TestSealerKeys(t *testing.T) {
	t.Parallel()
	exported := []byte("0123456789abcdef")
	preauth := bytes.Repeat([]byte{7}, 64)
	tests := []struct {
		dialect, cipher uint16
	}{
		{Dialect300, 0}, {Dialect302, CipherAES256GCM}, // 3.0.x ignores the cipher: AES-128-CCM
		{Dialect311, CipherAES128CCM}, {Dialect311, CipherAES128GCM},
		{Dialect311, CipherAES256CCM}, {Dialect311, CipherAES256GCM},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%#x/%d", tc.dialect, tc.cipher), func(t *testing.T) {
			t.Parallel()
			srv := newSealer(tc.dialect, tc.cipher, exported, preauth)
			x := newTCrypt(t, tc.dialect, tc.cipher, loginResult{exported: exported, preauth: preauth}, 9)
			if srv.cipher != x.cipherID {
				t.Fatalf("server cipher %d, client %d", srv.cipher, x.cipherID)
			}
			wantLen := 16
			if tc.cipher >= 3 && tc.dialect == Dialect311 {
				wantLen = 32
			}
			if len(x.keys[0]) != wantLen || len(x.keys[1]) != wantLen {
				t.Fatalf("key lengths %d and %d, want %d", len(x.keys[0]), len(x.keys[1]), wantLen)
			}
			msg := []byte("an SMB2 message of some length, not block aligned")
			plain, err := x.open(srv.seal(9, msg))
			if err != nil || !bytes.Equal(plain, msg) {
				t.Fatalf("client open of server seal = %q, %v", plain, err)
			}
			back, ok := srv.open(x.seal(msg))
			if !ok || !bytes.Equal(back, msg) {
				t.Fatalf("server open of client seal = %q, %v", back, ok)
			}
		})
	}
}

// TestKDFEncryptionKeys checks kdfBits for the encryption labels of
// [MS-SMB2] 3.3.5.5.3 step 11 against OpenSSL 4.1's KBKDF, run in the
// way TestKDF describes with -keylen 16 or 32:
//
//	openssl kdf -keylen 32 -kdfopt mac:HMAC -kdfopt digest:SHA2-256 \
//	  -kdfopt hexkey:000102030405060708090a0b0c0d0e0f \
//	  -kdfopt hexsalt:<label> -kdfopt hexinfo:<context> -kdfopt mode:COUNTER KBKDF
//
// OpenSSL encodes L as 8 times keylen, so keylen 32 gives L = 256.
func TestKDFEncryptionKeys(t *testing.T) {
	t.Parallel()
	key := unhex(t, "000102030405060708090a0b0c0d0e0f")
	ctx64 := make([]byte, 64)
	for i := range ctx64 {
		ctx64[i] = byte(i)
	}
	tests := []struct {
		name           string
		label, context []byte
		bits           int
		want           string
	}{
		{name: "3.0 ServerOut", label: []byte("SMB2AESCCM\x00"), context: []byte("ServerOut\x00"), bits: 128,
			want: "95d8b55c852cd25349994b3842fa4105"},
		{name: "3.0 ServerIn", label: []byte("SMB2AESCCM\x00"), context: []byte("ServerIn \x00"), bits: 128,
			want: "8e21f3cae16d07d84c03d74467f57878"},
		{name: "3.1.1 S2C 128", label: []byte("SMBS2CCipherKey\x00"), context: ctx64, bits: 128,
			want: "99676aedfbfd18e61ca5bb60d502e8f2"},
		{name: "3.1.1 C2S 128", label: []byte("SMBC2SCipherKey\x00"), context: ctx64, bits: 128,
			want: "f1b6250ca4d9f8877e41071f59228ce4"},
		{name: "3.1.1 S2C 256", label: []byte("SMBS2CCipherKey\x00"), context: ctx64, bits: 256,
			want: "7a55e2deed408102591fdea4192f54895bd7e4c879d11927493898b42c8a9ccd"},
		{name: "3.1.1 C2S 256", label: []byte("SMBC2SCipherKey\x00"), context: ctx64, bits: 256,
			want: "d09c44a545f554240ddf8ac2777570de0f590e402196d1006261f7448076384d"},
	}
	for _, tc := range tests {
		if got := kdfBits(key, tc.label, tc.context, tc.bits); !bytes.Equal(got, unhex(t, tc.want)) {
			t.Errorf("%s: kdfBits = %x, want %s", tc.name, got, tc.want)
		}
		if got := tKDFBits(key, string(tc.label[:len(tc.label)-1])+"\x00", string(tc.context), tc.bits); !bytes.Equal(got, unhex(t, tc.want)) {
			t.Errorf("%s: tKDFBits = %x, want %s", tc.name, got, tc.want)
		}
	}
}
