package smbtest

import (
	"bytes"
	"io/fs"
	"slices"
	"testing"
	"time"
)

// FuzzAuthTokens feeds arbitrary bytes to the SPNEGO and NTLM decoders,
// which read untrusted client input.
func FuzzAuthTokens(f *testing.F) {
	f.Add(initToken([][]byte{ntlmOID}, ntlmNegotiate(0)))
	f.Add(respToken(ntlmAuthenticate([]byte{0}, nil, "")))
	f.Add(ntlmAuthenticate(make([]byte, 24), make([]byte, 24), "user"))
	neg := ntlmNegotiate(0)
	chal, err := ntlmChallenge(neg, time.Time{})
	if err != nil {
		f.Fatal(err)
	}
	x := ntlmExchange{negotiate: neg, challenge: chal}
	opts := &Options{Users: map[string]string{"user": "pw"}}
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseInitialToken(b)
		_, _, _ = parseNegTokenResp(b)
		_, _ = ntlmChallenge(b, time.Time{})
		_, _ = ntlmIsAnonymous(b)
		_ = x.authenticate(b, opts)
		_, _, _ = avPairs(b, avFlags)
	})
}

// FuzzFrame runs arbitrary request frames through a negotiated, logged-on
// connection with a tree connect and an open directory.
func FuzzFrame(f *testing.F) {
	f.Add(createReq{name: `dir\file.txt`, access: genRead, disposition: dispOpen}.body(), CommandCreate)
	f.Add(queryDirBody(0x25, 1, allFF, "*", 4096), CommandQueryDirectory)
	f.Add(queryInfoBody(1, 18, allFF, 4096), CommandQueryInfo)
	f.Add(ioctlBody(0x000900A8, allFF, 4096, 1), CommandIoctl)
	f.Add(sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0))), CommandSessionSetup)
	f.Fuzz(func(t *testing.T, body []byte, cmd uint16) {
		o, err := Options{Shares: map[string]fs.FS{"data": testShare()}}.resolved()
		if err != nil {
			t.Fatal(err)
		}
		s := &Server{opts: o}
		c := &conn{s: s, negotiated: true, dialect: Dialect311, sessions: map[uint64]*session{}}
		c.win = window{lo: 1, hi: 100, used: map[uint64]bool{}}
		sess := &session{id: 7, valid: true, trees: map[uint32]*tree{}, opens: map[uint64]*open{}}
		sess.trees[1] = &tree{id: 1, server: "h", share: "data", fsys: o.Shares["data"]}
		sess.opens[2] = &open{persistent: 2, volatile: 2, tree: sess.trees[1], path: "dir", isDir: true, granted: maximalAccess}
		c.sessions[7] = sess
		for i, related := range []bool{false, true} {
			m := hdr(cmd%0x13, 0, uint64(1+i))
			le16.PutUint32(m[36:], 1)
			le16.PutUint64(m[40:], 7)
			if related {
				m[16] |= flagRelated
			}
			first := slices.Concat(m, body)
			for len(first)%8 != 0 {
				first = append(first, 0)
			}
			msg := first
			if related {
				prev := append(hdr(CommandCreate, 0, 1), createReq{name: "dir", access: genRead, disposition: dispOpen}.body()...)
				le16.PutUint32(prev[36:], 1)
				le16.PutUint64(prev[40:], 7)
				for len(prev)%8 != 0 {
					prev = append(prev, 0)
				}
				le16.PutUint32(prev[20:], u32(len(prev)))
				le16.PutUint64(first[24:], 3)
				msg = slices.Concat(prev, first)
			}
			_, _, _ = c.handleFrame(msg, i, nil)
		}
	})
}

// FuzzTransform runs arbitrary frames through the TRANSFORM_HEADER decoder
// of a 3.1.1 connection with an encrypting user session, and arbitrary
// plaintext, correctly encrypted, through the checks and request handling
// behind it.
func FuzzTransform(f *testing.F) {
	exported := []byte("0123456789abcdef")
	preauth := make([]byte, 64)
	echo := hdr(CommandEcho, 0, 1)
	le16.PutUint64(echo[40:], 7)
	echo = append(echo, 4, 0, 0, 0)
	for _, cipherID := range []uint16{CipherAES128CCM, CipherAES128GCM, CipherAES256CCM, CipherAES256GCM} {
		client := clientSealer(newSealer(Dialect311, cipherID, exported, preauth))
		f.Add(client.seal(7, echo), cipherID)
		f.Add(echo, cipherID)
	}
	f.Fuzz(func(t *testing.T, b []byte, cipherID uint16) {
		cipherID = cipherID%4 + 1
		o, err := Options{Shares: map[string]fs.FS{"data": testShare()}, EncryptShares: []string{"data"}}.resolved()
		if err != nil {
			t.Fatal(err)
		}
		srv := newSealer(Dialect311, cipherID, exported, preauth)
		client := clientSealer(srv)
		s := &Server{opts: o}
		c := &conn{s: s, negotiated: true, dialect: Dialect311, cipher: cipherID, sessions: map[uint64]*session{}}
		c.win = window{lo: 1, hi: 100, used: map[uint64]bool{}}
		sess := &session{id: 7, valid: true, trees: map[uint32]*tree{}, opens: map[uint64]*open{}, sealer: srv, encryptData: true}
		sess.trees[1] = &tree{id: 1, server: "h", share: "data", fsys: o.Shares["data"], encrypt: true}
		c.sessions[7] = sess

		// Arbitrary bytes as the transform frame.
		if plain, tsess, ok := c.openTransform(b); ok {
			_, _, _ = c.handleFrame(plain, 0, tsess)
		}
		// Arbitrary bytes as the encrypted message.
		if plain, tsess, ok := c.openTransform(client.seal(7, b)); ok {
			if !bytes.Equal(plain, b) {
				t.Fatalf("decrypted %x, sealed %x", plain, b)
			}
			_, _, _ = c.handleFrame(plain, 1, tsess)
		}
	})
}

// clientSealer returns a sealer with s's keys swapped, which seals what s
// opens.
func clientSealer(s *sealer) *sealer {
	return &sealer{cipher: s.cipher, enc: s.dec, dec: s.enc}
}

// FuzzCCM checks that CCM opens what it seals and never accepts a changed
// message.
func FuzzCCM(f *testing.F) {
	f.Add([]byte("message"), []byte("additional data"), uint8(0))
	f.Add([]byte{}, []byte{}, uint8(3))
	a := newAEAD(CipherAES128CCM, []byte("0123456789abcdef"))
	nonce := []byte("eleven-byte")
	f.Fuzz(func(t *testing.T, msg, ad []byte, flip uint8) {
		sealed := a.Seal(nil, nonce, msg, ad)
		plain, err := a.Open(nil, nonce, sealed, ad)
		if err != nil || !bytes.Equal(plain, msg) {
			t.Fatalf("Open(Seal(%x)) = %x, %v", msg, plain, err)
		}
		bad := bytes.Clone(sealed)
		bad[int(flip)%len(bad)] ^= 1 << (flip % 8)
		if _, err := a.Open(nil, nonce, bad, ad); err == nil {
			t.Fatal("Open accepted a flipped bit")
		}
		_, _ = a.Open(nil, nonce, msg, ad) // arbitrary input
	})
}

// FuzzRPC writes arbitrary bytes to a srvsvc pipe, before and after a
// bind, and feeds them to the NetrShareEnum decoder. Every PDU the server
// queues must carry its own length and fit the negotiated fragment size.
func FuzzRPC(f *testing.F) {
	bind := tBind(11, 1, 4280, 100, tCtx{abstract: tSyntax(f, tSrvsvcUUID, 3, 0), transfers: [][]byte{tSyntax(f, tNDRUUID, 2, 0)}})
	f.Add(bind, true)
	f.Add(tRequest(2, 3, 0, 15, tEnumStub(`\\h`, 1, true)), true)
	f.Add(tRequest(2, 1, 0, 15, tEnumStub("", 1, false)), true)
	f.Add(tEnumStub(`\\server`, 2, false), false)
	f.Fuzz(func(t *testing.T, b []byte, bound bool) {
		o, err := Options{Shares: map[string]fs.FS{"data": testShare()}, RPCMaxFrag: 64}.resolved()
		if err != nil {
			t.Fatal(err)
		}
		c := &conn{s: &Server{opts: o}}
		op := &open{pipe: &pipe{}}
		if bound {
			c.pipeWrite(op, bind)
		}
		c.pipeWrite(op, b)
		c.pipeWrite(op, b)
		for _, m := range slices.Concat([][]byte{op.pipe.cur}, op.pipe.out) {
			if len(m) == 0 {
				continue
			}
			if len(m) < 16 || int(le16.Uint16(m[8:])) != len(m) || len(m) > 4280 {
				t.Fatalf("queued PDU %x", m)
			}
			if m[2] == 2 && len(m) > 64 {
				t.Fatalf("response fragment of %d bytes over RPCMaxFrag", len(m))
			}
		}
		_, _ = decodeShareEnum(b)
	})
}
