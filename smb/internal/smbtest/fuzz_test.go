package smbtest

import (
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
			_, _ = c.handleFrame(msg, i)
		}
	})
}
