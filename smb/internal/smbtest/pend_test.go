package smbtest

import (
	"bytes"
	"io/fs"
	"slices"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// send writes one request frame, encrypted if k.crypt.on.
func (k *client) send(m []byte) {
	k.t.Helper()
	if k.crypt != nil && k.crypt.on {
		m = k.crypt.seal(m)
	}
	if _, err := k.c.Write(frame(m)); err != nil {
		k.t.Fatalf("Write: %v", err)
	}
}

// recv reads one response, decrypting it if it came in a TRANSFORM_HEADER.
func (k *client) recv() resp {
	k.t.Helper()
	raw, err := readFrame(k.c)
	if err != nil {
		k.t.Fatalf("reading response: %v", err)
	}
	k.lastEncrypted = len(raw) > 0 && raw[0] == 0xFD
	if k.lastEncrypted {
		if k.crypt == nil {
			k.t.Fatal("encrypted response without session keys")
		}
		if raw, err = k.crypt.open(raw); err != nil {
			k.t.Fatalf("decrypting response: %v", err)
		}
	}
	return decodeResp(k.t, raw)
}

// asyncID returns the AsyncId of an ASYNC response header (2.2.1.1).
func (r resp) asyncID() uint64 {
	return le16.Uint64(r.raw[32:])
}

// cancelMsg builds a CANCEL request (2.2.30) for the client's session that
// names its target by MessageId mid, or by AsyncId when async is non-zero.
// It is signed if the client signs.
func (k *client) cancelMsg(mid, async uint64) []byte {
	m := hdr(CommandCancel, 0, mid)
	le16.PutUint16(m[14:], 0) // CreditRequest
	if async != 0 {
		le16.PutUint32(m[16:], flagAsyncCommand)
		le16.PutUint64(m[32:], async)
	} else {
		le16.PutUint32(m[36:], k.tid)
	}
	le16.PutUint64(m[40:], k.sid)
	m = append(m, 4, 0, 0, 0)
	if k.signKey != nil {
		tSignMsg(k.signAlg, k.signKey, m)
	}
	return m
}

// checkInterim checks an interim response (3.3.4.2) to the request with
// MessageId mid and returns its AsyncId.
func checkInterim(t *testing.T, r resp, cmd uint16, mid uint64) uint64 {
	t.Helper()
	if r.status != StatusPending || r.command != cmd || r.messageID != mid {
		t.Fatalf("interim response: status %#x command %#x MessageId %d, want STATUS_PENDING, %#x, %d",
			r.status, r.command, r.messageID, cmd, mid)
	}
	if r.flags&flagAsyncCommand == 0 || r.asyncID() == 0 {
		t.Fatalf("interim response: flags %#x AsyncId %d, want ASYNC and a non-zero AsyncId", r.flags, r.asyncID())
	}
	if r.credits == 0 {
		t.Error("interim response grants no credits")
	}
	if r.flags&flagSigned != 0 {
		t.Error("interim response is signed")
	}
	if _, data := r.errData(t); len(data) != 0 {
		t.Errorf("interim ErrorData %x, want none", data)
	}
	return r.asyncID()
}

// checkFinal checks the final async response to the request with MessageId
// mid and AsyncId async.
func checkFinal(t *testing.T, r resp, cmd uint16, mid, async uint64, status uint32) {
	t.Helper()
	if r.status != status || r.command != cmd || r.messageID != mid {
		t.Fatalf("final response: status %#x command %#x MessageId %d, want %#x, %#x, %d",
			r.status, r.command, r.messageID, status, cmd, mid)
	}
	if r.flags&flagAsyncCommand == 0 || r.asyncID() != async {
		t.Errorf("final response: flags %#x AsyncId %d, want ASYNC and %d", r.flags, r.asyncID(), async)
	}
	if r.credits != 0 {
		t.Errorf("final response grants %d credits, want 0", r.credits)
	}
}

// pendReads pends READ requests at Offset 0 by d and any other READ
// forever; other commands are answered at once.
func pendReads(d time.Duration) func(Request) time.Duration {
	return func(r Request) time.Duration {
		switch {
		case r.Command != CommandRead:
			return 0
		case r.Offset == 0:
			return d
		}
		return -1
	}
}

func TestPendDelay(t *testing.T) {
	t.Parallel()
	for _, dialect := range []uint16{Dialect202, Dialect210, Dialect302, Dialect311} {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			_, k := openSession(t, Options{Pend: pendReads(300 * time.Millisecond)}, dialect)
			fid := k.mustOpen(`dir\file.txt`, 0)
			mid := k.mid
			k.send(k.msg(CommandRead, readBody(fid, 0, 5, 0)))
			async := checkInterim(t, k.recv(), CommandRead, mid)

			// The connection is served while the READ is pending.
			if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.status != 0 || r.command != CommandEcho {
				t.Fatalf("ECHO while a READ is pending = status %#x command %#x", r.status, r.command)
			}
			r := k.recv()
			checkFinal(t, r, CommandRead, mid, async, 0)
			if r.sessionID != k.sid {
				t.Errorf("final response SessionId %#x, want %#x", r.sessionID, k.sid)
			}
			if len(r.body) < 16 || string(r.body[16:]) != "hello" {
				t.Errorf("final READ body %x, want the data hello", r.body)
			}

			// Each pended request gets its own AsyncId.
			mid = k.mid
			k.send(k.msg(CommandRead, readBody(fid, 0, 5, 0)))
			next := checkInterim(t, k.recv(), CommandRead, mid)
			if next == async {
				t.Errorf("second pended request reuses AsyncId %d", async)
			}
			checkFinal(t, k.recv(), CommandRead, mid, next, 0)
		})
	}
}

// lastCancel returns the last CANCEL request in the server's log.
func lastCancel(t *testing.T, s *Server) Request {
	t.Helper()
	rs := s.Requests()
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i].Command == CommandCancel {
			return rs[i]
		}
	}
	t.Fatal("no CANCEL request logged")
	return Request{}
}

func TestPendCancel(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		delay   time.Duration // Pend result for the READ
		byAsync bool          // name the target by AsyncId
		miss    func(k *client, mid, async uint64) []byte
	}{
		{name: "by MessageId", delay: -1},
		{name: "by AsyncId", delay: -1, byAsync: true},
		{name: "by MessageId before the delay", delay: time.Hour},
		{name: "by AsyncId before the delay", delay: time.Hour, byAsync: true},
		{
			name: "unknown MessageId", delay: -1,
			miss: func(k *client, mid, _ uint64) []byte { return k.cancelMsg(mid+100, 0) },
		},
		{
			name: "unknown AsyncId", delay: -1,
			miss: func(k *client, _, async uint64) []byte { return k.cancelMsg(0, async+100) },
		},
		{
			name: "other session", delay: -1,
			miss: func(k *client, mid, _ uint64) []byte {
				m := k.cancelMsg(mid, 0)
				le16.PutUint64(m[40:], k.sid+1)
				return m
			},
		},
		{
			name: "AsyncId named by MessageId", delay: -1,
			miss: func(k *client, _, async uint64) []byte { return k.cancelMsg(async, 0) },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{Pend: func(r Request) time.Duration {
				if r.Command == CommandRead {
					return tc.delay
				}
				return 0
			}}, Dialect311)
			fid := k.mustOpen(`dir\file.txt`, 0)
			mid := k.mid
			k.send(k.msg(CommandRead, readBody(fid, 0, 5, 0)))
			async := checkInterim(t, k.recv(), CommandRead, mid)

			if tc.miss != nil {
				// A CANCEL that finds nothing gets no response and leaves
				// the request pending.
				k.send(tc.miss(k, mid, async))
				if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.command != CommandEcho {
					t.Fatalf("after a CANCEL that names no request: response to command %#x status %#x, want the ECHO", r.command, r.status)
				}
			}
			target := uint64(0)
			if tc.byAsync {
				target = async
			}
			k.send(k.cancelMsg(mid, target))
			checkFinal(t, k.recv(), CommandRead, mid, async, StatusCancelled)

			c := lastCancel(t, s)
			if c.MessageID != mid || c.AsyncID != target || c.SessionID != k.sid {
				t.Errorf("logged CANCEL: MessageId %d AsyncId %d SessionId %#x, want %d, %d, %#x",
					c.MessageID, c.AsyncID, c.SessionID, mid, target, k.sid)
			}
			// A second CANCEL of the same request finds nothing.
			k.send(k.cancelMsg(mid, target))
			if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.command != CommandEcho || r.status != 0 {
				t.Errorf("after the CANCEL: response to command %#x status %#x, want the ECHO", r.command, r.status)
			}
		})
	}
}

// TestCancelAfterCompletion checks that a CANCEL for a request that has
// already been answered is ignored.
func TestCancelAfterCompletion(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{Pend: pendReads(time.Millisecond)}, Dialect311)
	fid := k.mustOpen(`dir\file.txt`, 0)
	mid := k.mid
	k.send(k.msg(CommandRead, readBody(fid, 0, 5, 0)))
	async := checkInterim(t, k.recv(), CommandRead, mid)
	checkFinal(t, k.recv(), CommandRead, mid, async, 0)
	k.send(k.cancelMsg(mid, async))
	k.send(k.cancelMsg(mid, 0))
	if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.command != CommandEcho {
		t.Errorf("response to command %#x status %#x, want the ECHO", r.command, r.status)
	}
}

// TestPendSkipped checks the requests that Pend is not asked about or that
// are answered normally despite it.
func TestPendSkipped(t *testing.T) {
	t.Parallel()
	always := func(Request) time.Duration { return -1 }
	t.Run("SESSION_SETUP", func(t *testing.T) {
		t.Parallel()
		s := mustServer(t, Options{Pend: always, Credits: 8})
		k := dialClient(t, s, Dialect311)
		k.login() // fails unless both legs are answered synchronously
	})
	t.Run("compound", func(t *testing.T) {
		t.Parallel()
		_, k := openSession(t, Options{Pend: func(r Request) time.Duration {
			if r.Command == CommandEcho {
				return -1
			}
			return 0
		}}, Dialect311)
		rs := k.compound(k.msg(CommandEcho, []byte{4, 0, 0, 0}), k.msg(CommandEcho, []byte{4, 0, 0, 0}))
		for i, r := range rs {
			if r.status != 0 || r.flags&flagAsyncCommand != 0 {
				t.Errorf("compounded ECHO %d: status %#x flags %#x, want a synchronous success", i, r.status, r.flags)
			}
		}
	})
	t.Run("Fail", func(t *testing.T) {
		t.Parallel()
		_, k := openSession(t, Options{
			Pend: pendReads(-1),
			Fail: func(r Request) uint32 {
				if r.Command == CommandRead {
					return StatusAccessDenied
				}
				return 0
			},
		}, Dialect311)
		fid := k.mustOpen(`dir\file.txt`, 0)
		if r := k.do(CommandRead, readBody(fid, 0, 5, 0)); r.status != StatusAccessDenied || r.flags&flagAsyncCommand != 0 {
			t.Errorf("failed READ: status %#x flags %#x, want a synchronous STATUS_ACCESS_DENIED", r.status, r.flags)
		}
	})
	t.Run("zero", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		var asked []uint16
		_, k := openSession(t, Options{Pend: func(r Request) time.Duration {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, r.Command)
			return 0
		}}, Dialect311)
		if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.status != 0 || r.flags&flagAsyncCommand != 0 {
			t.Errorf("ECHO: status %#x flags %#x", r.status, r.flags)
		}
		mu.Lock()
		defer mu.Unlock()
		if want := []uint16{CommandTreeConnect, CommandEcho}; !slices.Equal(asked, want) {
			t.Errorf("Pend asked about commands %#x, want %#x", asked, want)
		}
	})
}

func TestPendSigned(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		dialect uint16
		alg     uint16
	}{
		{name: "2.1 HMAC-SHA256", dialect: Dialect210, alg: SigningHMACSHA256},
		{name: "3.0.2 AES-CMAC", dialect: Dialect302, alg: SigningAESCMAC},
		{name: "3.1.1 AES-CMAC", dialect: Dialect311, alg: SigningAESCMAC},
		{name: "3.1.1 AES-GMAC", dialect: Dialect311, alg: SigningAESGMAC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{
				Users:   testUsers,
				Shares:  map[string]fs.FS{"Data": testShare()},
				Credits: 16,
				Pend:    pendReads(50 * time.Millisecond),
			})
			k, h := tDial(t, s, tc.dialect, []uint16{tc.alg})
			res := k.logon(login{user: "alice", password: "Wonderland"}, h)
			if res.final.status != 0 {
				t.Fatalf("logon = %#x", res.final.status)
			}
			k.signKey, k.signAlg = signingKey(tc.dialect, int(tc.alg), res)
			k.connect("data")
			fid := k.mustOpen(`dir\file.txt`, 0)

			// Delayed: unsigned interim, signed final.
			mid := k.mid
			k.send(k.msg(CommandRead, readBody(fid, 0, 5, 0)))
			async := checkInterim(t, k.recv(), CommandRead, mid)
			r := k.recv()
			checkFinal(t, r, CommandRead, mid, async, 0)
			checkSigned(t, k.signAlg, k.signKey, r.raw)

			// Forever, then a signed CANCEL. One with a bad signature is
			// logged as such and ignored.
			mid = k.mid
			k.send(k.msg(CommandRead, readBody(fid, 1, 4, 0)))
			async = checkInterim(t, k.recv(), CommandRead, mid)
			bad := k.cancelMsg(mid, 0)
			bad[50] ^= 1
			k.send(bad)
			if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.command != CommandEcho {
				t.Fatalf("after a badly signed CANCEL: response to command %#x status %#x, want the ECHO", r.command, r.status)
			}
			if c := lastCancel(t, s); !c.Signed || c.SignatureOK {
				t.Errorf("CANCEL with a bad signature logged as Signed %v SignatureOK %v", c.Signed, c.SignatureOK)
			}
			k.send(k.cancelMsg(mid, async))
			r = k.recv()
			checkFinal(t, r, CommandRead, mid, async, StatusCancelled)
			checkSigned(t, k.signAlg, k.signKey, r.raw)
			if c := lastCancel(t, s); !c.SignatureOK || c.AsyncID != async || c.MessageID != mid {
				t.Errorf("signed CANCEL logged as SignatureOK %v AsyncId %d MessageId %d, want true, %d, %d",
					c.SignatureOK, c.AsyncID, c.MessageID, async, mid)
			}
		})
	}
}

func TestPendEncrypted(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		e    encSetup
	}{
		{name: "3.0 AES-128-CCM", e: encSetup{dialect: Dialect300}},
		{name: "3.1.1 AES-128-GCM", e: encSetup{dialect: Dialect311, cipher: CipherAES128GCM}},
		{name: "3.1.1 AES-256-CCM", e: encSetup{dialect: Dialect311, cipher: CipherAES256CCM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.e.opts = Options{EncryptData: true, Pend: pendReads(50 * time.Millisecond)}
			s, k, _ := encLogon(t, tc.e)
			k.crypt.on = true
			k.connect("data")
			fid := k.mustOpen(`dir\file.txt`, 0)

			mid := k.mid
			k.send(k.msg(CommandRead, readBody(fid, 0, 5, 0)))
			async := checkInterim(t, k.recv(), CommandRead, mid)
			if !k.lastEncrypted {
				t.Error("interim response is not encrypted")
			}
			r := k.recv()
			checkFinal(t, r, CommandRead, mid, async, 0)
			if !k.lastEncrypted || r.flags&flagSigned != 0 {
				t.Errorf("final response: encrypted %v, flags %#x; want encrypted and unsigned", k.lastEncrypted, r.flags)
			}

			mid = k.mid
			k.send(k.msg(CommandRead, readBody(fid, 1, 4, 0)))
			async = checkInterim(t, k.recv(), CommandRead, mid)
			k.send(k.cancelMsg(0, async))
			checkFinal(t, k.recv(), CommandRead, mid, async, StatusCancelled)
			if !k.lastEncrypted {
				t.Error("STATUS_CANCELLED response is not encrypted")
			}
			if c := lastCancel(t, s); !c.Encrypted || c.AsyncID != async {
				t.Errorf("CANCEL logged as Encrypted %v AsyncId %d, want true and %d", c.Encrypted, c.AsyncID, async)
			}
		})
	}
}

// TestPendClose checks that Server.Close returns with requests pending,
// which means the goroutines waiting on them have returned (Close waits
// for every server goroutine), and that the client gets no final response.
func TestPendClose(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		closeClient bool // the client hangs up first
	}{
		{name: "server closes"},
		{name: "client hangs up", closeClient: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{Pend: pendReads(time.Hour)}, Dialect311)
			fid := k.mustOpen(`dir\file.txt`, 0)
			for off := range uint64(3) {
				mid := k.mid
				k.send(k.msg(CommandRead, readBody(fid, off, 1, 0)))
				checkInterim(t, k.recv(), CommandRead, mid)
			}
			if tc.closeClient {
				_ = k.c.Close()
			}
			done := make(chan error, 1)
			go func() { done <- s.Close() }()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Close did not return with requests pending")
			}
			if !tc.closeClient {
				expectClosed(t, k.c)
			}
		})
	}
}

func TestMaxCredits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		credits    uint16
		max        uint16
		negotiate  uint16 // credits granted by the NEGOTIATE response
		next       uint16 // credits granted by the response to the first request
		pastWindow bool   // then send a request just past the window
	}{
		{name: "defaults", negotiate: 1, next: 1},
		{name: "Credits under the cap", credits: 5, negotiate: 5, next: 5},
		{name: "Credits over the cap", credits: 100, max: 20, negotiate: 20, next: 1, pastWindow: true},
		{name: "partial grant", credits: 3, max: 4, negotiate: 3, next: 2, pastWindow: true},
		{name: "default cap", credits: 9000, negotiate: 8192, next: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: tc.credits, MaxCredits: tc.max})
			c := mustDial(t, s)
			neg := decodeResp(t, roundTrip(t, c, negReq{dialects: []uint16{Dialect311}, contexts: []testContext{preauthCtx(1)}}.build()))
			if neg.status != 0 || neg.credits != tc.negotiate {
				t.Fatalf("NEGOTIATE: status %#x, %d credits, want %d", neg.status, neg.credits, tc.negotiate)
			}
			k := &client{t: t, c: c, dialect: Dialect311, mid: 1}
			r := k.do(CommandSessionSetup, sessionSetupBody(initToken([][]byte{ntlmOID}, ntlmNegotiate(0))))
			if r.credits != tc.next {
				t.Errorf("SESSION_SETUP grants %d credits, want %d", r.credits, tc.next)
			}
			if !tc.pastWindow {
				return
			}
			// The client now holds MaxCredits IDs: k.mid to k.mid+max-1.
			k.mid += uint64(max(tc.max, 1))
			if _, err := c.Write(frame(k.msg(CommandEcho, []byte{4, 0, 0, 0}))); err != nil {
				t.Fatalf("Write: %v", err)
			}
			expectClosed(t, c)
		})
	}
}

// hugeShare holds a 1 MiB file and a directory with enough entries to fill
// more than 64 KiB of directory listing.
func hugeShare() fstest.MapFS {
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
	m := fstest.MapFS{"huge.bin": {Data: data, ModTime: testTime}}
	for i := range 2000 {
		m["many/"+string(rune('a'+i%26))+string(rune('a'+i/26%26))+string(rune('a'+i/676))+".long-file-name.txt"] = &fstest.MapFile{Data: []byte("x")}
	}
	return m
}

// TestMultiCreditLarge sends READ and QUERY_DIRECTORY requests above 64 KiB
// on a LARGE_MTU 3.1.1 connection; 3.3.5.2.5 requires a CreditCharge that
// covers them, one credit per 64 KiB.
func TestMultiCreditLarge(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		cmd    uint16
		n      uint32
		charge uint16
		want   uint32
	}{
		{name: "READ 1 MiB", cmd: CommandRead, n: 1 << 20, charge: 16},
		{name: "READ 1 MiB charge 17", cmd: CommandRead, n: 1 << 20, charge: 17},
		{name: "READ 1 MiB charge 15", cmd: CommandRead, n: 1 << 20, charge: 15, want: StatusInvalidParameter},
		{name: "READ 1 MiB charge 0", cmd: CommandRead, n: 1 << 20, want: StatusInvalidParameter},
		{name: "READ over MaxReadSize", cmd: CommandRead, n: 1<<20 + 1, charge: 17, want: StatusInvalidParameter},
		{name: "QUERY_DIRECTORY 128 KiB", cmd: CommandQueryDirectory, n: 128 << 10, charge: 2},
		{name: "QUERY_DIRECTORY 1 MiB", cmd: CommandQueryDirectory, n: 1 << 20, charge: 16},
		{name: "QUERY_DIRECTORY 128 KiB charge 1", cmd: CommandQueryDirectory, n: 128 << 10, charge: 1, want: StatusInvalidParameter},
		{name: "QUERY_DIRECTORY 128 KiB charge 0", cmd: CommandQueryDirectory, n: 128 << 10, want: StatusInvalidParameter},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mustServer(t, Options{Credits: 64, Shares: map[string]fs.FS{"data": hugeShare()}})
			k := &client{t: t, c: mustDial(t, s), dialect: Dialect311}
			req := negReq{dialects: []uint16{Dialect311}, caps: CapLargeMTU, contexts: []testContext{preauthCtx(1)}}
			if r := parseResp(t, roundTrip(t, k.c, req.build())); r.status != 0 || r.caps&CapLargeMTU == 0 {
				t.Fatalf("negotiate = %#x caps %#x", r.status, r.caps)
			}
			k.mid = 1
			k.login()
			k.connect("data")
			k.charge = tc.charge
			var r resp
			if tc.cmd == CommandRead {
				r = k.do(CommandRead, readBody(k.mustOpen("huge.bin", 0), 0, tc.n, 0))
			} else {
				r = k.do(CommandQueryDirectory, queryDirBody(0x25, 1, k.mustOpen("many", dirOpt), "*", tc.n))
			}
			if r.status != tc.want {
				t.Fatalf("status %#x, want %#x", r.status, tc.want)
			}
			if tc.want != 0 {
				return
			}
			n := int(le16.Uint32(r.body[4:]))
			switch {
			case tc.cmd == CommandRead && n != 1<<20:
				t.Errorf("READ returned %d bytes, want %d", n, 1<<20)
			case tc.cmd == CommandQueryDirectory && n <= 64<<10:
				t.Errorf("QUERY_DIRECTORY returned %d bytes, want over 64 KiB", n)
			}
		})
	}
}

// TestPendHangup pends an ECHO on a connection without sessions: its
// delayed processing disconnects (3.3.5.17 <405>) instead of answering.
func TestPendHangup(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Pend: func(Request) time.Duration { return time.Millisecond }})
	k := dialClient(t, s, Dialect311)
	mid := k.mid
	k.send(k.msg(CommandEcho, []byte{4, 0, 0, 0}))
	checkInterim(t, k.recv(), CommandEcho, mid)
	expectClosed(t, k.c)
}
