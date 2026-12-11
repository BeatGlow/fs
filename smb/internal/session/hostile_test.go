package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/smb/internal/smbcrypto"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// Tests of a server, or someone on the path, that answers in ways meant to
// hurt the client.

// collect reads every frame the client sends and passes on its messages
// one by one. It stops when the pipe closes.
func (p pipeServer) collect() <-chan []byte {
	ch := make(chan []byte, 16)
	go func() {
		defer close(ch)
		for {
			frame, err := readFrame(p.nc, 1<<20)
			if err != nil {
				return
			}
			for len(frame) > 0 {
				h, err := wire.DecodeHeader(frame)
				if err != nil {
					return
				}
				msg := frame
				frame = nil
				if h.NextCommand != 0 && int(h.NextCommand) < len(msg) {
					msg, frame = msg[:h.NextCommand], msg[h.NextCommand:]
				}
				ch <- msg
			}
		}
	}()
	return ch
}

func createReq() *Request {
	return &Request{Command: wire.CmdCreate, Body: func(b []byte, base int) ([]byte, error) {
		return wire.AppendCreateRequest(b, base, &wire.CreateRequest{
			DesiredAccess: wire.AccessReadData, CreateDisposition: wire.FileOpen, Name: "a.flac",
		})
	}}
}

func queryInfoReq() *Request {
	return &Request{Command: wire.CmdQueryInfo, Body: func(b []byte, base int) ([]byte, error) {
		return wire.AppendQueryInfoRequest(b, base, &wire.QueryInfoRequest{
			InfoType: wire.InfoFile, InfoClass: 5, OutputBufferLength: 1024, FileID: wire.RelatedFileID,
		})
	}}
}

func closeReq() *Request {
	return &Request{Command: wire.CmdClose, Body: func(b []byte, base int) ([]byte, error) {
		return wire.AppendCloseRequest(b, base, wire.RelatedFileID, 0)
	}}
}

// createResp returns a CREATE response for id mid that opened fid.
func createResp(mid uint64, st wire.Status, fid wire.FileID) []byte {
	body := make([]byte, 88)
	binary.LittleEndian.PutUint16(body, 89)
	binary.LittleEndian.PutUint64(body[64:], fid.Persistent)
	binary.LittleEndian.PutUint64(body[72:], fid.Volatile)
	return respMsg(wire.Header{Command: wire.CmdCreate, MessageID: mid, Status: st, Credits: 4}, body...)
}

func TestOrphanedCreateClosed(t *testing.T) {
	t.Parallel()
	fid := wire.FileID{Persistent: 0x1111, Volatile: 0x2222}
	tests := []struct {
		name string
		reqs []func() *Request

		// late answers the CREATE after the caller gave up; otherwise
		// it is answered first and the caller gives up waiting for the
		// rest of the compound.
		late      bool
		status    wire.Status
		wantClose bool
	}{
		{name: "CREATE answered after the caller gave up", reqs: []func() *Request{createReq}, late: true, wantClose: true},
		{name: "failed CREATE answered late", reqs: []func() *Request{createReq}, late: true, status: wire.StatusObjectNameNotFound},
		{name: "compound given up after its CREATE", reqs: []func() *Request{createReq, queryInfoReq}, wantClose: true},
		{name: "compound with a failed CREATE", reqs: []func() *Request{createReq, queryInfoReq}, status: wire.StatusAccessDenied},
		{name: "compound closes its own handle", reqs: []func() *Request{createReq, queryInfoReq, closeReq}},
		{name: "late CREATE in a compound that closes it", reqs: []func() *Request{createReq, queryInfoReq, closeReq}, late: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{})
				c.win.grant(8)
				msgs := srv.collect()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				reqs := make([]*Request, len(tt.reqs))
				for i, f := range tt.reqs {
					reqs[i] = f()
				}
				errc := make(chan error, 1)
				go func() {
					_, err := c.Compound(ctx, reqs...)
					errc <- err
				}()
				var mid uint64
				for i := range reqs {
					h, err := wire.DecodeHeader(<-msgs)
					if err != nil {
						t.Fatal(err)
					}
					if i == 0 {
						mid = h.MessageID
					}
				}
				if !tt.late {
					srv.reply(createResp(mid, tt.status, fid))
					synctest.Wait()
				}
				cancel()
				if err := <-errc; !errors.Is(err, context.Canceled) {
					t.Fatalf("Compound = %v, want context.Canceled", err)
				}
				if tt.late {
					synctest.Wait()
					srv.reply(createResp(mid, tt.status, fid))
				}
				synctest.Wait()
				closes := 0
				for more := true; more; {
					select {
					case m := <-msgs:
						h, err := wire.DecodeHeader(m)
						if err != nil {
							t.Fatal(err)
						}
						switch h.Command {
						case wire.CmdCancel:
						case wire.CmdClose:
							closes++
							body := m[wire.HeaderSize:]
							got := wire.FileID{Persistent: binary.LittleEndian.Uint64(body[8:]), Volatile: binary.LittleEndian.Uint64(body[16:])}
							if got != fid {
								t.Errorf("CLOSE of %+v, want %+v", got, fid)
							}
						default:
							t.Errorf("client sent %v", h.Command)
						}
					default:
						more = false
					}
				}
				want := 0
				if tt.wantClose {
					want = 1
				}
				if closes != want {
					t.Errorf("client sent %d CLOSE requests, want %d", closes, want)
				}
			})
		})
	}
}

func TestResponseSizeLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		req     func() *Request
		cmd     wire.Command
		body    int // bytes after the header
		wantErr error
	}{
		{name: "echo of 64 KiB", req: echoReq, cmd: wire.CmdEcho, body: creditUnit},
		{name: "echo far beyond 64 KiB", req: echoReq, cmd: wire.CmdEcho, body: creditUnit + respOverhead, wantErr: ErrProtocol},
		{name: "1 MiB read", req: func() *Request { return readReq(1 << 20) }, cmd: wire.CmdRead, body: 1<<20 + 16},
		{name: "read answered with more than asked", req: func() *Request { return readReq(1 << 20) }, cmd: wire.CmdRead, body: 1<<20 + respOverhead, wantErr: ErrProtocol},
		{name: "small read answered with 1 MiB", req: func() *Request { return readReq(4096) }, cmd: wire.CmdRead, body: 1 << 20, wantErr: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{})
				c.multiCredit.Store(true)
				c.win.grant(32)
				errc := make(chan error, 1)
				go func() {
					_, err := c.Compound(context.Background(), tt.req())
					errc <- err
				}()
				h := srv.readRequest()
				srv.reply(respMsg(wire.Header{Command: tt.cmd, MessageID: h.MessageID, Credits: 1}, make([]byte, tt.body)...))
				if err := <-errc; !errors.Is(err, tt.wantErr) {
					t.Fatalf("Compound = %v, want %v", err, tt.wantErr)
				}
				synctest.Wait()
				select {
				case <-c.Done():
					if tt.wantErr == nil {
						t.Error("connection closed")
					}
				default:
					if tt.wantErr != nil {
						t.Error("connection still up after an oversized response")
					}
				}
			})
		})
	}
}

func TestFrameLimit(t *testing.T) {
	t.Parallel()
	const per = 2*respOverhead + compoundSlack
	tests := []struct {
		name  string
		n     Negotiated
		multi bool
		want  int
	}{
		{"single credit", Negotiated{MaxReadSize: 8 << 20, MaxTransactSize: 8 << 20}, false, 2*creditUnit + per},
		{"1 MiB server", Negotiated{MaxReadSize: 1 << 20, MaxTransactSize: 1 << 20}, true, 2<<20 + per},
		{"large transact", Negotiated{MaxReadSize: 1 << 20, MaxTransactSize: 4 << 20}, true, 8<<20 + per},
		{"capped at the largest read", Negotiated{MaxReadSize: 64 << 20, MaxTransactSize: 64 << 20}, true, 16<<20 + per},
		{"small server", Negotiated{MaxReadSize: 64 << 10, MaxTransactSize: 64 << 10}, true, 2*creditUnit + per},
	}
	for _, tt := range tests {
		if got := frameLimit(&tt.n, tt.multi); got != tt.want {
			t.Errorf("%s: frameLimit = %d, want %d", tt.name, got, tt.want)
		}
	}

	// A frame whose answer could pass the limit is not sent.
	c, _ := pipeConn(t, Config{})
	c.multiCredit.Store(true)
	c.win.grant(32)
	c.maxFrame.Store(int64(frameLimit(&Negotiated{}, false)))
	if _, err := c.Compound(t.Context(), readReq(1<<20)); err == nil {
		t.Error("1 MiB read sent with a 264 KiB frame limit")
	}
}

func TestNegotiateLowersFrameLimit(t *testing.T) {
	t.Parallel()
	c, _ := dialFake(t, smbtest.Options{MaxReadSize: 1 << 20, MaxTransactSize: 1 << 20}, Config{})
	n, err := c.Negotiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := int64(frameLimit(n, true))
	if got := c.maxFrame.Load(); got != want || want >= defaultMaxFrame {
		t.Errorf("frame limit after Negotiate = %d, want %d (below %d)", got, want, defaultMaxFrame)
	}
}

func TestEncryptedResponseSession(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		sealer  uint64 // the session whose keys seal the answer
		wantErr error
	}{
		{"own session", 1, nil},
		{"another session of the connection", 2, ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{})
				c.win.grant(4)
				servers := map[uint64]*smbcrypto.Crypter{}
				for id := uint64(1); id <= 2; id++ {
					c2s, s2c := bytes.Repeat([]byte{byte(id)}, 16), bytes.Repeat([]byte{byte(id) + 8}, 16)
					cl, err := smbcrypto.NewCrypter(wire.CipherAES128GCM, id, c2s, s2c)
					if err != nil {
						t.Fatal(err)
					}
					c.setCrypto(id, cl, true)
					if servers[id], err = smbcrypto.NewCrypter(wire.CipherAES128GCM, id, s2c, c2s); err != nil {
						t.Fatal(err)
					}
				}
				errc := make(chan error, 1)
				go func() {
					req := echoReq()
					req.SessionID = 1
					_, err := c.Compound(context.Background(), req)
					errc <- err
				}()
				frame, err := readFrame(srv.nc, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				plain, err := servers[1].Open(frame)
				if err != nil {
					t.Fatalf("open request: %v", err)
				}
				h, err := wire.DecodeHeader(plain)
				if err != nil {
					t.Fatal(err)
				}
				msg := respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, SessionID: tt.sealer, Credits: 1}, 4, 0, 0, 0)
				out, err := servers[tt.sealer].Seal(startFrame(nil), msg)
				if err == nil {
					err = finishFrame(out)
				}
				if err != nil {
					t.Fatal(err)
				}
				if _, err := srv.nc.Write(out); err != nil {
					t.Fatal(err)
				}
				if err := <-errc; !errors.Is(err, tt.wantErr) {
					t.Errorf("Compound = %v, want %v", err, tt.wantErr)
				}
			})
		})
	}
}

func TestCreditsOnlyFromMatchedResponses(t *testing.T) {
	t.Parallel()
	const sessionID = 1
	key := bytes.Repeat([]byte{7}, 16)
	echoResp := func(mid uint64, credits uint16) []byte {
		return respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, SessionID: sessionID, Credits: credits}, 4, 0, 0, 0)
	}
	interimResp := func(mid uint64, credits uint16) []byte {
		return respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, Status: wire.StatusPending, Flags: wire.FlagAsyncCommand, AsyncID: 3, Credits: credits})
	}
	tests := []struct {
		name   string
		signed bool

		// extra returns the messages sent, one per frame, before the
		// answer to the request with id mid.
		extra     func(mid uint64, sign func([]byte) []byte) [][]byte
		wantAvail uint64
		wantErr   error
	}{
		{name: "answer only", wantAvail: 1},
		{name: "signed answer", signed: true, wantAvail: 1},
		{name: "unknown message id", signed: true, extra: func(mid uint64, sign func([]byte) []byte) [][]byte {
			return [][]byte{sign(echoResp(mid+5, 10))}
		}, wantAvail: 1},
		{name: "unsolicited message", extra: func(uint64, func([]byte) []byte) [][]byte {
			return [][]byte{respMsg(wire.Header{Command: wire.CmdOplockBreak, MessageID: wire.UnsolicitedMessageID, Credits: 10})}
		}, wantAvail: 1},
		{name: "interim for an unknown id", extra: func(mid uint64, _ func([]byte) []byte) [][]byte {
			return [][]byte{interimResp(mid+5, 10)}
		}, wantAvail: 1},
		{name: "interim for the request", extra: func(mid uint64, _ func([]byte) []byte) [][]byte {
			return [][]byte{interimResp(mid, 2)}
		}, wantAvail: 3}, // the interim's 2 and the answer's 1
		{name: "forged interim with many credits", extra: func(mid uint64, _ func([]byte) []byte) [][]byte {
			return [][]byte{interimResp(mid, 8000)}
		}, wantAvail: 1 + 1 + minCreditTarget}, // capped at the CreditRequest (the id and the refill), plus the answer's 1
		{name: "repeated interims", extra: func(mid uint64, _ func([]byte) []byte) [][]byte {
			return [][]byte{interimResp(mid, 1), interimResp(mid, 1), interimResp(mid, 1)}
		}, wantAvail: 2}, // only the first interim counts
		{name: "bad signature", signed: true, extra: func(mid uint64, sign func([]byte) []byte) [][]byte {
			m := sign(echoResp(mid, 10))
			m[48] ^= 1
			return [][]byte{m}
		}, wantErr: ErrProtocol},
		{name: "unsigned answer on a signed session", signed: true, extra: func(mid uint64, _ func([]byte) []byte) [][]byte {
			return [][]byte{echoResp(mid, 10)}
		}, wantErr: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{})
				sign := func(b []byte) []byte { return b }
				if tt.signed {
					cs, err := smbcrypto.NewSigner(wire.SigningHMACSHA256, key)
					if err != nil {
						t.Fatal(err)
					}
					c.setSigner(sessionID, cs)
					ss, err := smbcrypto.NewSigner(wire.SigningHMACSHA256, key)
					if err != nil {
						t.Fatal(err)
					}
					sign = func(b []byte) []byte {
						if err := ss.Sign(b, true, false); err != nil {
							t.Fatal(err)
						}
						return b
					}
				}
				errc := make(chan error, 1)
				go func() {
					req := echoReq()
					req.SessionID = sessionID
					_, err := c.Compound(context.Background(), req)
					errc <- err
				}()
				h := srv.readRequest()
				if tt.extra != nil {
					for _, m := range tt.extra(h.MessageID, sign) {
						srv.reply(m)
					}
				}
				if tt.wantErr == nil {
					srv.reply(sign(echoResp(h.MessageID, 1)))
				}
				if err := <-errc; !errors.Is(err, tt.wantErr) {
					t.Fatalf("Compound = %v, want %v", err, tt.wantErr)
				}
				synctest.Wait()
				if got := c.win.available(); got != tt.wantAvail {
					t.Errorf("available credits = %d, want %d", got, tt.wantAvail)
				}
			})
		})
	}
}

func TestAbandonedRequestsNotInFlight(t *testing.T) {
	t.Parallel()
	const timeout = time.Second
	tests := []struct {
		name     string
		post     bool          // the first request is posted, not waited for
		answer   bool          // the server answers the first request after timeout/2
		waiterAt time.Duration // when the second request starts
		wantErr  error
		wantTook time.Duration // how long the second request takes
	}{
		{name: "after a timeout", waiterAt: 2 * timeout, wantErr: ErrNoCredits},
		{name: "waiter woken when the request is given up", waiterAt: timeout / 2, wantErr: ErrNoCredits, wantTook: timeout / 2},
		{name: "posted request counts until it expires", post: true, wantErr: ErrNoCredits, wantTook: timeout},
		{name: "posted request answered", post: true, answer: true, wantTook: timeout / 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{CallTimeout: timeout})
				firstc := make(chan error, 1)
				go func() {
					if tt.post {
						firstc <- c.Post(context.Background(), echoReq())
						return
					}
					_, _, err := c.roundTrip(context.Background(), echoReq())
					firstc <- err
				}()
				h := srv.readRequest()
				type result struct {
					err  error
					took time.Duration
				}
				waiter := make(chan result, 1)
				go func() {
					time.Sleep(tt.waiterAt)
					start := time.Now()
					_, _, err := c.roundTrip(context.Background(), echoReq())
					waiter <- result{err, time.Since(start)}
				}()
				switch {
				case tt.answer:
					time.Sleep(timeout / 2)
					srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Credits: 1}, 4, 0, 0, 0))
					h2 := srv.readRequest()
					srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h2.MessageID, Credits: 1}, 4, 0, 0, 0))
				case !tt.post:
					// The server answers neither the request nor its CANCEL.
					if cr := srv.readRequest(); cr.Command != wire.CmdCancel {
						t.Errorf("client sent %v, want CANCEL", cr.Command)
					}
				}
				var wantFirst error
				if !tt.post {
					wantFirst = ErrTimeout
				}
				if err := <-firstc; !errors.Is(err, wantFirst) {
					t.Errorf("first request = %v, want %v", err, wantFirst)
				}
				r := <-waiter
				if !errors.Is(r.err, tt.wantErr) || r.took != tt.wantTook {
					t.Errorf("second request = %v after %v, want %v after %v", r.err, r.took, tt.wantErr, tt.wantTook)
				}
			})
		})
	}
}

// TestEncryptedNextCommand checks the NextCommand of a sealed message the
// way handleFrame checks a plain one. Values from 0x80000000 up are
// negative as an int on 32-bit platforms and used to panic in the slicing.
func TestEncryptedNextCommand(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		next    uint32
		wantErr bool
	}{
		{"none", 0, false},
		{"negative on 32-bit", 0x80000000, true},
		{"just below 2^32", 0xFFFFFFF8, true},
		{"2^32 - 1", 0xFFFFFFFF, true},
		{"past the frame", 1 << 20, true},
		{"inside the header", 8, true},
		{"its own length", wire.HeaderSize + 8, false},
		{"past its own length", wire.HeaderSize + 16, true},
		{"unaligned", wire.HeaderSize + 4 + 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _ := pipeConn(t, Config{})
			c2s, s2c := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{9}, 16)
			cl, err := smbcrypto.NewCrypter(wire.CipherAES128GCM, 1, c2s, s2c)
			if err != nil {
				t.Fatal(err)
			}
			c.setCrypto(1, cl, true)
			srv, err := smbcrypto.NewCrypter(wire.CipherAES128GCM, 1, s2c, c2s)
			if err != nil {
				t.Fatal(err)
			}
			msg := respMsg(wire.Header{Command: wire.CmdEcho, MessageID: 1, SessionID: 1, NextCommand: tt.next}, 4, 0, 0, 0, 0, 0, 0, 0)
			out, err := srv.Seal(startFrame(nil), msg)
			if err == nil {
				err = finishFrame(out)
			}
			if err != nil {
				t.Fatal(err)
			}
			// decrypt takes the frame without the 4-byte transport prefix.
			_, err = c.decrypt(out[4:])
			if tt.wantErr != errors.Is(err, ErrProtocol) || (!tt.wantErr && err != nil) {
				t.Errorf("decrypt() = %v, want ErrProtocol: %v", err, tt.wantErr)
			}
		})
	}
}

func TestCompoundUnknownMessage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{})
		// Earn credits for a frame of two requests.
		go func() { _, _, _ = c.roundTrip(context.Background(), echoReq()) }()
		first := srv.readRequest()
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: first.MessageID, Credits: 8}, 4, 0, 0, 0))
		errc := make(chan error, 1)
		go func() {
			_, err := c.Compound(context.Background(), echoReq(), echoReq())
			errc <- err
		}()
		h := srv.readHeaders()
		if len(h) != 2 {
			t.Fatalf("%d requests in the frame", len(h))
		}
		echo := func(mid uint64) []byte {
			return respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, Credits: 1}, 4, 0, 0, 0)
		}
		srv.reply(echo(h[0].MessageID), echo(99), echo(h[1].MessageID))
		if err := <-errc; !errors.Is(err, ErrProtocol) {
			t.Fatalf("Compound = %v, want ErrProtocol", err)
		}
		synctest.Wait()
		select {
		case <-c.Done():
		default:
			t.Error("connection still up")
		}
	})
}

func TestLastReceiveOnlyForAnswers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{})
		errc := make(chan error, 1)
		go func() {
			_, err := c.Compound(context.Background(), echoReq())
			errc <- err
		}()
		h := srv.readRequest()
		srv.reply(respMsg(wire.Header{Command: wire.CmdOplockBreak, MessageID: wire.UnsolicitedMessageID}))
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID + 50, Credits: 1}, 4, 0, 0, 0))
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Status: wire.StatusPending, Flags: wire.FlagAsyncCommand, AsyncID: 3, Credits: 1}))
		synctest.Wait()
		if got := c.LastReceive(); !got.IsZero() {
			t.Errorf("LastReceive = %v after frames that answered nothing", got)
		}
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Credits: 1}, 4, 0, 0, 0))
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
		if got := c.LastReceive(); got.IsZero() {
			t.Error("LastReceive not set by an answer")
		}
	})
}

// TestSignerFixedAtSend checks that a response to a signed request is
// verified even when its session has been dropped meanwhile.
func TestSignerFixedAtSend(t *testing.T) {
	t.Parallel()
	const sessionID = 1
	key := bytes.Repeat([]byte{7}, 16)
	tests := []struct {
		name    string
		sign    bool
		wantErr error
	}{
		{name: "signed answer after logoff", sign: true},
		{name: "unsigned answer after logoff", wantErr: ErrProtocol},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{})
				cs, err := smbcrypto.NewSigner(wire.SigningHMACSHA256, key)
				if err != nil {
					t.Fatal(err)
				}
				c.setSigner(sessionID, cs)
				ss, err := smbcrypto.NewSigner(wire.SigningHMACSHA256, key)
				if err != nil {
					t.Fatal(err)
				}
				errc := make(chan error, 1)
				go func() {
					req := echoReq()
					req.SessionID = sessionID
					_, err := c.Compound(context.Background(), req)
					errc <- err
				}()
				h := srv.readRequest()
				c.dropSigner(sessionID)
				resp := respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, SessionID: sessionID, Credits: 1}, 4, 0, 0, 0)
				if tt.sign {
					if err := ss.Sign(resp, true, false); err != nil {
						t.Fatal(err)
					}
				}
				srv.reply(resp)
				if err := <-errc; !errors.Is(err, tt.wantErr) {
					t.Fatalf("Compound = %v, want %v", err, tt.wantErr)
				}
			})
		})
	}
}

func TestTreePipeNeedsIPC(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		share string
		typ   uint8
		want  bool
	}{
		{"IPC$", "IPC$", wire.ShareTypePipe, true},
		{"ipc$ lower case", "ipc$", wire.ShareTypePipe, true},
		{"pipe type on another share", "music", wire.ShareTypePipe, false},
		{"disk type on IPC$", "IPC$", wire.ShareTypeDisk, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tr := &Tree{sess: &Session{}, share: tt.share, Type: tt.typ}
			req := tr.Request(wire.CmdCreate, nil)
			if req.pipe != tt.want {
				t.Errorf("pipe = %v, want %v", req.pipe, tt.want)
			}
		})
	}
}

// TestCompoundLastNextCommand checks that a NextCommand equal to the length
// of the last response ends the frame, as Windows sends it (MS-SMB2 section
// 3.3.4.1.3, footnote 236), and that a larger one is refused.
func TestCompoundLastNextCommand(t *testing.T) {
	t.Parallel()
	const msgLen = wire.HeaderSize + 8
	tests := []struct {
		name    string
		next    uint32
		wantErr bool
	}{
		{"none", 0, false},
		{"its own length", msgLen, false},
		{"past its length", msgLen + 8, true},
		{"unaligned", msgLen + 1, true},
		{"negative on 32-bit", 0x80000000, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{})
				go func() { _, _, _ = c.roundTrip(context.Background(), echoReq()) }()
				first := srv.readRequest()
				srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: first.MessageID, Credits: 8}, 4, 0, 0, 0))
				type res struct {
					resps []*Response
					err   error
				}
				done := make(chan res, 1)
				go func() {
					r, err := c.Compound(context.Background(), echoReq(), echoReq())
					done <- res{r, err}
				}()
				h := srv.readHeaders()
				if len(h) != 2 {
					t.Fatalf("%d requests in the frame", len(h))
				}
				echo := func(mid uint64, next uint32) []byte {
					return respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, Credits: 1, NextCommand: next}, 4, 0, 0, 0, 0, 0, 0, 0)
				}
				srv.reply(echo(h[0].MessageID, 0), echo(h[1].MessageID, tt.next))
				r := <-done
				if tt.wantErr {
					if !errors.Is(r.err, ErrProtocol) {
						t.Errorf("Compound = %v, want ErrProtocol", r.err)
					}
					return
				}
				if r.err != nil || len(r.resps) != 2 {
					t.Errorf("Compound = %d responses, %v; want 2, nil", len(r.resps), r.err)
				}
			})
		})
	}
}
