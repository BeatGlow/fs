package session

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/smb/internal/wire"
)

func TestCharge(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		multi  bool
		cmd    wire.Command
		size   uint32
		charge uint16
		ids    uint64
	}{
		{"single credit read", false, wire.CmdRead, 1 << 20, 0, 1},
		{"small read", true, wire.CmdRead, 0, 1, 1},
		{"64 KiB read", true, wire.CmdRead, 64 << 10, 1, 1},
		{"one byte over", true, wire.CmdRead, 64<<10 + 1, 2, 2},
		{"1 MiB read", true, wire.CmdRead, 1 << 20, 16, 16},
		{"8 MiB read", true, wire.CmdRead, 8 << 20, 128, 128},
		{"large listing", true, wire.CmdQueryDirectory, 128 << 10, 2, 2},
		{"large ioctl", true, wire.CmdIoctl, 192 << 10, 3, 3},
		{"other commands pay one", true, wire.CmdQueryInfo, 1 << 20, 1, 1},
		{"echo", true, wire.CmdEcho, 0, 1, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &Conn{}
			c.multiCredit.Store(tt.multi)
			charge, ids := c.charge(&Request{Command: tt.cmd, Size: tt.size})
			if charge != tt.charge || ids != tt.ids {
				t.Errorf("charge = %d, %d ids; want %d, %d", charge, ids, tt.charge, tt.ids)
			}
		})
	}
}

// readHeaders reads one frame and returns the header of every message in
// its compound chain.
func (p pipeServer) readHeaders() []wire.Header {
	p.t.Helper()
	msg, err := readFrame(p.nc, 1<<20)
	if err != nil {
		p.t.Errorf("server read: %v", err)
		return nil
	}
	var out []wire.Header
	for {
		h, err := wire.DecodeHeader(msg)
		if err != nil {
			p.t.Errorf("server decode: %v", err)
			return out
		}
		out = append(out, h)
		if h.NextCommand == 0 {
			return out
		}
		msg = msg[h.NextCommand:]
	}
}

func readReq(size uint32) *Request {
	return &Request{Command: wire.CmdRead, Size: size, Body: func(b []byte, base int) ([]byte, error) {
		return wire.AppendReadRequest(b, base, &wire.ReadRequest{Length: size})
	}}
}

// pipeConn returns a connection over a net.Pipe and the server side.
func pipeConn(t *testing.T, cfg Config) (*Conn, pipeServer) {
	a, b := net.Pipe()
	c := NewConn(a, cfg)
	t.Cleanup(func() {
		_ = c.Close()
		_ = b.Close()
	})
	return c, pipeServer{t, b}
}

func TestMultiCreditMessageIDs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{})
		c.multiCredit.Store(true)
		c.win.grant(20)
		errc := make(chan error, 1)
		go func() {
			_, err := c.Compound(context.Background(), readReq(200<<10), echoReq(), readReq(64<<10))
			errc <- err
		}()
		hs := srv.readHeaders()
		want := []struct {
			mid    uint64
			charge uint16
		}{{0, 4}, {4, 1}, {5, 1}}
		if len(hs) != len(want) {
			t.Fatalf("%d messages, want %d", len(hs), len(want))
		}
		for i, w := range want {
			if hs[i].MessageID != w.mid || hs[i].CreditCharge != w.charge {
				t.Errorf("message %d: MessageId %d CreditCharge %d, want %d and %d", i, hs[i].MessageID, hs[i].CreditCharge, w.mid, w.charge)
			}
		}
		// The first request asks for its ids plus the refill.
		if hs[0].Credits < 4+minCreditTarget-15 || hs[1].Credits != 1 {
			t.Errorf("CreditRequest = %d, %d", hs[0].Credits, hs[1].Credits)
		}
		if got := c.win.available(); got != 21-6 {
			t.Errorf("available = %d, want 15", got)
		}
		srv.reply(
			respMsg(wire.Header{Command: wire.CmdRead, MessageID: 0, Credits: 4}),
			respMsg(wire.Header{Command: wire.CmdEcho, MessageID: 4, Credits: 1}),
			respMsg(wire.Header{Command: wire.CmdRead, MessageID: 5, Credits: 1}),
		)
		if err := <-errc; err != nil {
			t.Fatalf("Compound: %v", err)
		}
		if got := c.win.available(); got != 21 {
			t.Errorf("available after replies = %d, want 21", got)
		}
	})
}

func TestCreditStarvation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{})
		c.multiCredit.Store(true)

		// Nothing in flight and too few credits: fail at once.
		if _, err := c.Compound(context.Background(), readReq(1<<20)); !errors.Is(err, ErrNoCredits) {
			t.Fatalf("idle starved read = %v, want ErrNoCredits", err)
		}
		// With a request in flight the large read waits; a final answer
		// granting nothing must still wake it to fail.
		errc := make(chan error, 2)
		go func() {
			_, _, err := c.roundTrip(context.Background(), echoReq())
			errc <- err
		}()
		h := srv.readRequest()
		go func() {
			_, err := c.Compound(context.Background(), readReq(1<<20))
			errc <- err
		}()
		synctest.Wait()
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Credits: 1}))
		e1, e2 := <-errc, <-errc
		if e1 != nil {
			e1, e2 = e2, e1
		}
		if e1 != nil || !errors.Is(e2, ErrNoCredits) {
			t.Errorf("results = %v, %v; want nil and ErrNoCredits", e1, e2)
		}

		// A grant that covers the read lets a waiting one through.
		go func() {
			_, _, err := c.roundTrip(context.Background(), echoReq())
			errc <- err
		}()
		h = srv.readRequest()
		go func() {
			_, err := c.Compound(context.Background(), readReq(256<<10))
			errc <- err
		}()
		synctest.Wait()
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Credits: 8}))
		if err := <-errc; err != nil {
			t.Fatalf("echo: %v", err)
		}
		r := srv.readRequest()
		if r.CreditCharge != 4 {
			t.Errorf("CreditCharge = %d, want 4", r.CreditCharge)
		}
		srv.reply(respMsg(wire.Header{Command: wire.CmdRead, MessageID: r.MessageID, Credits: 4}))
		if err := <-errc; err != nil {
			t.Fatalf("read: %v", err)
		}
	})
}

func TestMaxInFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{MaxInFlight: 1})
		c.win.grant(10)
		errc := make(chan error, 2)
		for range 2 {
			go func() {
				_, _, err := c.roundTrip(context.Background(), echoReq())
				errc <- err
			}()
		}
		h := srv.readRequest()
		synctest.Wait()
		// The second request waits for a slot, so nothing else was sent:
		// the pipe would block its write, and Wait would return anyway.
		if n := len(c.slots); n != 1 {
			t.Errorf("slots in use = %d, want 1", n)
		}
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Credits: 1}))
		h2 := srv.readRequest()
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h2.MessageID, Credits: 1}))
		for range 2 {
			if err := <-errc; err != nil {
				t.Errorf("roundTrip: %v", err)
			}
		}
	})
}

func TestPendingAndCancel(t *testing.T) {
	t.Parallel()
	const timeout = time.Second
	interim := func(mid, async uint64) []byte {
		return respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, Status: wire.StatusPending,
			Flags: wire.FlagAsyncCommand, AsyncID: async, Credits: 1}, 9, 0, 0, 0, 0, 0, 0, 0, 0)
	}
	tests := []struct {
		name string

		// serve answers the request with id mid; it returns the AsyncId
		// the CANCEL must carry, or -1 when no CANCEL is expected.
		serve   func(srv pipeServer, mid uint64) int64
		ctxStop time.Duration // cancel the caller's context after this long
		wantErr error
		within  time.Duration // the call must end this long after it starts; 0 for no check
	}{
		{
			name: "interim extends the wait",
			serve: func(srv pipeServer, mid uint64) int64 {
				time.Sleep(timeout * 9 / 10)
				srv.reply(interim(mid, 7))
				time.Sleep(3 * timeout)
				srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, Flags: wire.FlagAsyncCommand, AsyncID: 7, Credits: 1}, 4, 0, 0, 0))
				return -1
			},
		},
		{
			name: "the extension counts from the interim",
			serve: func(srv pipeServer, mid uint64) int64 {
				// Past pendingFactor timeouts from the start, but within
				// them from the interim.
				time.Sleep(timeout * 9 / 10)
				srv.reply(interim(mid, 7))
				time.Sleep(pendingFactor*timeout - timeout/20)
				srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: mid, Flags: wire.FlagAsyncCommand, AsyncID: 7, Credits: 1}, 4, 0, 0, 0))
				return -1
			},
		},
		{
			name: "repeated interims do not extend the ceiling",
			serve: func(srv pipeServer, mid uint64) int64 {
				// Interims until just past the ceiling; then the
				// server reads the CANCEL.
				for range pendingFactor + 1 {
					time.Sleep(timeout * 9 / 10)
					srv.reply(interim(mid, 7))
				}
				return 7
			},
			wantErr: ErrTimeout,
			// The first interim came at 9/10 of the timeout.
			within: timeout*9/10 + pendingFactor*timeout,
		},
		{
			name: "no answer times out and cancels",
			serve: func(pipeServer, uint64) int64 {
				return 0
			},
			wantErr: ErrTimeout,
		},
		{
			name: "pending then silence cancels by AsyncId",
			serve: func(srv pipeServer, mid uint64) int64 {
				srv.reply(interim(mid, 42))
				return 42
			},
			wantErr: ErrTimeout,
		},
		{
			name: "caller cancels",
			serve: func(srv pipeServer, mid uint64) int64 {
				srv.reply(interim(mid, 5))
				return 5
			},
			ctxStop: timeout / 2,
			wantErr: context.Canceled,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, srv := pipeConn(t, Config{CallTimeout: timeout})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tt.ctxStop > 0 {
					time.AfterFunc(tt.ctxStop, cancel)
				}
				errc := make(chan error, 1)
				var took time.Duration
				go func() {
					start := time.Now()
					_, _, err := c.roundTrip(ctx, echoReq())
					took = time.Since(start)
					errc <- err
				}()
				h := srv.readRequest()
				async := tt.serve(srv, h.MessageID)
				if async >= 0 {
					cr := srv.readRequest()
					if cr.Command != wire.CmdCancel || cr.MessageID != h.MessageID || cr.AsyncID != uint64(async) || cr.IsAsync() != (async != 0) {
						t.Errorf("CANCEL header = %+v, want MessageId %d AsyncId %d", cr, h.MessageID, async)
					}
					// The server answers the cancelled request; the
					// answer is dropped and its credit counted.
					srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Status: 0xC0000120, Credits: 1}))
				}
				if err := <-errc; !errors.Is(err, tt.wantErr) {
					t.Errorf("roundTrip = %v, want %v", err, tt.wantErr)
				}
				if tt.within > 0 && took > tt.within {
					t.Errorf("roundTrip took %v, want at most %v", took, tt.within)
				}
				synctest.Wait()
				if !c.idle() {
					t.Error("a request is still pending")
				}
			})
		})
	}
}

func TestPost(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{})
		c.win.grant(4)
		errc := make(chan error, 1)
		go func() { errc <- c.Post(context.Background(), echoReq()) }()
		h := srv.readRequest()
		if err := <-errc; err != nil {
			t.Fatalf("Post: %v", err)
		}
		if c.idle() {
			t.Error("posted request not pending")
		}
		// The answer, here a failure, is dropped and its credits count.
		before := c.win.available()
		srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Status: 0xC0000022, Credits: 3}))
		synctest.Wait()
		if !c.idle() || c.win.available() != before+3 {
			t.Errorf("after the answer: idle %v, available %d, want %d", c.idle(), c.win.available(), before+3)
		}
		_ = c.Close()
		if err := c.Post(context.Background(), echoReq()); !errors.Is(err, ErrClosed) {
			t.Errorf("Post after Close = %v, want ErrClosed", err)
		}
	})
}

// TestCreditBeforeResult has every response grant exactly the one credit
// the next request needs. The caller sends that request as soon as it has
// its result, so the credit must be counted before the result is handed
// over: otherwise the window is empty with nothing in flight and the
// request fails with ErrNoCredits.
func TestCreditBeforeResult(t *testing.T) {
	t.Parallel()
	const calls = 500
	c, srv := pipeConn(t, Config{})
	go func() {
		for range calls {
			h := srv.readRequest()
			srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Credits: 1}))
		}
	}()
	for i := range calls {
		if _, _, err := c.roundTrip(context.Background(), echoReq()); err != nil {
			t.Fatalf("echo %d: %v", i, err)
		}
	}
}

// TestAcquireRechecksWhenIdle covers a caller that finds too few credits
// while the last request in flight is still being answered. The reader adds
// that response's credits and then settles the request, so by the time the
// caller sees no request in flight the credits are in the window, and
// acquire must take them instead of failing with ErrNoCredits.
func TestAcquireRechecksWhenIdle(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		grant   uint16
		wantErr error
	}{
		{"credits arrived", 8, nil},
		{"still too few", 0, ErrNoCredits},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newWindow()
			if _, err := w.acquire(t.Context(), nil, 1, func() bool { return false }); err != nil {
				t.Fatalf("first acquire: %v", err)
			}
			// The reader runs between the window check and the idle check:
			// it adds the credits, then the request stops being in flight.
			idle := func() bool {
				w.add(tt.grant)
				return true
			}
			id, err := w.acquire(t.Context(), nil, 2, idle)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("acquire = %d, %v; want error %v", id, err, tt.wantErr)
			}
			if tt.wantErr == nil && id != 1 {
				t.Errorf("acquire = %d, want 1", id)
			}
		})
	}
}

// TestInterimGrantsWholeRequest checks that the credits of an interim
// response count up to the CreditRequest of the request, not just the ids
// it took: the first request of a frame also asks to refill the window,
// and a server grants all of it in the interim response and none in the
// final one (MS-SMB2 section 3.3.4.3).
func TestInterimGrantsWholeRequest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, srv := pipeConn(t, Config{})
		for i := range 3 {
			before := c.win.available()
			errc := make(chan error, 1)
			go func() {
				_, _, err := c.roundTrip(context.Background(), echoReq())
				errc <- err
			}()
			h := srv.readRequest()
			if i == 0 && h.Credits <= 1 {
				t.Fatalf("CreditRequest = %d, want a request that refills the window", h.Credits)
			}
			srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Status: wire.StatusPending,
				Flags: wire.FlagAsyncCommand, AsyncID: 7, Credits: h.Credits}, 9, 0, 0, 0, 0, 0, 0, 0, 0))
			srv.reply(respMsg(wire.Header{Command: wire.CmdEcho, MessageID: h.MessageID, Flags: wire.FlagAsyncCommand, AsyncID: 7}, 4, 0, 0, 0))
			if err := <-errc; err != nil {
				t.Fatalf("roundTrip %d: %v", i, err)
			}
			synctest.Wait()
			// The request took one id; the server granted CreditRequest.
			if got, want := c.win.available(), before-1+uint64(h.Credits); got != want {
				t.Errorf("call %d: available credits = %d, want %d", i, got, want)
			}
		}
	})
}
