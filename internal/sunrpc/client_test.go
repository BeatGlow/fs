package sunrpc

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/xdr"
)

func TestClient_Call_Null(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		go s.echo()
		c := newTestClient(t, conn, Config{})
		if err := c.Call(t.Context(), 0, nil, nil); err != nil {
			t.Fatalf("NULL call: %v", err)
		}
	})
}

func TestClient_Call_RoundTrip(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		go s.echo()
		c := newTestClient(t, conn, Config{})
		for _, in := range []blob{{}, []byte("a"), []byte("hello world"), bytes.Repeat([]byte{7}, 100_000)} {
			var out blob
			if err := c.Call(t.Context(), 1, in, &out); err != nil {
				t.Fatalf("Call: %v", err)
			}
			if !bytes.Equal(in, out) {
				t.Errorf("got %d bytes, want %d", len(out), len(in))
			}
		}
	})
}

// Large results alias their reply record. Each reply has a record of its own,
// so results of successive calls must stay intact and independent.
func TestClient_Call_LargeResultsAreIndependent(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		go s.echo()
		c := newTestClient(t, conn, Config{})
		first := blob(bytes.Repeat([]byte{1}, 3*aliasMinOpaque))
		second := blob(bytes.Repeat([]byte{2}, 3*aliasMinOpaque))
		var got1, got2 blob
		if err := c.Call(t.Context(), 1, first, &got1); err != nil {
			t.Fatal(err)
		}
		if err := c.Call(t.Context(), 1, second, &got2); err != nil {
			t.Fatal(err)
		}
		got1 = append(got1, 9) // must reallocate rather than write into the record
		if !bytes.Equal(got1[:len(first)], first) || !bytes.Equal(got2, second) {
			t.Errorf("results changed: first[0]=%d second[0]=%d", got1[0], got2[0])
		}
	})
}

func TestClient_Call_SendsConfig(t *testing.T) {
	t.Parallel()
	cred, err := AuthSys(1, "host", 1000, 100, []uint32{4, 5})
	if err != nil {
		t.Fatal(err)
	}
	conn, s := transports[0].dial(t)
	c := newTestClient(t, conn, Config{Prog: 7, Vers: 9, Cred: cred})
	got := make(chan call, 1)
	go func() {
		cl, err := s.readCall()
		if err != nil {
			return
		}
		got <- cl
		_ = s.send(okReply(cl.xid, nil))
	}()
	if err := c.Call(t.Context(), 3, blob("x"), nil); err != nil {
		t.Fatal(err)
	}
	cl := <-got
	if cl.prog != 7 || cl.vers != 9 || cl.proc != 3 || cl.credFlavor != FlavorSys || !bytes.Equal(cl.credBody, cred.Body) {
		t.Errorf("call = %+v", cl)
	}
}

func TestEncodeCallHeader_Golden(t *testing.T) {
	t.Parallel()
	sys, err := AuthSys(0x01020304, "ab", 1, 2, []uint32{3})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cred Cred
		want string
	}{
		{
			"auth none",
			AuthNone(),
			"12345678" + "00000000" + "00000002" + "000186a3" + "00000004" + "00000001" + // xid CALL rpcvers prog vers proc
				"00000000" + "00000000" + // cred AUTH_NONE, empty
				"00000000" + "00000000", // verf AUTH_NONE, empty
		},
		{
			"auth sys",
			sys,
			"12345678" + "00000000" + "00000002" + "000186a3" + "00000004" + "00000001" +
				"00000001" + "0000001c" + // cred AUTH_SYS, 28 bytes
				"01020304" + "00000002" + "61620000" + "00000001" + "00000002" + "00000001" + "00000003" +
				"00000000" + "00000000",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := xdr.NewEncoder(nil)
			if err := encodeCallHeader(e, 0x12345678, 100003, 4, 1, tt.cred); err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(e.Bytes()); got != tt.want {
				t.Errorf("header\n got %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestClient_Call_UsesIncrementingXIDs(t *testing.T) {
	t.Parallel()
	conn, s := transports[0].dial(t)
	c := newTestClient(t, conn, Config{})
	c.nextXID.Store(0xfffffffe)
	go s.echo()
	var xids []uint32
	for range 3 {
		xids = append(xids, c.nextXID.Load()+1)
		if err := c.Call(t.Context(), 0, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if xids[0] != 0xffffffff || xids[1] != 0 || xids[2] != 1 {
		t.Errorf("xid sequence = %v, want wraparound", xids)
	}
}

func TestClient_Call_ConcurrentOutOfOrder(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		const n = 200
		c := newTestClient(t, conn, Config{MaxInFlight: n})
		go func() {
			calls := make([]call, 0, n)
			for range n {
				cl, err := s.readCall()
				if err != nil {
					return
				}
				calls = append(calls, cl)
			}
			for i := len(calls) - 1; i >= 0; i-- {
				if s.send(okReply(calls[i].xid, calls[i].args)) != nil {
					return
				}
			}
		}()
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for i := range n {
			wg.Go(func() {
				in := blob(fmt.Sprintf("call-%d", i))
				var out blob
				if err := c.Call(t.Context(), 1, in, &out); err != nil {
					errs <- err
				} else if !bytes.Equal(in, out) {
					errs <- fmt.Errorf("call %d: got %q", i, out)
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}
	})
}

func TestClient_Call_MaxInFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn, s := transports[0].dial(t)
		c := newTestClient(t, conn, Config{MaxInFlight: 2})
		calls := make(chan call, 8)
		go func() {
			for {
				cl, err := s.readCall()
				if err != nil {
					return
				}
				calls <- cl
			}
		}()
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() { _ = c.Call(t.Context(), 0, nil, nil) })
		}
		synctest.Wait()
		if len(calls) != 2 {
			t.Fatalf("%d calls reached the server, want 2 (third blocked)", len(calls))
		}
		first := <-calls
		if err := s.send(okReply(first.xid, nil)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(calls) != 2 { // one left over from before plus the unblocked one
			t.Fatalf("%d calls queued after a slot freed, want 2", len(calls))
		}
		for range 2 {
			cl := <-calls
			_ = s.send(okReply(cl.xid, nil))
		}
		wg.Wait()
	})
}

func TestClient_Call_MaxInFlightCtx(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn, s := transports[0].dial(t)
		c := newTestClient(t, conn, Config{MaxInFlight: 1})
		go func() {
			for {
				if _, err := s.readCall(); err != nil {
					return
				}
			}
		}()
		go func() { _ = c.Call(t.Context(), 0, nil, nil) }()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := c.Call(ctx, 0, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked call: got %v, want DeadlineExceeded", err)
		}
		_ = c.Close()
	})
}

func TestClient_Call_ContextEnds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		make func() (context.Context, context.CancelFunc)
		want error
	}{
		{"timeout", func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(context.Background(), time.Second)
		}, context.DeadlineExceeded},
		{"cancel", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(time.Second, cancel)
			return ctx, cancel
		}, context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				conn, s := transports[0].dial(t)
				var logs logBuf
				c := newTestClient(t, conn, Config{Logger: logx.New(debugLogger(&logs))})
				calls := make(chan call, 4)
				go func() {
					for {
						cl, err := s.readCall()
						if err != nil {
							return
						}
						calls <- cl
					}
				}()
				ctx, cancel := tt.make()
				defer cancel()
				if err := c.Call(ctx, 0, nil, nil); !errors.Is(err, tt.want) {
					t.Fatalf("got %v, want %v", err, tt.want)
				}
				// The late reply is dropped and the client keeps working.
				late := <-calls
				if err := s.send(okReply(late.xid, nil)); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- c.Call(t.Context(), 0, nil, nil) }()
				synctest.Wait()
				next := <-calls
				if err := s.send(okReply(next.xid, nil)); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatalf("call after timeout: %v", err)
				}
				if c.Err() != nil {
					t.Errorf("client died: %v", c.Err())
				}
				if !strings.Contains(logs.String(), "unknown xid") {
					t.Errorf("late reply not logged; logs: %q", logs.String())
				}
			})
		})
	}
}

func TestClient_Call_ContextAlreadyDone(t *testing.T) {
	t.Parallel()
	conn, _ := transports[0].dial(t)
	c := newTestClient(t, conn, Config{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Call(ctx, 0, nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want Canceled", err)
	}
}

func TestClient_Call_MultiFragmentReply(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		c := newTestClient(t, conn, Config{})
		go func() {
			cl, err := s.readCall()
			if err != nil {
				return
			}
			payload := okReply(cl.xid, cl.args)
			_ = s.writeFragments(payload, 4, 8, 20)
		}()
		in := blob(bytes.Repeat([]byte("xyz"), 50))
		var out blob
		if err := c.Call(t.Context(), 1, in, &out); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(in, out) {
			t.Error("reassembled results differ")
		}
	})
}

func TestClient_Call_WritesFragments(t *testing.T) {
	t.Parallel()
	conn, s := transports[0].dial(t)
	c := newTestClient(t, conn, Config{MaxFragmentSize: 16})
	type frag struct {
		n    int
		last bool
	}
	got := make(chan []frag, 1)
	go func() {
		var frags []frag
		var rec []byte
		for {
			var hdr [4]byte
			if _, err := readFull(s, hdr[:]); err != nil {
				return
			}
			h := uint32(hdr[0])<<24 | uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3])
			p := make([]byte, h&maxFragmentBits)
			if _, err := readFull(s, p); err != nil {
				return
			}
			rec = append(rec, p...)
			frags = append(frags, frag{len(p), h&lastFragment != 0})
			if h&lastFragment != 0 {
				break
			}
		}
		got <- frags
		cl, err := parseCall(rec)
		if err == nil {
			_ = s.send(okReply(cl.xid, cl.args))
		}
	}()
	in := blob("0123456789abcdef0123456789")
	var out blob
	if err := c.Call(t.Context(), 1, in, &out); err != nil {
		t.Fatal(err)
	}
	frags := <-got
	if len(frags) < 3 {
		t.Fatalf("got %d fragments, want several", len(frags))
	}
	for i, f := range frags {
		if f.n > 16 || f.last != (i == len(frags)-1) {
			t.Errorf("fragment %d = %+v", i, f)
		}
	}
	if !bytes.Equal(in, out) {
		t.Error("round trip differs")
	}
}

func readFull(s *srv, p []byte) (int, error) {
	n := 0
	for n < len(p) {
		m, err := s.r.Read(p[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// deadClientCase describes a reply that must kill the client.
type deadClientCase struct {
	name string
	send func(s *srv, xid uint32) error
	cfg  Config
	want error
}

func TestClient_Call_FatalReplies(t *testing.T) {
	t.Parallel()
	tests := []deadClientCase{
		{
			name: "record too large",
			cfg:  Config{MaxRecordSize: 64},
			send: func(s *srv, xid uint32) error { return s.send(okReply(xid, make([]byte, 100))) },
			want: ErrRecordTooLarge,
		},
		{
			name: "fragments add up too large",
			cfg:  Config{MaxRecordSize: 64},
			send: func(s *srv, xid uint32) error {
				return s.writeFragments(okReply(xid, make([]byte, 100)), 40)
			},
			want: ErrRecordTooLarge,
		},
		{
			name: "zero-length fragment",
			send: func(s *srv, _ uint32) error { return s.writeFragments(nil) },
			want: ErrMalformed,
		},
		{
			name: "zero-length middle fragment",
			send: func(s *srv, xid uint32) error { return s.writeFragments(okReply(xid, nil), 0) },
			want: ErrMalformed,
		},
		{
			name: "record shorter than xid",
			send: func(s *srv, _ uint32) error { return s.send([]byte{1, 2}) },
			want: ErrMalformed,
		},
		{
			name: "not a reply",
			send: func(s *srv, xid uint32) error {
				e := xdr.NewEncoder(nil)
				e.Uint32(xid)
				e.Uint32(0)
				return s.send(e.Bytes())
			},
			want: ErrMalformed,
		},
		{
			name: "truncated header",
			send: func(s *srv, xid uint32) error { return s.send(replyMsg(xid, 0, 0)) },
			want: ErrMalformed,
		},
		{
			name: "unknown reply_stat",
			send: func(s *srv, xid uint32) error { return s.send(replyMsg(xid, 7)) },
			want: ErrMalformed,
		},
		{
			name: "unknown accept_stat",
			send: func(s *srv, xid uint32) error { return s.send(acceptReply(xid, 99)) },
			want: ErrMalformed,
		},
		{
			name: "truncated prog mismatch",
			send: func(s *srv, xid uint32) error { return s.send(acceptReply(xid, ProgMismatch, 1)) },
			want: ErrMalformed,
		},
		{
			name: "unknown reject_stat",
			send: func(s *srv, xid uint32) error { return s.send(deniedReply(xid, 9)) },
			want: ErrMalformed,
		},
		{
			name: "truncated rpc mismatch",
			send: func(s *srv, xid uint32) error { return s.send(deniedReply(xid, RPCMismatch, 2)) },
			want: ErrMalformed,
		},
		{
			name: "truncated auth error",
			send: func(s *srv, xid uint32) error { return s.send(deniedReply(xid, AuthError)) },
			want: ErrMalformed,
		},
		{
			name: "oversized verifier",
			send: func(s *srv, xid uint32) error {
				e := xdr.NewEncoder(nil)
				e.Uint32(xid)
				for _, w := range []uint32{1, 0, 0, 500} {
					e.Uint32(w)
				}
				e.FixedOpaque(make([]byte, 500))
				return s.send(e.Bytes())
			},
			want: ErrMalformed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, s := transports[0].dial(t)
			c := newTestClient(t, conn, tt.cfg)
			go func() {
				cl, err := s.readCall()
				if err == nil {
					_ = tt.send(s, cl.xid)
				}
			}()
			err := c.Call(t.Context(), 0, nil, nil)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Call = %v, want %v", err, tt.want)
			}
			select {
			case <-c.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("Done not closed")
			}
			if !errors.Is(c.Err(), tt.want) {
				t.Errorf("Err = %v, want %v", c.Err(), tt.want)
			}
			if err := c.Call(t.Context(), 0, nil, nil); !errors.Is(err, tt.want) {
				t.Errorf("call on dead client = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestClient_Call_CallLevelErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		reply func(xid uint32) []byte
		want  error
	}{
		{"prog unavail", func(x uint32) []byte { return acceptReply(x, ProgUnavail) }, &AcceptError{Stat: ProgUnavail}},
		{"prog mismatch", func(x uint32) []byte { return acceptReply(x, ProgMismatch, 3, 4) }, &AcceptError{Stat: ProgMismatch, Low: 3, High: 4}},
		{"proc unavail", func(x uint32) []byte { return acceptReply(x, ProcUnavail) }, &AcceptError{Stat: ProcUnavail}},
		{"garbage args", func(x uint32) []byte { return acceptReply(x, GarbageArgs) }, &AcceptError{Stat: GarbageArgs}},
		{"system err", func(x uint32) []byte { return acceptReply(x, SystemErr) }, &AcceptError{Stat: SystemErr}},
		{"rpc mismatch", func(x uint32) []byte { return deniedReply(x, RPCMismatch, 2, 2) }, &RejectError{Stat: RPCMismatch, Low: 2, High: 2}},
		{"auth error", func(x uint32) []byte { return deniedReply(x, AuthError, 5) }, &RejectError{Stat: AuthError, AuthStat: 5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, s := transports[0].dial(t)
			c := newTestClient(t, conn, Config{})
			go func() {
				for {
					cl, err := s.readCall()
					if err != nil {
						return
					}
					_ = s.send(tt.reply(cl.xid))
				}
			}()
			err := c.Call(t.Context(), 0, nil, nil)
			var ae *AcceptError
			var re *RejectError
			var got error
			if errors.As(err, &ae) {
				got = ae
			} else if errors.As(err, &re) {
				got = re
			}
			if got == nil || got.Error() != tt.want.Error() {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if c.Err() != nil {
				t.Errorf("client died: %v", c.Err())
			}
			if err := c.Call(t.Context(), 0, nil, nil); err == nil {
				t.Error("second call unexpectedly succeeded")
			}
		})
	}
}

func TestClient_Call_ResultErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		results []byte
		res     xdr.Unmarshaler
		want    error
	}{
		{"trailing bytes", append(opaqueBytes([]byte("ab")), 0, 0, 0, 0), new(blob), ErrTrailingData},
		{"short results", []byte{0, 0, 0, 9}, new(blob), xdr.ErrShortBuffer},
		{"unmarshal failure", nil, &failUnmarshal{}, nil},
		{"void with results", []byte{0, 0, 0, 0}, nil, ErrTrailingData},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, s := transports[0].dial(t)
			c := newTestClient(t, conn, Config{})
			go func() {
				cl, err := s.readCall()
				if err == nil {
					_ = s.send(okReply(cl.xid, tt.results))
				}
			}()
			err := c.Call(t.Context(), 0, nil, tt.res)
			if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if c.Err() != nil {
				t.Errorf("client died: %v", c.Err())
			}
		})
	}
}

func TestClient_Call_EncodeErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  Config
		args xdr.Marshaler
		want error
	}{
		{"args fail", Config{}, failMarshal{}, nil},
		{"credential too large", Config{Cred: Cred{Flavor: FlavorSys, Body: make([]byte, 401)}}, nil, xdr.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, _ := transports[0].dial(t)
			c := newTestClient(t, conn, tt.cfg)
			err := c.Call(t.Context(), 0, tt.args, nil)
			if err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if c.Err() != nil {
				t.Errorf("client died: %v", c.Err())
			}
		})
	}
}

func TestClient_ServerClosesMidCall(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		const n = 5
		c := newTestClient(t, conn, Config{})
		go func() {
			for range n {
				if _, err := s.readCall(); err != nil {
					return
				}
			}
			_ = s.conn.Close()
		}()
		errs := make(chan error, n)
		for range n {
			go func() { errs <- c.Call(t.Context(), 0, nil, nil) }()
		}
		for range n {
			if err := <-errs; err == nil {
				t.Error("pending call succeeded")
			}
		}
		<-c.Done()
		if c.Err() == nil || errors.Is(c.Err(), ErrClosed) {
			t.Errorf("Err = %v, want connection failure", c.Err())
		}
	})
}

func TestClient_ServerClosesMidRecord(t *testing.T) {
	t.Parallel()
	conn, s := transports[0].dial(t)
	c := newTestClient(t, conn, Config{})
	go func() {
		if _, err := s.readCall(); err != nil {
			return
		}
		_ = s.writeFrag([]byte{1, 2, 3, 4}, false)
		_ = s.conn.Close()
	}()
	if err := c.Call(t.Context(), 0, nil, nil); err == nil {
		t.Fatal("call succeeded")
	}
	<-c.Done()
}

func TestClient_WriteError(t *testing.T) {
	t.Parallel()
	conn, s := transports[0].dial(t)
	_ = s.conn.Close()
	c := newTestClient(t, conn, Config{})
	err := c.Call(t.Context(), 0, nil, nil)
	if err == nil {
		t.Fatal("call succeeded")
	}
	<-c.Done()
	if c.Err() == nil {
		t.Error("Err nil after write failure")
	}
}

func TestClient_Close(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn, s := transports[0].dial(t)
		c := NewClient(conn, Config{Prog: 1, Vers: 1})
		go func() {
			for {
				if _, err := s.readCall(); err != nil {
					return
				}
			}
		}()
		const n = 10
		errs := make(chan error, n)
		for range n {
			go func() { errs <- c.Call(t.Context(), 0, nil, nil) }()
		}
		synctest.Wait()
		if err := c.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		for range n {
			if err := <-errs; !errors.Is(err, ErrClosed) {
				t.Errorf("pending call = %v, want ErrClosed", err)
			}
		}
		select {
		case <-c.Done():
		default:
			t.Error("Done not closed")
		}
		if !errors.Is(c.Err(), ErrClosed) {
			t.Errorf("Err = %v, want ErrClosed", c.Err())
		}
		if err := c.Call(t.Context(), 0, nil, nil); !errors.Is(err, ErrClosed) {
			t.Errorf("call after Close = %v, want ErrClosed", err)
		}
		// Leaving the bubble proves no goroutine (reader, callers, server) leaked.
	})
}

func TestClient_Close_Concurrent(t *testing.T) {
	forTransports(t, func(t *testing.T, conn net.Conn, s *srv) {
		go s.echo()
		c := newTestClient(t, conn, Config{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { _ = c.Close() })
			wg.Go(func() { _ = c.Call(t.Context(), 0, nil, nil) })
		}
		wg.Wait()
	})
}

func TestClient_NoGoroutineLeakOnFailure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn, s := transports[0].dial(t)
		c := NewClient(conn, Config{Prog: 1, Vers: 1, MaxRecordSize: 32})
		go func() {
			cl, err := s.readCall()
			if err == nil {
				_ = s.send(okReply(cl.xid, make([]byte, 64)))
			}
			_ = s.conn.Close()
		}()
		if err := c.Call(t.Context(), 0, nil, nil); !errors.Is(err, ErrRecordTooLarge) {
			t.Fatalf("got %v", err)
		}
		_ = c.Close()
	})
}

func TestClient_UnknownXIDDropped(t *testing.T) {
	t.Parallel()
	conn, s := transports[0].dial(t)
	var logs logBuf
	c := newTestClient(t, conn, Config{Logger: logx.New(debugLogger(&logs))})
	go func() {
		cl, err := s.readCall()
		if err != nil {
			return
		}
		_ = s.send(okReply(cl.xid+1000, nil)) // nobody waits for this
		_ = s.send(okReply(cl.xid, nil))
	}()
	if err := c.Call(t.Context(), 0, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "unknown xid") {
		t.Errorf("logs = %q", logs.String())
	}
}

func TestNewClient_Defaults(t *testing.T) {
	t.Parallel()
	conn, _ := transports[0].dial(t)
	c := newTestClient(t, conn, Config{MaxFragmentSize: 1 << 31})
	if c.cfg.MaxInFlight != DefaultMaxInFlight || c.cfg.MaxRecordSize != DefaultMaxRecordSize {
		t.Errorf("defaults not applied: %+v", c.cfg)
	}
	if c.cfg.MaxFragmentSize != maxFragmentBits {
		t.Errorf("MaxFragmentSize = %d, want clamp to %d", c.cfg.MaxFragmentSize, maxFragmentBits)
	}
	if c.Err() != nil {
		t.Errorf("fresh client Err = %v", c.Err())
	}
}

func TestAuthSys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		machine string
		gids    []uint32
		wantErr bool
	}{
		{"minimal", "", nil, false},
		{"max machine name", strings.Repeat("m", 255), nil, false},
		{"machine name too long", strings.Repeat("m", 256), nil, true},
		{"max gids", "h", make([]uint32, 16), false},
		{"too many gids", "h", make([]uint32, 17), true},
		{"max everything", strings.Repeat("m", 255), make([]uint32, 16), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cred, err := AuthSys(1, tt.machine, 2, 3, tt.gids)
			if tt.wantErr {
				if !errors.Is(err, xdr.ErrTooLarge) {
					t.Fatalf("got %v, want ErrTooLarge", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cred.Flavor != FlavorSys || len(cred.Body) > 400 || len(cred.Body)%4 != 0 {
				t.Errorf("cred = flavor %d, %d bytes", cred.Flavor, len(cred.Body))
			}
		})
	}
}

func TestAuthSys_BodyLimit(t *testing.T) {
	t.Parallel()
	// The declared field maxima keep the body under 400 bytes, so the
	// guard is a backstop; check it directly through encodeAuth.
	e := xdr.NewEncoder(nil)
	if err := encodeAuth(e, FlavorSys, make([]byte, 401)); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("got %v, want ErrTooLarge", err)
	}
}

func TestAuthNone(t *testing.T) {
	t.Parallel()
	if c := AuthNone(); c.Flavor != FlavorNone || len(c.Body) != 0 {
		t.Errorf("AuthNone = %+v", c)
	}
}

func TestErrors_String(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want string
	}{
		{&AcceptError{Stat: ProcUnavail}, "PROC_UNAVAIL"},
		{&AcceptError{Stat: ProgMismatch, Low: 2, High: 4}, "versions 2 to 4"},
		{&AcceptError{Stat: 42}, "accept_stat(42)"},
		{&RejectError{Stat: RPCMismatch, Low: 2, High: 2}, "RPC_MISMATCH"},
		{&RejectError{Stat: AuthError, AuthStat: 5}, "auth_stat 5"},
		{&RejectError{Stat: 9}, "reject_stat(9)"},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); !strings.Contains(got, tt.want) {
			t.Errorf("%T error %q lacks %q", tt.err, got, tt.want)
		}
	}
}

func FuzzReplyDecode(f *testing.F) {
	f.Add(okReply(1, opaqueBytes([]byte("x"))))
	f.Add(acceptReply(1, ProgMismatch, 1, 2))
	f.Add(deniedReply(1, AuthError, 3))
	f.Add(deniedReply(1, RPCMismatch, 2, 2))
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 1, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, rec []byte) {
		h, err := decodeReply(rec)
		if err == nil && h.err == nil && len(h.results) > len(rec) {
			t.Fatalf("results longer than record")
		}
		_, _ = peekXID(rec)
		// Also feed the bytes through record framing as a raw stream.
		_, _ = readRecord(bufioReader(rec), 1<<16)
	})
}

// TestClient_Call_WriteHonoursCtx covers M2: a request write blocked on a
// peer that never reads ends with ctx, and the client is dead afterwards
// because half a record may be on the wire.
func TestClient_Call_WriteHonoursCtx(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		conn, _ := transports[0].dial(t) // net.Pipe: a write blocks until the peer reads, and nobody reads
		c := newTestClient(t, conn, Config{})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		err := c.Call(ctx, 0, nil, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Call error = %v, want context.DeadlineExceeded", err)
		}
		select {
		case <-c.Done():
		default:
			t.Fatal("client still usable after an interrupted write")
		}
		if cerr := c.Err(); cerr == nil || errors.Is(cerr, ErrClosed) {
			t.Errorf("Err() = %v, want the write failure", cerr)
		}
		if err := c.Call(t.Context(), 0, nil, nil); err == nil {
			t.Error("Call on the dead client succeeded")
		}
	})
}
