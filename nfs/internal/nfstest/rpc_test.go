package nfstest

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// callHeader encodes an RPC CALL header up to the procedure arguments.
func callHeader(xid, rpcvers, prog, vers, proc, flavor uint32, body []byte) []byte {
	var e xdr.Encoder
	for _, v := range []uint32{xid, 0, rpcvers, prog, vers, proc, flavor} {
		e.Uint32(v)
	}
	_ = e.Opaque(body, 0)
	e.Uint32(0) // verifier flavor
	e.Uint32(0) // verifier length
	return e.Bytes()
}

func writeFragments(t *testing.T, c net.Conn, rec []byte, sizes ...int) {
	t.Helper()
	for i, n := range sizes {
		if n > len(rec) || i == len(sizes)-1 {
			n = len(rec)
		}
		h := uint32(n) //nolint:gosec // test records are small
		if n == len(rec) {
			h |= lastFragment
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, h), rec[:n]...)); err != nil {
			t.Fatal(err)
		}
		rec = rec[n:]
	}
}

// rawExchange sends one record and reads one reply record.
func rawExchange(t *testing.T, s *Server, rec []byte, sizes ...int) []byte {
	t.Helper()
	c, err := s.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	writeFragments(t, c, rec, append(sizes, len(rec))...)
	reply, err := readRecord(bufio.NewReader(c), 1<<20)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return reply
}

func u32s(b []byte) []uint32 {
	var out []uint32
	for len(b) >= 4 {
		out = append(out, binary.BigEndian.Uint32(b))
		b = b[4:]
	}
	return out
}

func TestRPCReplies(t *testing.T) {
	t.Parallel()
	emptyCompound := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} // tag "", minor 0, no ops
	tests := []struct {
		name string
		rec  []byte
		want []uint32 // xid, REPLY, then the words that follow
	}{
		{"null", callHeader(7, 2, nfsProgram, 4, 0, 0, nil), []uint32{7, 1, 0, 0, 0, 0}},
		{"auth sys", callHeader(8, 2, nfsProgram, 4, 0, 1, make([]byte, 20)), []uint32{8, 1, 0, 0, 0, 0}},
		{"wrong program", callHeader(9, 2, 100005, 4, 0, 0, nil), []uint32{9, 1, 0, 0, 0, acceptProgUnavail}},
		{"wrong version", callHeader(10, 2, nfsProgram, 3, 0, 0, nil), []uint32{10, 1, 0, 0, 0, acceptProgMismatch, 4, 4}},
		{"wrong procedure", callHeader(11, 2, nfsProgram, 4, 9, 0, nil), []uint32{11, 1, 0, 0, 0, acceptProcUnavail}},
		{"rpc version", callHeader(12, 3, nfsProgram, 4, 0, 0, nil), []uint32{12, 1, 1, rejectRPCMismatch, 2, 2}},
		{"gss rejected", callHeader(13, 2, nfsProgram, 4, 0, 6, nil), []uint32{13, 1, 1, rejectAuthError, authTooWeak}},
		{"null with arguments", append(callHeader(14, 2, nfsProgram, 4, 0, 0, nil), 0, 0, 0, 0), []uint32{14, 1, 0, 0, 0, acceptGarbageArgs}},
		{"garbage compound", append(callHeader(15, 2, nfsProgram, 4, 1, 0, nil), 0xff, 0xff), []uint32{15, 1, 0, 0, 0, acceptGarbageArgs}},
		{"trailing bytes", append(callHeader(16, 2, nfsProgram, 4, 1, 0, nil), append(emptyCompound, 0, 0, 0, 1)...), []uint32{16, 1, 0, 0, 0, acceptGarbageArgs}},
		{"compound", append(callHeader(17, 2, nfsProgram, 4, 1, 0, nil), emptyCompound...), []uint32{17, 1, 0, 0, 0, 0, 0, 0, 0}},
		{"short call header", callHeader(18, 2, nfsProgram, 4, 0, 0, nil)[:20], []uint32{18, 1, 0, 0, 0, acceptGarbageArgs}},
	}
	s := NewServer(t, testFS(), nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := u32s(rawExchange(t, s, tt.rec))
			if !equalU32(got, tt.want) {
				t.Errorf("reply = %v, want %v", got, tt.want)
			}
		})
	}
}

func equalU32(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestMultiFragmentRequest(t *testing.T) {
	t.Parallel()
	s := NewServer(t, testFS(), nil)
	rec := append(callHeader(21, 2, nfsProgram, 4, 1, 0, nil), 0, 0, 0, 3, 'a', 'b', 'c', 0, 0, 0, 0, 0, 0, 0, 0, 0)
	for _, sizes := range [][]int{{1}, {4, 4, 4}, {7, 13, 29}, {len(rec) - 1}} {
		got := rawExchange(t, s, rec, sizes...)
		words := u32s(got)
		// accepted SUCCESS, then COMPOUND4res: status 0, tag "abc" padded, 0 results
		if len(words) != 10 || words[5] != 0 || words[6] != 0 || words[7] != 3 || words[9] != 0 {
			t.Errorf("fragments %v: reply words %v", sizes, words)
		}
	}
}

func TestSunrpcClientSeesRPCErrors(t *testing.T) {
	t.Parallel()
	s := NewServer(t, testFS(), nil)
	conn, err := s.Dial()
	if err != nil {
		t.Fatal(err)
	}
	c := sunrpc.NewClient(conn, sunrpc.Config{Prog: nfsProgram, Vers: 3})
	t.Cleanup(func() { _ = c.Close() })
	err = c.Call(context.Background(), 0, nil, nil)
	var ae *sunrpc.AcceptError
	if !errors.As(err, &ae) || ae.Stat != sunrpc.ProgMismatch || ae.Low != 4 || ae.High != 4 {
		t.Fatalf("err = %v, want PROG_MISMATCH 4..4", err)
	}
	c2 := sunrpc.NewClient(mustDial(t, s), sunrpc.Config{Prog: nfsProgram, Vers: 4})
	t.Cleanup(func() { _ = c2.Close() })
	if err := c2.Call(context.Background(), 0, nil, nil); err != nil {
		t.Fatalf("NULL: %v", err)
	}
	var res nfs4.COMPOUND4res
	if err := c2.Call(context.Background(), procCompound, &nfs4.COMPOUND4args{}, &res); err != nil {
		t.Fatalf("empty COMPOUND: %v", err)
	}
	if st := s.Stats(); st.NullCalls != 1 || st.Compounds != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func mustDial(t testing.TB, s *Server) net.Conn {
	t.Helper()
	c, err := s.Dial()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestOversizedRequestDropsConnection(t *testing.T) {
	t.Parallel()
	s := NewServer(t, testFS(), nil)
	c := mustDial(t, s)
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	// A fragment that promises more than the server accepts.
	if _, err := c.Write(binary.BigEndian.AppendUint32(nil, lastFragment|(maxRecord+1))); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(c).ReadByte(); err == nil {
		t.Fatal("connection still open after an oversized record")
	}
}

func TestZeroLengthFragmentDropsConnection(t *testing.T) {
	t.Parallel()
	s := NewServer(t, testFS(), nil)
	c := mustDial(t, s)
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(c).ReadByte(); err == nil {
		t.Fatal("connection still open after a zero-length fragment")
	}
}
