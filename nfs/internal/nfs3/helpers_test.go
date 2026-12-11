package nfs3

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
)

func marshal(tb testing.TB, m xdr.Marshaler) []byte {
	tb.Helper()
	b, err := EncodeResult(m)
	if err != nil {
		tb.Fatalf("marshal: %v", err)
	}
	return b
}

// decode decodes b into u with limits like those of a client and fails on
// trailing bytes.
func decode(b []byte, u xdr.Unmarshaler) error {
	d := xdr.NewDecoder(b, xdr.Limits{MaxOpaque: 1 << 16, MaxArray: 1 << 12, MaxDepth: 1 << 12})
	if err := u.UnmarshalXDR(d); err != nil {
		return err
	}
	if n := d.Remaining(); n != 0 {
		return errors.New("trailing bytes")
	}
	return nil
}

func roundTrip[T any, P interface {
	*T
	xdr.Marshaler
	xdr.Unmarshaler
}](t *testing.T, in T) {
	t.Helper()
	b := marshal(t, P(&in))
	var out T
	if err := decode(b, P(&out)); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", out, in)
	}
}

func sampleAttr(id uint64) *Fattr3 {
	return &Fattr3{
		Type: 1, Mode: 0o644, Nlink: 1, Uid: 1000, Gid: 1000, Size: Size3(id * 10), Used: 4096,
		Rdev: Specdata3{Specdata1: 1, Specdata2: 2}, Fsid: 7, Fileid: Fileid3(id),
		Atime: Nfstime3{Seconds: 1, Nseconds: 2}, Mtime: Nfstime3{Seconds: 3, Nseconds: 4}, Ctime: Nfstime3{Seconds: 5, Nseconds: 6},
	}
}

// handler answers one procedure: it gets the raw arguments and returns the
// result to send, or nil for an empty result.
type handler func(args []byte) xdr.Marshaler

// serve runs an RPC server on one end of a pipe and returns a client on the
// other end. A procedure without a handler is answered with PROC_UNAVAIL.
func serve(t *testing.T, prog, vers uint32, handlers map[uint32]handler) *sunrpc.Client {
	t.Helper()
	cli, srv := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = srv.Close() }()
		for {
			if err := serveOne(srv, handlers); err != nil {
				return
			}
		}
	}()
	c := sunrpc.NewClient(cli, sunrpc.Config{Prog: prog, Vers: vers})
	t.Cleanup(func() {
		_ = c.Close()
		<-done
	})
	return c
}

func serveOne(conn net.Conn, handlers map[uint32]handler) error {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	rec := make([]byte, binary.BigEndian.Uint32(hdr[:])&^(1<<31))
	if _, err := io.ReadFull(conn, rec); err != nil {
		return err
	}
	d := xdr.NewDecoder(rec, xdr.Limits{})
	var w [6]uint32 // xid, mtype, rpcvers, prog, vers, proc
	for i := range w {
		v, err := d.Uint32()
		if err != nil {
			return err
		}
		w[i] = v
	}
	for range 2 { // credential and verifier
		if _, err := d.Uint32(); err != nil {
			return err
		}
		if _, err := d.Opaque(400); err != nil {
			return err
		}
	}
	e := xdr.NewEncoder(make([]byte, 4))
	e.Uint32(w[0]) // xid
	e.Uint32(1)    // REPLY
	e.Uint32(0)    // MSG_ACCEPTED
	e.Uint32(0)    // verifier flavor
	e.Uint32(0)    // verifier length
	if h, ok := handlers[w[5]]; ok {
		e.Uint32(0) // SUCCESS
		if res := h(rec[d.Offset():]); res != nil {
			if err := res.MarshalXDR(e); err != nil {
				return err
			}
		}
	} else {
		e.Uint32(sunrpc.ProcUnavail)
	}
	out := e.Bytes()
	binary.BigEndian.PutUint32(out, uint32(len(out)-4)|1<<31) //nolint:gosec // test replies are tiny
	_, err := conn.Write(out)
	return err
}

// rawResult sends pre-encoded bytes as a result.
type rawResult []byte

func (r rawResult) MarshalXDR(e *xdr.Encoder) error {
	e.FixedOpaque(r)
	return nil
}
