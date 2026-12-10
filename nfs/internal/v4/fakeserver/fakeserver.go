// Package fakeserver is a minimal in-memory NFSv4 RPC endpoint for unit
// tests of the client packages. It answers NULL and hands every COMPOUND to
// a test-supplied function; it holds no file system of its own.
package fakeserver

import (
	"encoding/binary"
	"io"
	"net"
	"sync"

	"github.com/beatglow/fs/internal/xdr"
	"github.com/beatglow/fs/nfs/internal/nfs4"
)

// Server answers RPC calls on connections made by [Server.Conn].
type Server struct {
	// Compound answers COMPOUND calls. A nil result is treated as a
	// dropped call: no reply is sent.
	Compound func(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res

	// Accept, when non-zero, is sent as the RPC accept_stat of every call
	// instead of executing it. With AcceptProgMismatch it also carries the
	// supported range 2..3.
	Accept uint32
}

// AcceptProgMismatch is the RPC PROG_MISMATCH accept_stat.
const AcceptProgMismatch = 2

// Conn returns the client end of a new in-memory connection. The server
// goroutine exits when either end is closed.
func (s *Server) Conn() net.Conn {
	cli, srv := net.Pipe()
	go s.serve(srv)
	return cli
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close() //nolint:errcheck // test fake
	var wmu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		rec, err := readRecord(conn)
		if err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			reply := s.handle(rec)
			if reply == nil {
				return
			}
			wmu.Lock()
			defer wmu.Unlock()
			_ = writeRecord(conn, reply)
		}()
	}
}

func readRecord(r io.Reader) ([]byte, error) {
	var out []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		h := binary.BigEndian.Uint32(hdr[:])
		buf := make([]byte, h&0x7fffffff)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out = append(out, buf...)
		if h&0x80000000 != 0 {
			return out, nil
		}
	}
}

func writeRecord(w io.Writer, rec []byte) error {
	buf := binary.BigEndian.AppendUint32(nil, uint32(len(rec))|0x80000000) //nolint:gosec // test fake
	_, err := w.Write(append(buf, rec...))
	return err
}

func (s *Server) handle(rec []byte) []byte {
	d := xdr.NewDecoder(rec, xdr.Limits{})
	var hdr [6]uint32 // xid, mtype, rpcvers, prog, vers, proc
	for i := range hdr {
		v, err := d.Uint32()
		if err != nil {
			return nil
		}
		hdr[i] = v
	}
	for range 2 { // cred and verf
		if _, err := d.Uint32(); err != nil {
			return nil
		}
		if _, err := d.Opaque(0); err != nil {
			return nil
		}
	}
	var e xdr.Encoder
	e.Uint32(hdr[0])
	e.Uint32(1) // REPLY
	e.Uint32(0) // MSG_ACCEPTED
	e.Uint32(0) // verf flavor
	e.Uint32(0) // verf length
	if s.Accept != 0 {
		e.Uint32(s.Accept)
		if s.Accept == AcceptProgMismatch {
			e.Uint32(2)
			e.Uint32(3)
		}
		return e.Bytes()
	}
	e.Uint32(0) // SUCCESS
	if hdr[5] == nfs4.NFSPROC4_NULL {
		return e.Bytes()
	}
	var args nfs4.COMPOUND4args
	if err := args.UnmarshalXDR(d); err != nil {
		return nil
	}
	res := s.Compound(&args)
	if res == nil {
		return nil
	}
	if err := res.MarshalXDR(&e); err != nil {
		return nil
	}
	return e.Bytes()
}
