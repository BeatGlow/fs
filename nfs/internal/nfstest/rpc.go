package nfstest

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/BeatGlow/fs/internal/xdr"
)

// RPC constants from RFC 5531.
const (
	msgCall  = 0
	msgReply = 1

	replyAccepted = 0
	replyDenied   = 1

	acceptSuccess      = 0
	acceptProgUnavail  = 1
	acceptProgMismatch = 2
	acceptProcUnavail  = 3
	acceptGarbageArgs  = 4
	acceptSystemErr    = 5

	rejectRPCMismatch = 0
	rejectAuthError   = 1

	authBadCred   = 1
	authTooWeak   = 5
	flavorNone    = 0
	flavorSys     = 1
	maxAuthBody   = 400
	lastFragment  = 1 << 31
	fragmentLimit = lastFragment - 1
)

// conn is one client connection. Its goroutine reads a call, executes it and
// writes the reply before reading the next, so replies keep call order.
type conn struct {
	s *Server
	c net.Conn
}

func (cn *conn) run() {
	br := bufio.NewReader(cn.c)
	for {
		rec, err := readRecord(br, maxRecord)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				cn.s.opts.Logf("nfstest: read: %v", err)
			}
			return
		}
		xid, reply, ok := cn.handleCall(rec)
		if !ok {
			return
		}
		if err := cn.writeReply(xid, reply); err != nil {
			return
		}
	}
}

// readRecord reads one record, joining its fragments.
func readRecord(r *bufio.Reader, limit int) ([]byte, error) {
	var rec []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if len(rec) > 0 && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		h := binary.BigEndian.Uint32(hdr[:])
		n := int(h & fragmentLimit)
		if n == 0 || len(rec)+n > limit {
			return nil, fmt.Errorf("bad fragment of %d bytes after %d", n, len(rec))
		}
		start := len(rec)
		rec = append(rec, make([]byte, n)...)
		if _, err := io.ReadFull(r, rec[start:]); err != nil {
			return nil, err
		}
		if h&lastFragment != 0 {
			return rec, nil
		}
	}
}

// handleCall decodes the RPC header of rec and runs the call. It returns the
// XID and the reply record; ok is false when the connection must be dropped.
func (cn *conn) handleCall(rec []byte) (xid uint32, reply []byte, ok bool) {
	d := xdr.NewDecoder(rec, xdr.Limits{MaxOpaque: maxAuthBody})
	xid, err := d.Uint32()
	if err != nil {
		return 0, nil, false
	}
	mtype, err := d.Uint32()
	if err != nil {
		return 0, nil, false
	}
	if mtype != msgCall {
		// A stray reply or unknown message: nothing to answer.
		return xid, nil, true
	}
	var hdr [4]uint32 // rpcvers, prog, vers, proc
	for i := range hdr {
		if hdr[i], err = d.Uint32(); err != nil {
			return xid, acceptReply(xid, acceptGarbageArgs), true
		}
	}
	if hdr[0] != 2 {
		return xid, deniedMismatch(xid, 2, 2), true
	}
	flavor, err := readAuth(d)
	if err != nil {
		return xid, acceptReply(xid, acceptGarbageArgs), true
	}
	if _, err := readAuth(d); err != nil { // verifier
		return xid, acceptReply(xid, acceptGarbageArgs), true
	}
	if status, bad := checkCred(flavor); bad {
		return xid, deniedAuth(xid, status), true
	}
	prog, vers, proc := hdr[1], hdr[2], hdr[3]
	cn.s.opts.Logf("nfstest: call xid=%d prog=%d vers=%d proc=%d", xid, prog, vers, proc)
	args := rec[d.Offset():]
	switch prog {
	case nfsProgram:
		low, high := cn.s.nfsVersions()
		switch {
		case vers < low || vers > high:
			return xid, progMismatch(xid, low, high), true
		case vers == nfsVersion3:
			reply, ok = cn.serveNFS3(xid, proc, args)
			return xid, reply, ok
		}
		reply, ok = cn.serveNFS4(xid, proc, args, len(rec))
		return xid, reply, ok
	case mountProgram:
		if !cn.s.opts.V3 {
			return xid, acceptReply(xid, acceptProgUnavail), true
		}
		if vers != mountVersion {
			return xid, progMismatch(xid, mountVersion, mountVersion), true
		}
		reply, ok = cn.serveMount(xid, proc, args)
		return xid, reply, ok
	case pmapProgram:
		if !cn.s.opts.V3 {
			return xid, acceptReply(xid, acceptProgUnavail), true
		}
		if vers != pmapVersion {
			return xid, progMismatch(xid, pmapVersion, pmapVersion), true
		}
		reply, ok = cn.servePortmap(xid, proc, args)
		return xid, reply, ok
	}
	return xid, acceptReply(xid, acceptProgUnavail), true
}

// serveNFS4 runs a call of NFS version 4.
func (cn *conn) serveNFS4(xid, proc uint32, args []byte, recLen int) (reply []byte, ok bool) {
	switch proc {
	case procNull:
		cn.s.mu.Lock()
		cn.s.st.nullCalls++
		cn.s.mu.Unlock()
		if len(args) != 0 {
			return acceptReply(xid, acceptGarbageArgs), true
		}
		return acceptReply(xid, acceptSuccess), true
	case procCompound:
		res, garbage := cn.s.compound(cn, args, recLen)
		if garbage {
			return acceptReply(xid, acceptGarbageArgs), true
		}
		return append(acceptReply(xid, acceptSuccess), res...), true
	}
	return acceptReply(xid, acceptProcUnavail), true
}

func readAuth(d *xdr.Decoder) (flavor uint32, err error) {
	if flavor, err = d.Uint32(); err != nil {
		return 0, err
	}
	_, err = d.Opaque(maxAuthBody)
	return flavor, err
}

func checkCred(flavor uint32) (status uint32, bad bool) {
	switch flavor {
	case flavorNone, flavorSys:
		return 0, false
	}
	return authTooWeak, true
}

// acceptReply starts an accepted reply with the given accept_stat. A
// SUCCESS reply is followed by the procedure results.
func acceptReply(xid, stat uint32) []byte {
	var e xdr.Encoder
	e.Uint32(xid)
	e.Uint32(msgReply)
	e.Uint32(replyAccepted)
	e.Uint32(flavorNone) // verifier
	e.Uint32(0)
	e.Uint32(stat)
	return e.Bytes()
}

func progMismatch(xid, low, high uint32) []byte {
	r := acceptReply(xid, acceptProgMismatch)
	return binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(r, low), high)
}

func deniedMismatch(xid, low, high uint32) []byte {
	var e xdr.Encoder
	e.Uint32(xid)
	e.Uint32(msgReply)
	e.Uint32(replyDenied)
	e.Uint32(rejectRPCMismatch)
	e.Uint32(low)
	e.Uint32(high)
	return e.Bytes()
}

func deniedAuth(xid, stat uint32) []byte {
	var e xdr.Encoder
	e.Uint32(xid)
	e.Uint32(msgReply)
	e.Uint32(replyDenied)
	e.Uint32(rejectAuthError)
	e.Uint32(stat)
	return e.Bytes()
}

// writeReply sends reply as a record, applying connection-level faults.
// A nil reply means the call needs no answer.
func (cn *conn) writeReply(xid uint32, reply []byte) error {
	if reply == nil {
		return nil
	}
	f := cn.s.faults
	if f.beforeReply() {
		return errors.New("nfstest: dropped by fault")
	}
	if d := f.replyDelayValue(); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-cn.s.done:
			t.Stop()
			return net.ErrClosed
		}
	}
	if f.takeWrongXID() {
		binary.BigEndian.PutUint32(reply, xid+1)
	}
	switch {
	case f.takeTruncate():
		_, _ = cn.c.Write(fragmentHeader(len(reply), true))
		_, _ = cn.c.Write(reply[:len(reply)/2])
		return errors.New("nfstest: truncated by fault")
	case f.takeOversize():
		_, _ = cn.c.Write(fragmentHeader(1<<30, true))
		_, _ = cn.c.Write(reply[:min(len(reply), 8)])
		return errors.New("nfstest: oversized by fault")
	}
	if err := cn.writeRecord(reply); err != nil {
		return err
	}
	if f.afterReply() {
		return errors.New("nfstest: dropped by fault")
	}
	return nil
}

func fragmentHeader(n int, last bool) []byte {
	h := uint32(n) //nolint:gosec // callers pass n below 2^31
	if last {
		h |= lastFragment
	}
	return binary.BigEndian.AppendUint32(nil, h)
}

func (cn *conn) writeRecord(p []byte) error {
	frag := len(p)
	if m := cn.s.opts.MaxFragment; m > 0 {
		frag = m
	}
	for {
		n := min(len(p), frag)
		buf := append(fragmentHeader(n, n == len(p)), p[:n]...)
		if _, err := cn.c.Write(buf); err != nil {
			return err
		}
		p = p[n:]
		if len(p) == 0 {
			return nil
		}
	}
}
