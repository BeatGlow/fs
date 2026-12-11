package v3

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// The fake is a scripted RPC server for the portmapper, MOUNT and NFS. It
// answers every call with the handler registered for its program and
// procedure. The defaults serve a small in-memory tree; a test replaces a
// handler to inject a failure. Connections are net.Pipe pairs handed out by
// the fake's dialer, so no test touches the network.

const (
	testAddr     = "nfs.test:2049"
	testPortmap  = "nfs.test:111"
	testMountAdr = "nfs.test:20048"
	testExport   = "/export"
	testMountPrt = 20048
)

// Accept statuses a reply can carry besides SUCCESS.
const (
	acceptProgUnavail  = 1
	acceptProgMismatch = 2
	acceptProcUnavail  = 3
)

// reply is what a handler answers with.
type reply struct {
	body   []byte // procedure result for a SUCCESS reply
	accept uint32 // accept_stat; zero is SUCCESS
	drop   bool   // close the connection without answering
}

type handler func(args []byte) reply

type callRec struct {
	prog, proc uint32
	flavor     uint32
	conn       int
}

type node struct {
	name string
	fh   []byte
	attr nfs3.Fattr3
	kids []*node
	data []byte
	link string
}

type fakeServer struct {
	t *testing.T

	mu       sync.Mutex
	handlers map[uint64]handler
	calls    []callRec
	dialed   []string
	refuse   map[string]bool
	conns    []net.Conn
	nconn    int // connections accepted for the NFS program only
	nfsConns map[int]bool
	wg       sync.WaitGroup

	// Tree and knobs of the default handlers.
	root      *node
	byFH      map[string]*node
	mountFH   []byte
	flavors   []int32
	rtmax     uint32
	rtpref    uint32
	readCap   int  // most bytes one READ returns; zero means no cap
	pageSize  int  // most entries per directory page; zero means all
	noPlus    bool // answer READDIRPLUS with NFS3ERR_NOTSUPP
	noAttrs   bool // LOOKUP and READDIRPLUS send no attributes
	verf      [8]byte
	mountPort uint32
	unmounted []string
}

func newFake(t *testing.T) *fakeServer {
	t.Helper()
	fk := &fakeServer{
		t:         t,
		handlers:  make(map[uint64]handler),
		refuse:    make(map[string]bool),
		byFH:      make(map[string]*node),
		nfsConns:  make(map[int]bool),
		flavors:   []int32{flavorSys},
		rtmax:     1 << 20,
		rtpref:    64 << 10,
		mountPort: testMountPrt,
		verf:      [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	fk.root = fk.add(nil, "", nfs3.NF3DIR, 0o755, nil)
	fk.mountFH = fk.root.fh
	fk.installDefaults()
	t.Cleanup(fk.close)
	return fk
}

// add creates a child of dir (nil for the root) and returns it.
func (fk *fakeServer) add(dir *node, name string, typ nfs3.Ftype3, mode uint32, data []byte) *node {
	id := uint64(len(fk.byFH) + 1)
	n := &node{name: name, fh: fmt.Appendf(nil, "fh-%d", id), data: data}
	n.attr = nfs3.Fattr3{
		Type: typ, Mode: nfs3.Mode3(mode), Nlink: 1, Uid: 1000, Gid: 100, Size: nfs3.Size3(len(data)),
		Fsid: 77, Fileid: nfs3.Fileid3(id),
		Atime: nfs3.Nfstime3{Seconds: 1000}, Mtime: nfs3.Nfstime3{Seconds: 2000}, Ctime: nfs3.Nfstime3{Seconds: 3000, Nseconds: 5},
	}
	fk.byFH[string(n.fh)] = n
	if dir != nil {
		dir.kids = append(dir.kids, n)
	}
	return n
}

func (fk *fakeServer) cfg() proto.Config {
	return proto.Config{
		Addr:         testAddr,
		Export:       testExport,
		MountPort:    0,
		PortmapAddr:  testPortmap,
		UID:          1000,
		GID:          100,
		DialTimeout:  5 * time.Second,
		CallTimeout:  5 * time.Second,
		RetryTimeout: 2 * time.Second,
		Dialer:       fk.dial,
	}
}

func (fk *fakeServer) set(prog, proc uint32, h handler) {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	fk.handlers[uint64(prog)<<32|uint64(proc)] = h
}

func (fk *fakeServer) handlerFor(prog, proc uint32) handler {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	return fk.handlers[uint64(prog)<<32|uint64(proc)]
}

// count returns how many calls of the procedure the server has received.
func (fk *fakeServer) count(prog, proc uint32) int {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	n := 0
	for _, c := range fk.calls {
		if c.prog == prog && c.proc == proc {
			n++
		}
	}
	return n
}

// flavorOf returns the credential flavor of the first call of the procedure.
func (fk *fakeServer) flavorOf(prog, proc uint32) (uint32, bool) {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	for _, c := range fk.calls {
		if c.prog == prog && c.proc == proc {
			return c.flavor, true
		}
	}
	return 0, false
}

func (fk *fakeServer) dialedAddrs() []string {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	return slices.Clone(fk.dialed)
}

// nfsConnections returns how many connections have carried an NFS call.
func (fk *fakeServer) nfsConnections() int {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	return len(fk.nfsConns)
}

var errRefused = errors.New("connection refused")

func (fk *fakeServer) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fk.mu.Lock()
	fk.dialed = append(fk.dialed, addr)
	if fk.refuse[addr] {
		fk.mu.Unlock()
		return nil, errRefused
	}
	fk.nconn++
	id := fk.nconn
	cli, srv := net.Pipe()
	fk.conns = append(fk.conns, srv)
	fk.wg.Add(1)
	fk.mu.Unlock()
	go func() {
		defer fk.wg.Done()
		fk.serve(id, srv)
	}()
	return cli, nil
}

// dropConnections closes every server side connection.
func (fk *fakeServer) dropConnections() {
	fk.mu.Lock()
	defer fk.mu.Unlock()
	for _, c := range fk.conns {
		_ = c.Close()
	}
}

func (fk *fakeServer) close() {
	fk.dropConnections()
	fk.wg.Wait()
}

func readRecord(r io.Reader) ([]byte, error) {
	var rec []byte
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		h := binary.BigEndian.Uint32(hdr[:])
		n := int(h &^ (1 << 31))
		start := len(rec)
		rec = append(rec, make([]byte, n)...)
		if _, err := io.ReadFull(r, rec[start:]); err != nil {
			return nil, err
		}
		if h&(1<<31) != 0 {
			return rec, nil
		}
	}
}

func (fk *fakeServer) serve(id int, c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	for {
		rec, err := readRecord(br)
		if err != nil {
			return
		}
		d := xdr.NewDecoder(rec, xdr.Limits{MaxOpaque: 400})
		var hdr [6]uint32 // xid, type, rpcvers, prog, vers, proc
		for i := range hdr {
			if hdr[i], err = d.Uint32(); err != nil {
				return
			}
		}
		flavor, err := d.Uint32()
		if err != nil {
			return
		}
		if _, err = d.Opaque(400); err != nil {
			return
		}
		if _, err = d.Uint32(); err != nil { // verifier flavor
			return
		}
		if _, err = d.Opaque(400); err != nil {
			return
		}
		xid, prog, vers, proc := hdr[0], hdr[3], hdr[4], hdr[5]
		args := rec[d.Offset():]
		fk.mu.Lock()
		fk.calls = append(fk.calls, callRec{prog: prog, proc: proc, flavor: flavor, conn: id})
		if prog == nfs3.NFS_PROGRAM {
			fk.nfsConns[id] = true
		}
		fk.mu.Unlock()

		var out []byte
		want := map[uint32]uint32{nfs3.PMAP_PROG: nfs3.PMAP_VERS, nfs3.MOUNT_PROGRAM: nfs3.MOUNT_V3, nfs3.NFS_PROGRAM: nfs3.NFS_V3}
		h := fk.handlerFor(prog, proc)
		switch {
		case want[prog] == 0:
			out = acceptReply(xid, acceptProgUnavail)
		case want[prog] != vers:
			out = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(acceptReply(xid, acceptProgMismatch), want[prog]), want[prog])
		case h == nil:
			out = acceptReply(xid, acceptProcUnavail)
		default:
			r := h(args)
			switch {
			case r.drop:
				return
			case r.accept == acceptProgMismatch:
				out = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(acceptReply(xid, r.accept), 4), 4)
			case r.accept != 0:
				out = acceptReply(xid, r.accept)
			default:
				out = append(acceptReply(xid, 0), r.body...)
			}
		}
		frame := binary.BigEndian.AppendUint32(nil, uint32(len(out))|1<<31) //nolint:gosec // test replies are tiny
		if _, err := c.Write(append(frame, out...)); err != nil {
			return
		}
	}
}

func acceptReply(xid, stat uint32) []byte {
	var e xdr.Encoder
	e.Uint32(xid)
	e.Uint32(1) // REPLY
	e.Uint32(0) // MSG_ACCEPTED
	e.Uint32(0) // verifier AUTH_NONE
	e.Uint32(0)
	e.Uint32(stat)
	return e.Bytes()
}

// ok encodes a successful result.
func ok(t *testing.T, m xdr.Marshaler) reply {
	t.Helper()
	b, err := nfs3.EncodeResult(m)
	if err != nil {
		t.Errorf("encode result: %v", err)
	}
	return reply{body: b}
}

// fail encodes the failure result of NFS procedure proc.
func fail(t *testing.T, proc uint32, st nfs3.Nfsstat3) reply {
	t.Helper()
	m, found := nfs3.ErrorResult(proc, st, nil)
	if !found {
		t.Errorf("no failure result for procedure %d", proc)
		return reply{}
	}
	return ok(t, m)
}

func (fk *fakeServer) lookupFH(h nfs3.NfsFh3) *node { return fk.byFH[string(h.Data)] }

func (fk *fakeServer) installDefaults() {
	t := fk.t
	fk.set(nfs3.PMAP_PROG, nfs3.PMAPPROC_GETPORT, func(args []byte) reply {
		m, err := nfs3.DecodeArgs[nfs3.Mapping](args)
		if err != nil {
			t.Errorf("GETPORT args: %v", err)
			return reply{accept: 4}
		}
		port := nfs3.PortRes(0)
		if m.Prog == nfs3.MOUNT_PROGRAM && m.Vers == nfs3.MOUNT_V3 && m.Prot == nfs3.IPPROTO_TCP {
			fk.mu.Lock()
			port = nfs3.PortRes(fk.mountPort)
			fk.mu.Unlock()
		}
		return ok(t, &port)
	})
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func(args []byte) reply {
		p, err := nfs3.DecodeArgs[nfs3.Dirpath](args)
		if err != nil {
			t.Errorf("MNT args: %v", err)
			return reply{accept: 4}
		}
		if string(*p) != testExport {
			return ok(t, &nfs3.Mountres3{FhsStatus: nfs3.MNT3ERR_NOENT})
		}
		return ok(t, nfs3.MntRes(fk.mountFH, fk.flavors))
	})
	fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_UMNT, func(args []byte) reply {
		p, err := nfs3.DecodeArgs[nfs3.Dirpath](args)
		if err != nil {
			t.Errorf("UMNT args: %v", err)
			return reply{accept: 4}
		}
		fk.mu.Lock()
		fk.unmounted = append(fk.unmounted, string(*p))
		fk.mu.Unlock()
		return reply{}
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_NULL, func([]byte) reply { return reply{} })
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO, func(args []byte) reply {
		if _, err := nfs3.DecodeArgs[nfs3.FSINFO3args](args); err != nil {
			t.Errorf("FSINFO args: %v", err)
			return reply{accept: 4}
		}
		return ok(t, &nfs3.FSINFO3res{Status: nfs3.NFS3_OK, Resok: &nfs3.FSINFO3resok{
			Rtmax: nfs3.Uint32(fk.rtmax), Rtpref: nfs3.Uint32(fk.rtpref), Rtmult: 512,
		}})
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.GETATTR3args](args)
		if err != nil {
			t.Errorf("GETATTR args: %v", err)
			return reply{accept: 4}
		}
		n := fk.lookupFH(a.Object)
		if n == nil {
			return fail(t, nfs3.NFSPROC3_GETATTR, nfs3.NFS3ERR_STALE)
		}
		return ok(t, &nfs3.GETATTR3res{Status: nfs3.NFS3_OK, Resok: &nfs3.GETATTR3resok{Attributes: n.attr}})
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_LOOKUP, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.LOOKUP3args](args)
		if err != nil {
			t.Errorf("LOOKUP args: %v", err)
			return reply{accept: 4}
		}
		dir := fk.lookupFH(a.What.Dir)
		if dir == nil {
			return fail(t, nfs3.NFSPROC3_LOOKUP, nfs3.NFS3ERR_STALE)
		}
		for _, k := range dir.kids {
			if k.name == string(a.What.Name) {
				at := &k.attr
				if fk.noAttrs {
					at = nil
				}
				return ok(t, &nfs3.LOOKUP3res{Status: nfs3.NFS3_OK, Resok: &nfs3.LOOKUP3resok{
					Object: nfs3.NfsFh3{Data: k.fh}, ObjAttributes: nfs3.PostAttr(at),
				}})
			}
		}
		return fail(t, nfs3.NFSPROC3_LOOKUP, nfs3.NFS3ERR_NOENT)
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READLINK, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.READLINK3args](args)
		if err != nil {
			t.Errorf("READLINK args: %v", err)
			return reply{accept: 4}
		}
		n := fk.lookupFH(a.Symlink)
		if n == nil {
			return fail(t, nfs3.NFSPROC3_READLINK, nfs3.NFS3ERR_STALE)
		}
		if n.attr.Type != nfs3.NF3LNK {
			return fail(t, nfs3.NFSPROC3_READLINK, nfs3.NFS3ERR_INVAL)
		}
		return ok(t, &nfs3.READLINK3res{Status: nfs3.NFS3_OK, Resok: &nfs3.READLINK3resok{Data: nfs3.Nfspath3(n.link)}})
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READ, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.READ3args](args)
		if err != nil {
			t.Errorf("READ args: %v", err)
			return reply{accept: 4}
		}
		n := fk.lookupFH(a.File)
		if n == nil {
			return fail(t, nfs3.NFSPROC3_READ, nfs3.NFS3ERR_STALE)
		}
		off := min(uint64(a.Offset), uint64(len(n.data)))
		end := min(off+uint64(a.Count), uint64(len(n.data)))
		if fk.readCap > 0 {
			end = min(end, off+uint64(fk.readCap))
		}
		return ok(t, &nfs3.READ3res{Status: nfs3.NFS3_OK, Resok: &nfs3.READ3resok{
			Count: nfs3.Count3(end - off), //nolint:gosec // bounded by the request's count
			Eof:   end == uint64(len(n.data)), Data: n.data[off:end],
		}})
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIRPLUS, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.READDIRPLUS3args](args)
		if err != nil {
			t.Errorf("READDIRPLUS args: %v", err)
			return reply{accept: 4}
		}
		if fk.noPlus {
			return fail(t, nfs3.NFSPROC3_READDIRPLUS, nfs3.NFS3ERR_NOTSUPP)
		}
		page, st := fk.page(a.Dir, uint64(a.Cookie), a.Cookieverf, true)
		if st != nfs3.NFS3_OK {
			return fail(t, nfs3.NFSPROC3_READDIRPLUS, st)
		}
		return ok(t, page.ReaddirplusRes())
	})
	fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_READDIR, func(args []byte) reply {
		a, err := nfs3.DecodeArgs[nfs3.READDIR3args](args)
		if err != nil {
			t.Errorf("READDIR args: %v", err)
			return reply{accept: 4}
		}
		page, st := fk.page(a.Dir, uint64(a.Cookie), a.Cookieverf, false)
		if st != nfs3.NFS3_OK {
			return fail(t, nfs3.NFSPROC3_READDIR, st)
		}
		return ok(t, page.ReaddirRes())
	})
}

// page returns the directory page after cookie. The listing is "." (cookie
// 1), ".." (cookie 2) and the children, whose cookies count on from 3.
func (fk *fakeServer) page(dirFH nfs3.NfsFh3, cookie uint64, verf [8]byte, plus bool) (*nfs3.DirPage, nfs3.Nfsstat3) {
	dir := fk.lookupFH(dirFH)
	if dir == nil {
		return nil, nfs3.NFS3ERR_STALE
	}
	if dir.attr.Type != nfs3.NF3DIR {
		return nil, nfs3.NFS3ERR_NOTDIR
	}
	if verf != ([8]byte{}) && verf != fk.verf {
		return nil, nfs3.NFS3ERR_BAD_COOKIE
	}
	all := []nfs3.DirEntry{
		{FileID: uint64(dir.attr.Fileid), Name: ".", Cookie: 1},
		{FileID: uint64(dir.attr.Fileid), Name: "..", Cookie: 2},
	}
	for i, k := range dir.kids {
		e := nfs3.DirEntry{FileID: uint64(k.attr.Fileid), Name: k.name, Cookie: uint64(i + 3)}
		if plus && !fk.noAttrs {
			at := k.attr
			e.Attr = &at
			e.Handle = k.fh
		}
		all = append(all, e)
	}
	var rest []nfs3.DirEntry
	for _, e := range all {
		if e.Cookie > cookie {
			rest = append(rest, e)
		}
	}
	eof := true
	if fk.pageSize > 0 && len(rest) > fk.pageSize {
		rest, eof = rest[:fk.pageSize], false
	}
	return &nfs3.DirPage{Verf: fk.verf, Entries: rest, EOF: eof}, nfs3.NFS3_OK
}
