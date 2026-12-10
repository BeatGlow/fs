package v4_test

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/v4/fakeserver"
)

// node is a file in the fake export. Handles are the slash-separated path.
type node struct {
	typ    nfs4.NfsFtype4
	data   string
	target string
}

// fakeFS interprets the read-only COMPOUNDs the client sends over a map of
// paths ("" is the export root, reached through the "/export" prefix).
type fakeFS struct {
	nodes     map[string]node
	maxRead   uint64
	delays    atomic.Int32 // answer this many compounds with NFS4ERR_DELAY first
	calls     atomic.Int32
	attrFlaws func(path string, a *nfs4.Attrs) // lets tests damage attributes
	pageSize  int                              // entries per READDIR reply; 0 means all

	readDelay time.Duration
	readFail  func(off uint64) nfs4.Nfsstat4
	cur, max  atomic.Int32 // READs in progress now, and the most at once
	mu        sync.Mutex
	readSizes []uint32
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		maxRead: 8,
		nodes: map[string]node{
			"":                  {typ: nfs4.NF4DIR},
			"export":            {typ: nfs4.NF4DIR},
			"export/hello.txt":  {typ: nfs4.NF4REG, data: "hello, world\n"},
			"export/dir":        {typ: nfs4.NF4DIR},
			"export/dir/a":      {typ: nfs4.NF4REG, data: "a"},
			"export/link":       {typ: nfs4.NF4LNK, target: "hello.txt"},
			"export/empty":      {typ: nfs4.NF4DIR},
			"export/file.entry": {typ: nfs4.NF4REG},
			"export/big":        {typ: nfs4.NF4REG, data: strings.Repeat("0123456789", 8)},
		},
	}
}

func (f *fakeFS) server() *fakeserver.Server {
	return &fakeserver.Server{Compound: f.handle}
}

func (f *fakeFS) attrs(path string, mask nfs4.Bitmap4) nfs4.Fattr4 {
	n := f.nodes[path]
	a := &nfs4.Attrs{
		Type: n.typ, Size: uint64(len(n.data)), Change: 5, FileID: uint64(len(path)) + 1,
		Mode: 0o644, NumLinks: 1, Owner: "root", OwnerGroup: "wheel",
		FSID: nfs4.Fsid4{Major: 1, Minor: 2}, LeaseTime: 90, MaxRead: f.maxRead,
		Filehandle: []byte(path), TimeModify: time.Unix(100, 0),
		TimeAccess: time.Unix(50, 0), TimeMetadata: time.Unix(60, 0),
	}
	if n.typ == nfs4.NF4DIR {
		a.Mode = 0o4755
	}
	if f.attrFlaws != nil {
		f.attrFlaws(path, a)
	}
	// Only answer what was asked for, like a real server.
	a.Mask = nil
	for b := range 64 {
		if mask.HasBit(b) {
			a.Mask, _ = nfs4.Request(append(maskBits(a.Mask), b)...)
		}
	}
	out, err := nfs4.EncodeAttrs(a)
	if err != nil {
		panic(err)
	}
	return out
}

func maskBits(bm nfs4.Bitmap4) []int {
	var bits []int
	for b := range 64 {
		if bm.HasBit(b) {
			bits = append(bits, b)
		}
	}
	return bits
}

func (f *fakeFS) children(path string) []string {
	var out []string
	prefix := path + "/"
	for p := range f.nodes {
		if rest, ok := strings.CutPrefix(p, prefix); ok && !strings.Contains(rest, "/") && p != "" {
			out = append(out, rest)
		}
	}
	sort.Strings(out)
	return out
}

func status(op nfs4.NfsOpnum4, st nfs4.Nfsstat4) nfs4.NfsResop4 {
	r := nfs4.NfsResop4{Resop: op}
	switch op {
	case nfs4.OP_PUTFH:
		r.Opputfh = &nfs4.PUTFH4res{Status: st}
	case nfs4.OP_PUTROOTFH:
		r.Opputrootfh = &nfs4.PUTROOTFH4res{Status: st}
	case nfs4.OP_LOOKUP:
		r.Oplookup = &nfs4.LOOKUP4res{Status: st}
	case nfs4.OP_GETFH:
		r.Opgetfh = &nfs4.GETFH4res{Status: st}
	case nfs4.OP_GETATTR:
		r.Opgetattr = &nfs4.GETATTR4res{Status: st}
	case nfs4.OP_READ:
		r.Opread = &nfs4.READ4res{Status: st}
	case nfs4.OP_READDIR:
		r.Opreaddir = &nfs4.READDIR4res{Status: st}
	case nfs4.OP_READLINK:
		r.Opreadlink = &nfs4.READLINK4res{Status: st}
	case nfs4.OP_SETCLIENTID:
		r.Opsetclientid = &nfs4.SETCLIENTID4res{Status: st}
	case nfs4.OP_SETCLIENTID_CONFIRM:
		r.OpsetclientidConfirm = &nfs4.SETCLIENTIDCONFIRM4res{Status: st}
	case nfs4.OP_RENEW:
		r.Oprenew = &nfs4.RENEW4res{Status: st}
	case nfs4.OP_OPEN:
		r.Opopen = &nfs4.OPEN4res{Status: st}
	case nfs4.OP_OPEN_CONFIRM:
		r.OpopenConfirm = &nfs4.OPENCONFIRM4res{Status: st}
	case nfs4.OP_CLOSE:
		r.Opclose = &nfs4.CLOSE4res{Status: st}
	}
	return r
}

// clientState answers the client ID operations. They are not counted and
// never delayed, so tests of retries see only the compounds they send.
func clientState(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
	op := args.Argarray[0].Argop
	r := status(op, nfs4.NFS4_OK)
	if op == nfs4.OP_SETCLIENTID {
		r.Opsetclientid.Resok4 = &nfs4.SETCLIENTID4resok{Clientid: 7, SetclientidConfirm: nfs4.Verifier4{1}}
	}
	return &nfs4.COMPOUND4res{Resarray: []nfs4.NfsResop4{r}}
}

func (f *fakeFS) handle(args *nfs4.COMPOUND4args) *nfs4.COMPOUND4res {
	res := &nfs4.COMPOUND4res{}
	if args.Minorversion != 0 {
		res.Status = nfs4.NFS4ERR_MINOR_VERS_MISMATCH
		return res
	}
	switch args.Argarray[0].Argop {
	case nfs4.OP_SETCLIENTID, nfs4.OP_SETCLIENTID_CONFIRM, nfs4.OP_RENEW:
		return clientState(args)
	}
	f.calls.Add(1)
	if f.delays.Add(-1) >= 0 {
		res.Status = nfs4.NFS4ERR_DELAY
		res.Resarray = []nfs4.NfsResop4{status(args.Argarray[0].Argop, nfs4.NFS4ERR_DELAY)}
		return res
	}
	var cur string
	haveFH := false
	fail := func(op nfs4.NfsOpnum4, st nfs4.Nfsstat4) *nfs4.COMPOUND4res {
		res.Status = st
		res.Resarray = append(res.Resarray, status(op, st))
		return res
	}
	for _, a := range args.Argarray {
		op := a.Argop
		if op != nfs4.OP_PUTROOTFH && op != nfs4.OP_PUTFH && !haveFH {
			return fail(op, nfs4.NFS4ERR_NOFILEHANDLE)
		}
		switch op {
		case nfs4.OP_PUTROOTFH:
			cur, haveFH = "", true
			res.Resarray = append(res.Resarray, status(op, nfs4.NFS4_OK))
		case nfs4.OP_PUTFH:
			p := string(a.Opputfh.Object)
			if _, ok := f.nodes[p]; !ok {
				return fail(op, nfs4.NFS4ERR_STALE)
			}
			cur, haveFH = p, true
			res.Resarray = append(res.Resarray, status(op, nfs4.NFS4_OK))
		case nfs4.OP_LOOKUP:
			if f.nodes[cur].typ == nfs4.NF4LNK {
				return fail(op, nfs4.NFS4ERR_SYMLINK)
			}
			next := strings.TrimPrefix(cur+"/"+string(a.Oplookup.Objname), "/")
			if _, ok := f.nodes[next]; !ok {
				return fail(op, nfs4.NFS4ERR_NOENT)
			}
			cur = next
			res.Resarray = append(res.Resarray, status(op, nfs4.NFS4_OK))
		case nfs4.OP_GETFH:
			r := status(op, nfs4.NFS4_OK)
			r.Opgetfh.Resok4 = &nfs4.GETFH4resok{Object: []byte(cur)}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_GETATTR:
			r := status(op, nfs4.NFS4_OK)
			r.Opgetattr.Resok4 = &nfs4.GETATTR4resok{Attributes: f.attrs(cur, a.Opgetattr.Request)}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_READ:
			f.mu.Lock()
			f.readSizes = append(f.readSizes, uint32(a.Opread.Count))
			f.mu.Unlock()
			n := f.cur.Add(1)
			for {
				if m := f.max.Load(); n <= m || f.max.CompareAndSwap(m, n) {
					break
				}
			}
			if f.readDelay > 0 {
				time.Sleep(f.readDelay)
			}
			f.cur.Add(-1)
			if f.readFail != nil {
				if st := f.readFail(uint64(a.Opread.Offset)); st != nfs4.NFS4_OK {
					return fail(op, st)
				}
			}
			d := f.nodes[cur].data
			off := min(int(a.Opread.Offset), len(d))                         //nolint:gosec // test
			end := min(off+min(int(a.Opread.Count), int(f.maxRead)), len(d)) //nolint:gosec // test
			r := status(op, nfs4.NFS4_OK)
			r.Opread.Resok4 = &nfs4.READ4resok{Data: []byte(d[off:end]), Eof: end == len(d)}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_OPEN:
			next := strings.TrimPrefix(cur+"/"+string(a.Opopen.Claim.File), "/")
			if n, ok := f.nodes[next]; !ok || n.typ != nfs4.NF4REG {
				return fail(op, nfs4.NFS4ERR_NOENT)
			}
			cur = next
			r := status(op, nfs4.NFS4_OK)
			r.Opopen.Resok4 = &nfs4.OPEN4resok{Stateid: nfs4.Stateid4{Seqid: 1, Other: [12]byte{1}}, Rflags: nfs4.OPEN4_RESULT_CONFIRM}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_OPEN_CONFIRM:
			r := status(op, nfs4.NFS4_OK)
			r.OpopenConfirm.Resok4 = &nfs4.OPENCONFIRM4resok{Stateid: nfs4.Stateid4{Seqid: 2, Other: [12]byte{1}}}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_CLOSE:
			r := status(op, nfs4.NFS4_OK)
			r.Opclose.OpenStateid = &nfs4.Stateid4{Seqid: 3, Other: [12]byte{1}}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_READLINK:
			if f.nodes[cur].typ != nfs4.NF4LNK {
				return fail(op, nfs4.NFS4ERR_INVAL)
			}
			r := status(op, nfs4.NFS4_OK)
			r.Opreadlink.Resok4 = &nfs4.READLINK4resok{Link: []byte(f.nodes[cur].target)}
			res.Resarray = append(res.Resarray, r)
		case nfs4.OP_READDIR:
			rd := a.Opreaddir
			names := f.children(cur)
			start := min(int(rd.Cookie), len(names)) //nolint:gosec // test
			end := len(names)
			if f.pageSize > 0 {
				end = min(start+f.pageSize, end)
			}
			ok := &nfs4.READDIR4resok{Reply: nfs4.Dirlist4{Eof: end == len(names)}}
			tail := &ok.Reply.Entries
			for i := start; i < end; i++ {
				e := &nfs4.Entry4{Cookie: nfs4.NfsCookie4(uint64(i) + 1), Name: nfs4.Component4(names[i]), //nolint:gosec // test
					Attrs: f.attrs(cur+"/"+names[i], rd.AttrRequest)}
				*tail = e
				tail = &e.Nextentry
			}
			r := status(op, nfs4.NFS4_OK)
			r.Opreaddir.Resok4 = ok
			res.Resarray = append(res.Resarray, r)
		default:
			return fail(op, nfs4.NFS4ERR_NOTSUPP)
		}
	}
	return res
}
