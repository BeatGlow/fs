package nfstest

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// testFS is the tree most tests serve.
func testFS() fstest.MapFS {
	big := make([]byte, 200_000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	sparse := append(append([]byte("head"), make([]byte, 2048)...), []byte("tail")...)
	m := fstest.MapFS{
		"hello.txt":  {Data: []byte("hello world")},
		"empty":      {},
		"dir/a.txt":  {Data: []byte("a")},
		"dir/b.txt":  {Data: []byte("bb")},
		"dir/sub/c":  {Data: []byte("ccc")},
		"big.bin":    {Data: big},
		"sparse.bin": {Data: sparse},
		"secret":     {Data: []byte("nope"), Mode: 0o200},
		"exec.sh":    {Data: []byte("#!/bin/sh\n"), Mode: 0o755},
		"link":       {Data: []byte("hello.txt"), Mode: fs.ModeSymlink | 0o777},
		"dirlink":    {Data: []byte("dir"), Mode: fs.ModeSymlink | 0o777},
		"zerodir":    {Mode: fs.ModeDir},
	}
	for i := range 250 {
		m[fmt.Sprintf("many/f%03d", i)] = &fstest.MapFile{Data: []byte{byte(i)}}
	}
	return m
}

// rawArgs is a pre-encoded procedure argument.
type rawArgs []byte

func (r rawArgs) MarshalXDR(e *xdr.Encoder) error { e.FixedOpaque(r); return nil }

func bitmap(attrs ...uint32) nfs4.Bitmap4 {
	var bm []uint32
	for _, a := range attrs {
		setBit(&bm, a)
	}
	return bm
}

// op builders

func opPutRoot() nfs4.NfsArgop4   { return nfs4.NfsArgop4{Argop: nfs4.OP_PUTROOTFH} }
func opPutPub() nfs4.NfsArgop4    { return nfs4.NfsArgop4{Argop: nfs4.OP_PUTPUBFH} }
func opGetFH() nfs4.NfsArgop4     { return nfs4.NfsArgop4{Argop: nfs4.OP_GETFH} }
func opSaveFH() nfs4.NfsArgop4    { return nfs4.NfsArgop4{Argop: nfs4.OP_SAVEFH} }
func opRestoreFH() nfs4.NfsArgop4 { return nfs4.NfsArgop4{Argop: nfs4.OP_RESTOREFH} }
func opLookupP() nfs4.NfsArgop4   { return nfs4.NfsArgop4{Argop: nfs4.OP_LOOKUPP} }
func opReadLink() nfs4.NfsArgop4  { return nfs4.NfsArgop4{Argop: nfs4.OP_READLINK} }
func opPutFH(fh []byte) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_PUTFH, Opputfh: &nfs4.PUTFH4args{Object: fh}}
}
func opLookup(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_LOOKUP, Oplookup: &nfs4.LOOKUP4args{Objname: nfs4.Component4(name)}}
}
func opGetAttr(attrs ...uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_GETATTR, Opgetattr: &nfs4.GETATTR4args{Request: bitmap(attrs...)}}
}
func opAccess(mask uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_ACCESS, Opaccess: &nfs4.ACCESS4args{Access: mask}}
}
func opRead(sid nfs4.Stateid4, off uint64, n uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READ, Opread: &nfs4.READ4args{Stateid: sid, Offset: nfs4.Offset4(off), Count: nfs4.Count4(n)}}
}
func opReadPlus(sid nfs4.Stateid4, off uint64, n uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READ_PLUS, OpreadPlus: &nfs4.READPLUS4args{Stateid: sid, Offset: nfs4.Offset4(off), Count: nfs4.Count4(n)}}
}
func opSeek(sid nfs4.Stateid4, off uint64, what nfs4.DataContent4) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SEEK, Opseek: &nfs4.SEEK4args{Stateid: sid, Offset: nfs4.Offset4(off), What: what}}
}
func opReadDir(cookie uint64, verf nfs4.Verifier4, dircount, maxcount uint32, attrs ...uint32) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_READDIR, Opreaddir: &nfs4.READDIR4args{
		Cookie: nfs4.NfsCookie4(cookie), Cookieverf: verf, Dircount: nfs4.Count4(dircount), Maxcount: nfs4.Count4(maxcount), AttrRequest: bitmap(attrs...),
	}}
}
func opSecInfo(name string) nfs4.NfsArgop4 {
	return nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO, Opsecinfo: &nfs4.SECINFO4args{Name: nfs4.Component4(name)}}
}

var anonymous nfs4.Stateid4

// statusOf reads the status out of any result arm.
func statusOf(r nfs4.NfsResop4) nfs4.Nfsstat4 {
	v := reflect.ValueOf(r)
	for i := 1; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() != reflect.Pointer || f.IsNil() {
			continue
		}
		st := f.Elem()
		for j := 0; j < st.NumField(); j++ {
			if st.Field(j).Type() == reflect.TypeFor[nfs4.Nfsstat4]() {
				return nfs4.Nfsstat4(st.Field(j).Int()) //nolint:gosec // statuses fit in int32
			}
		}
	}
	return -1
}

// result is a COMPOUND reply with the session bookkeeping stripped.
type result struct {
	Status nfs4.Nfsstat4
	Tag    string
	Ops    []nfs4.NfsResop4
}

func (r *result) statuses() []nfs4.Nfsstat4 {
	out := make([]nfs4.Nfsstat4, len(r.Ops))
	for i, o := range r.Ops {
		out[i] = statusOf(o)
	}
	return out
}

// env is a server, a client connection and an established client ID or
// session for one minor version.
type env struct {
	t     testing.TB
	srv   *Server
	cli   *sunrpc.Client
	minor uint32

	// NFSv4.0
	clientid uint64

	// NFSv4.1+
	sid     nfs4.Sessionid4
	nextSeq uint32

	// owner seqid counters per open-owner (4.0)
	ownerSeq map[string]uint32
	names    map[string]string // filehandle to last path component
	parents  map[string][]byte // filehandle to its directory's filehandle
	failed   bool
	owner    string // client owner string; "test-client" if empty
}

func dialClient(t testing.TB, srv *Server) *sunrpc.Client {
	t.Helper()
	conn, err := srv.Dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c := sunrpc.NewClient(conn, sunrpc.Config{Prog: nfsProgram, Vers: nfsVersion, Cred: sunrpc.AuthNone()})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// newBare starts a server and a client without creating any client state.
func newBare(t testing.TB, root fs.FS, opts *Options) *env {
	t.Helper()
	srv := NewServer(t, root, opts)
	return &env{t: t, srv: srv, cli: dialClient(t, srv), ownerSeq: map[string]uint32{}, names: map[string]string{}, parents: map[string][]byte{}}
}

// newEnv starts a server and establishes a client for minor.
func newEnv(t testing.TB, minor uint32, root fs.FS, opts *Options) *env {
	t.Helper()
	e := newBare(t, root, opts)
	e.minor = minor
	e.establish()
	return e
}

func (e *env) establish() {
	e.t.Helper()
	owner := cmp.Or(e.owner, "test-client")
	if e.minor == 0 {
		e.clientid = e.setClientID(owner, [8]byte{1})
		return
	}
	e.sid = e.createSession(owner, [8]byte{1})
}

func (e *env) setClientID(id string, verf [8]byte) uint64 {
	e.t.Helper()
	r := e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID, Opsetclientid: &nfs4.SETCLIENTID4args{
		Client: nfs4.NfsClientId4{Verifier: verf, Id: []byte(id)},
	}})
	e.mustOK(r)
	ok := r.Resarray[0].Opsetclientid.Resok4
	r = e.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_SETCLIENTID_CONFIRM, OpsetclientidConfirm: &nfs4.SETCLIENTIDCONFIRM4args{
		Clientid: ok.Clientid, SetclientidConfirm: ok.SetclientidConfirm,
	}})
	e.mustOK(r)
	return uint64(ok.Clientid)
}

func (e *env) exchangeID(id string, verf [8]byte) *nfs4.EXCHANGEID4resok {
	e.t.Helper()
	r := e.call(e.minor, &nfs4.NfsArgop4{Argop: nfs4.OP_EXCHANGE_ID, OpexchangeId: &nfs4.EXCHANGEID4args{
		Clientowner:  nfs4.ClientOwner4{Verifier: verf, Ownerid: []byte(id)},
		StateProtect: nfs4.StateProtect4A{How: nfs4.SP4_NONE},
	}})
	e.mustOK(r)
	return r.Resarray[0].OpexchangeId.Resok4
}

func chanAttrs() nfs4.ChannelAttrs4 {
	return nfs4.ChannelAttrs4{Maxrequestsize: 1 << 20, Maxresponsesize: 1 << 20, MaxresponsesizeCached: 8192, Maxoperations: 64, Maxrequests: 16}
}

func (e *env) createSessionArgs(clientid nfs4.Clientid4, seq uint32) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_CREATE_SESSION, OpcreateSession: &nfs4.CREATESESSION4args{
		Clientid: clientid, Sequence: nfs4.Sequenceid4(seq), ForeChanAttrs: chanAttrs(), BackChanAttrs: chanAttrs(),
	}}
}

func (e *env) createSession(id string, verf [8]byte) nfs4.Sessionid4 {
	e.t.Helper()
	x := e.exchangeID(id, verf)
	r := e.call(e.minor, e.createSessionArgs(x.Clientid, uint32(x.Sequenceid)))
	e.mustOK(r)
	e.clientid = uint64(x.Clientid)
	return r.Resarray[0].OpcreateSession.Resok4.Sessionid
}

// call sends a COMPOUND exactly as given.
func (e *env) call(minor uint32, ops ...*nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	e.t.Helper()
	return e.callTag(minor, "", ops...)
}

func (e *env) callTag(minor uint32, tag string, ops ...*nfs4.NfsArgop4) *nfs4.COMPOUND4res {
	e.t.Helper()
	args := &nfs4.COMPOUND4args{Tag: nfs4.Utf8strCs(tag), Minorversion: minor}
	for _, o := range ops {
		args.Argarray = append(args.Argarray, *o)
	}
	var res nfs4.COMPOUND4res
	if err := e.cli.Call(context.Background(), procCompound, args, &res); err != nil {
		e.t.Fatalf("COMPOUND: %v", err)
	}
	return &res
}

func (e *env) mustOK(r *nfs4.COMPOUND4res) {
	e.t.Helper()
	if r.Status != nfs4.NFS4_OK {
		e.t.Fatalf("COMPOUND status = %v, results %v", r.Status, r.Resarray)
	}
}

func (e *env) sequence(slot uint32, seq uint32, cache bool) *nfs4.NfsArgop4 {
	return &nfs4.NfsArgop4{Argop: nfs4.OP_SEQUENCE, Opsequence: &nfs4.SEQUENCE4args{
		Sessionid: e.sid, Sequenceid: nfs4.Sequenceid4(seq), Slotid: nfs4.Slotid4(slot), HighestSlotid: nfs4.Slotid4(slot), Cachethis: cache,
	}}
}

// do runs ops in one COMPOUND of the environment's minor version. From 4.1
// on it puts a SEQUENCE on slot 0 in front and removes its result.
func (e *env) do(ops ...nfs4.NfsArgop4) *result {
	e.t.Helper()
	var all []*nfs4.NfsArgop4
	if e.minor >= 1 {
		e.nextSeq++
		all = append(all, e.sequence(0, e.nextSeq, false))
	}
	for i := range ops {
		all = append(all, &ops[i])
	}
	r := e.call(e.minor, all...)
	out := &result{Status: r.Status, Tag: string(r.Tag), Ops: r.Resarray}
	if e.minor >= 1 {
		if len(out.Ops) == 0 {
			e.t.Fatalf("no SEQUENCE result, status %v", r.Status)
		}
		if st := statusOf(out.Ops[0]); st != nfs4.NFS4_OK {
			e.t.Fatalf("SEQUENCE failed: %v", st)
		}
		out.Ops = out.Ops[1:]
	}
	return out
}

// lookupFH walks names from the pseudo root and returns the final filehandle.
// It also remembers the parent and the name for [env.openReadFlags].
func (e *env) lookupFH(names ...string) []byte {
	e.t.Helper()
	ops := []nfs4.NfsArgop4{opPutRoot()}
	for i, n := range names {
		if i == len(names)-1 {
			ops = append(ops, opGetFH()) // the parent
		}
		ops = append(ops, opLookup(n))
	}
	ops = append(ops, opGetFH())
	r := e.do(ops...)
	if r.Status != nfs4.NFS4_OK {
		e.t.Fatalf("lookup %v: %v", names, r.statuses())
	}
	fh := r.Ops[len(r.Ops)-1].Opgetfh.Resok4.Object
	if len(names) > 0 {
		parent := r.Ops[len(r.Ops)-3].Opgetfh.Resok4.Object
		e.names[string(fh)] = names[len(names)-1]
		e.parents[string(fh)] = parent
	}
	return fh
}

// fh walks names below the export.
func (e *env) fh(names ...string) []byte {
	e.t.Helper()
	return e.lookupFH(append([]string{"export"}, names...)...)
}

func sameBytes(a, b []byte) bool { return bytes.Equal(a, b) }

// rawCompound encodes a COMPOUND whose operations are given as raw XDR words.
func rawCompound(tag string, minor uint32, ops ...[]uint32) rawArgs {
	var e xdr.Encoder
	_ = e.Opaque([]byte(tag), 0)
	e.Uint32(minor)
	e.Uint32(uint32(len(ops))) //nolint:gosec // tests use a handful of operations
	for _, op := range ops {
		for _, w := range op {
			e.Uint32(w)
		}
	}
	return e.Bytes()
}

// callRaw sends pre-encoded COMPOUND arguments.
func (e *env) callRaw(args rawArgs) *nfs4.COMPOUND4res {
	e.t.Helper()
	var res nfs4.COMPOUND4res
	if err := e.cli.Call(context.Background(), procCompound, args, &res); err != nil {
		e.t.Fatalf("COMPOUND: %v", err)
	}
	return &res
}

// The *Quiet helpers report problems with t.Error instead of t.Fatal, so
// goroutines other than the test's own can use them.

func (e *env) establishQuiet() {
	defer func() {
		if r := recover(); r != nil {
			e.failed = true
		}
	}()
	e.establish()
}

func (e *env) fhQuiet(names ...string) ([]byte, bool) {
	ops := []nfs4.NfsArgop4{opPutRoot(), opLookup("export")}
	for _, n := range names {
		ops = append(ops, opLookup(n))
	}
	ops = append(ops, opGetFH())
	r, ok := e.doQuiet(ops...)
	if !ok || r.Status != nfs4.NFS4_OK {
		e.t.Errorf("lookup %v: %v", names, r)
		return nil, false
	}
	return r.Ops[len(r.Ops)-1].Opgetfh.Resok4.Object, true
}

func (e *env) doQuiet(ops ...nfs4.NfsArgop4) (*result, bool) {
	var all []*nfs4.NfsArgop4
	if e.minor >= 1 {
		e.nextSeq++
		all = append(all, e.sequence(0, e.nextSeq, false))
	}
	for i := range ops {
		all = append(all, &ops[i])
	}
	args := &nfs4.COMPOUND4args{Minorversion: e.minor}
	for _, o := range all {
		args.Argarray = append(args.Argarray, *o)
	}
	var res nfs4.COMPOUND4res
	if err := e.cli.Call(context.Background(), procCompound, args, &res); err != nil {
		e.t.Errorf("COMPOUND: %v", err)
		return nil, false
	}
	out := &result{Status: res.Status, Ops: res.Resarray}
	if e.minor >= 1 && len(out.Ops) > 0 {
		out.Ops = out.Ops[1:]
	}
	return out, true
}

func (e *env) readAllQuiet(fh []byte) ([]byte, bool) {
	var data []byte
	for range 1000 {
		r, ok := e.doQuiet(opPutFH(fh), opRead(anonymous, uint64(len(data)), 1<<20))
		if !ok || r.Status != nfs4.NFS4_OK || len(r.Ops) < 2 {
			e.t.Errorf("READ at %d: %v", len(data), r)
			return data, false
		}
		ok2 := r.Ops[1].Opread.Resok4
		data = append(data, ok2.Data...)
		if ok2.Eof {
			return data, true
		}
	}
	return data, false
}
