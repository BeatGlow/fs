package nfstest

import (
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/BeatGlow/fs/internal/xdr"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

// mountProcNames names the MOUNT version 3 procedures, indexed by number.
var mountProcNames = [...]string{
	nfs3.MOUNTPROC3_NULL:    "NULL",
	nfs3.MOUNTPROC3_MNT:     "MNT",
	nfs3.MOUNTPROC3_DUMP:    "DUMP",
	nfs3.MOUNTPROC3_UMNT:    "UMNT",
	nfs3.MOUNTPROC3_UMNTALL: "UMNTALL",
	nfs3.MOUNTPROC3_EXPORT:  "EXPORT",
}

// serveMount runs a call of MOUNT version 3.
func (cn *conn) serveMount(xid, proc uint32, args []byte) (reply []byte, ok bool) {
	if int(proc) >= len(mountProcNames) {
		return acceptReply(xid, acceptProcUnavail), true
	}
	if !cn.begin("mount:" + mountProcNames[proc]) {
		return nil, false
	}
	s := cn.s
	if proc == nfs3.MOUNTPROC3_MNT {
		if st, fail := s.faults.takeFailMount(); fail {
			return finish(xid, &nfs3.Mountres3{FhsStatus: st}, false), true
		}
	}
	s.mu.Lock()
	m, garbage := s.execMount(proc, args)
	s.mu.Unlock()
	return finish(xid, m, garbage), true
}

// execMount executes MOUNT procedure proc. The server lock is held.
func (s *Server) execMount(proc uint32, args []byte) (m xdr.Marshaler, garbage bool) {
	switch proc {
	case nfs3.MOUNTPROC3_MNT:
		return handle3(args, s.mnt)
	case nfs3.MOUNTPROC3_UMNT:
		return handle3(args, func(*nfs3.Dirpath) xdr.Marshaler { return nil })
	case nfs3.MOUNTPROC3_EXPORT:
		if len(args) != 0 {
			return nil, true
		}
		return nfs3.ExportRes(s.exportList()), false
	case nfs3.MOUNTPROC3_DUMP:
		if len(args) != 0 {
			return nil, true
		}
		return rawBody{0, 0, 0, 0}, false // no mount entries
	}
	// NULL and UMNTALL take no arguments and return nothing.
	return nil, len(args) != 0
}

// exportPath returns the absolute path of the export, "/" for an export at
// the root of the namespace.
func (s *Server) exportPath() string {
	return "/" + strings.Join(s.ns.comps, "/")
}

// exportList returns what EXPORT lists: the main export, then the paths of
// Options.Exports in sorted order.
func (s *Server) exportList() []nfs3.Export {
	list := []nfs3.Export{{Dir: s.exportPath()}}
	for _, p := range slices.Sorted(maps.Keys(s.opts.Exports)) {
		list = append(list, nfs3.Export{Dir: p})
	}
	return list
}

// mnt answers MNT: the root handle of the export, or of a directory below
// it, with the configured authentication flavors. The paths of
// Options.Exports map to the directory they name.
func (s *Server) mnt(a *nfs3.Dirpath) xdr.Marshaler {
	refuse := func(st nfs3.Mountstat3) xdr.Marshaler { return &nfs3.Mountres3{FhsStatus: st} }
	p := path.Clean(string(*a))
	if !path.IsAbs(p) {
		return refuse(nfs3.MNT3ERR_NOENT)
	}
	exp := s.exportPath()
	var rel string
	extra, isExtra := s.opts.Exports[p]
	switch {
	case isExtra:
		rel = path.Clean(extra)
	case p == exp:
		rel = "."
	case exp == "/":
		rel = p[1:]
	case strings.HasPrefix(p, exp+"/"):
		rel = p[len(exp)+1:]
	default:
		return refuse(nfs3.MNT3ERR_NOENT)
	}
	info, err := fs.Stat(s.ns.root, rel)
	switch {
	case err != nil:
		return refuse(nfs3.MNT3ERR_NOENT)
	case !info.IsDir():
		return refuse(nfs3.MNT3ERR_NOTDIR)
	}
	n := s.ns.exportRt
	if rel != "." {
		n = s.ns.intern(false, rel, nil, 0)
	}
	if _, st := s.ns.stat(n); st != nfs4.NFS4_OK {
		return refuse(nfs3.MNT3ERR_IO)
	}
	return nfs3.MntRes(s.ns.handle(n), s.opts.MountFlavors)
}

// pmapProcNames names the portmapper version 2 procedures the server
// answers, indexed by number.
var pmapProcNames = [...]string{
	nfs3.PMAPPROC_NULL:    "NULL",
	nfs3.PMAPPROC_GETPORT: "GETPORT",
}

// servePortmap runs a call of portmapper version 2. NULL and GETPORT work;
// every other procedure is PROC_UNAVAIL, since the server registers nothing.
func (cn *conn) servePortmap(xid, proc uint32, args []byte) (reply []byte, ok bool) {
	if proc != nfs3.PMAPPROC_NULL && proc != nfs3.PMAPPROC_GETPORT {
		return acceptReply(xid, acceptProcUnavail), true
	}
	if !cn.begin("pmap:" + pmapProcNames[proc]) {
		return nil, false
	}
	if proc == nfs3.PMAPPROC_NULL {
		return finish(xid, nil, len(args) != 0), true
	}
	m, garbage := handle3(args, cn.s.getport)
	return finish(xid, m, garbage), true
}

// getport answers GETPORT: the server's own port for MOUNT version 3 and for
// the NFS versions it serves, over TCP, and 0 for anything else.
func (s *Server) getport(a *nfs3.Mapping) xdr.Marshaler {
	port := nfs3.PortRes(0)
	if a.Prot == nfs3.IPPROTO_TCP && s.registered(a.Prog, a.Vers) {
		port = nfs3.PortRes(s.Port())
	}
	return &port
}

// registered reports whether the portmapper lists version vers of program
// prog.
func (s *Server) registered(prog, vers uint32) bool {
	switch prog {
	case mountProgram:
		return vers == mountVersion && !s.opts.NoMountV3
	case nfsProgram:
		low, high := s.nfsVersions()
		return vers >= low && vers <= high
	}
	return false
}
