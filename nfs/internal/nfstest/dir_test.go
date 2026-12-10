package nfstest

import (
	"fmt"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/beatglow/fs/nfs/internal/nfs4"
)

type dirPage struct {
	names   []string
	cookies []uint64
	attrs   []nfs4.Fattr4
	verf    nfs4.Verifier4
	eof     bool
}

func pageOf(t *testing.T, r nfs4.NfsResop4) dirPage {
	t.Helper()
	ok := r.Opreaddir.Resok4
	if ok == nil {
		t.Fatalf("READDIR failed: %v", statusOf(r))
	}
	p := dirPage{verf: ok.Cookieverf, eof: ok.Reply.Eof}
	for e := ok.Reply.Entries; e != nil; e = e.Nextentry {
		p.names = append(p.names, string(e.Name))
		p.cookies = append(p.cookies, uint64(e.Cookie))
		p.attrs = append(p.attrs, e.Attrs)
	}
	return p
}

func TestReadDirPaging(t *testing.T) {
	t.Parallel()
	want := make([]string, 250)
	for i := range want {
		want[i] = fmt.Sprintf("f%03d", i)
	}
	tests := []struct {
		name      string
		opts      Options
		dircount  uint32
		maxcount  uint32
		minPages  int
		attrs     []uint32
		wantFirst int
	}{
		{"default paging at 100", Options{}, 1 << 16, 1 << 16, 3, nil, 100},
		{"small readdir max", Options{ReaddirMax: 7}, 1 << 16, 1 << 16, 36, nil, 7},
		{"maxcount limited", Options{}, 1 << 16, 300, 10, []uint32{nfs4.FATTR4_TYPE, nfs4.FATTR4_SIZE}, 0},
		{"dircount limited", Options{}, 120, 1 << 16, 10, nil, 0},
		{"with filehandles", Options{ReaddirMax: 50}, 1 << 16, 1 << 16, 5, []uint32{nfs4.FATTR4_FILEHANDLE, nfs4.FATTR4_FILEID, nfs4.FATTR4_MOUNTED_ON_FILEID}, 50},
	}
	for _, tt := range tests {
		forMinors(t, func(t *testing.T, minor uint32) {
			e := newEnv(t, minor, testFS(), &tt.opts)
			dir := e.fh("many")
			t.Run(tt.name, func(t *testing.T) {
				var got []string
				var cookie uint64
				var verf nfs4.Verifier4
				pages := 0
				for {
					r := e.do(opPutFH(dir), opReadDir(cookie, verf, tt.dircount, tt.maxcount, tt.attrs...))
					if r.Status != nfs4.NFS4_OK {
						t.Fatalf("READDIR: %v", r.statuses())
					}
					p := pageOf(t, r.Ops[1])
					pages++
					if pages == 1 {
						verf = p.verf
						if tt.wantFirst > 0 && len(p.names) != tt.wantFirst {
							t.Errorf("first page has %d entries, want %d", len(p.names), tt.wantFirst)
						}
					} else if p.verf != verf {
						t.Errorf("cookieverf changed between pages")
					}
					if len(p.names) == 0 && !p.eof {
						t.Fatal("empty page without EOF")
					}
					for i, name := range p.names {
						if p.cookies[i] < 3 {
							t.Errorf("entry %q uses reserved cookie %d", name, p.cookies[i])
						}
						if len(tt.attrs) > 0 {
							a := decodeAttrs(t, p.attrs[i], minor)
							if !slices.Equal(a.seen, tt.attrs) {
								t.Errorf("entry %q attributes %v, want %v", name, a.seen, tt.attrs)
							}
							if slices.Contains(tt.attrs, nfs4.FATTR4_FILEHANDLE) {
								if g := e.do(opPutFH(a.fh), opGetAttr(nfs4.FATTR4_SIZE)); g.Status != nfs4.NFS4_OK {
									t.Errorf("entry %q handle unusable: %v", name, g.statuses())
								}
							}
						} else if len(p.attrs[i].Attrmask) != 0 {
							t.Errorf("entry %q has attributes %v without asking", name, p.attrs[i].Attrmask)
						}
					}
					got = append(got, p.names...)
					if p.eof {
						break
					}
					cookie = p.cookies[len(p.cookies)-1]
					if pages > 500 {
						t.Fatal("too many pages")
					}
				}
				if !slices.Equal(got, want) {
					t.Errorf("listing has %d entries, first %v, want 250 in order", len(got), got[:min(3, len(got))])
				}
				if pages < tt.minPages {
					t.Errorf("%d pages, want at least %d", pages, tt.minPages)
				}
			})
		})
	}
}

func TestReadDirErrors(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		fsys := testFS()
		e := newEnv(t, minor, fsys, &Options{ReaddirMax: 3})
		dir := e.fh("dir")
		first := e.do(opPutFH(dir), opReadDir(0, nfs4.Verifier4{}, 4096, 4096))
		p := pageOf(t, first.Ops[1])
		if !slices.Equal(p.names, []string{"a.txt", "b.txt", "sub"}) || !p.eof {
			t.Fatalf("listing %v eof=%v", p.names, p.eof)
		}
		tests := []struct {
			name string
			ops  []nfs4.NfsArgop4
			want nfs4.Nfsstat4
		}{
			{"no filehandle", []nfs4.NfsArgop4{opReadDir(0, nfs4.Verifier4{}, 100, 100)}, nfs4.NFS4ERR_NOFILEHANDLE},
			{"file", []nfs4.NfsArgop4{opPutFH(e.fh("hello.txt")), opReadDir(0, nfs4.Verifier4{}, 100, 100)}, nfs4.NFS4ERR_NOTDIR},
			{"symlink", []nfs4.NfsArgop4{opPutFH(e.fh("dirlink")), opReadDir(0, nfs4.Verifier4{}, 100, 100)}, nfs4.NFS4ERR_NOTDIR},
			{"reserved cookie", []nfs4.NfsArgop4{opPutFH(dir), opReadDir(1, p.verf, 4096, 4096)}, nfs4.NFS4ERR_BAD_COOKIE},
			{"cookie past the end", []nfs4.NfsArgop4{opPutFH(dir), opReadDir(99, p.verf, 4096, 4096)}, nfs4.NFS4ERR_BAD_COOKIE},
			{"wrong verifier", []nfs4.NfsArgop4{opPutFH(dir), opReadDir(p.cookies[0], nfs4.Verifier4{9}, 4096, 4096)}, nfs4.NFS4ERR_NOT_SAME},
			{"maxcount too small", []nfs4.NfsArgop4{opPutFH(dir), opReadDir(0, nfs4.Verifier4{}, 4096, 24)}, nfs4.NFS4ERR_TOOSMALL},
			{"resume at last cookie", []nfs4.NfsArgop4{opPutFH(dir), opReadDir(p.cookies[2], p.verf, 4096, 4096)}, nfs4.NFS4_OK},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				r := e.do(tt.ops...)
				if st := statusOf(r.Ops[len(r.Ops)-1]); st != tt.want {
					t.Errorf("status = %v, want %v", st, tt.want)
				}
			})
		}
		// the directory changes: the old verifier no longer works
		e.srv.Update(func() { fsys["dir/zzz"] = fsys["dir/a.txt"] })
		r := e.do(opPutFH(dir), opReadDir(p.cookies[0], p.verf, 4096, 4096))
		if st := statusOf(r.Ops[1]); st != nfs4.NFS4ERR_NOT_SAME {
			t.Errorf("after a change: %v, want NOT_SAME", st)
		}
		r = e.do(opPutFH(dir), opReadDir(0, nfs4.Verifier4{}, 4096, 4096))
		if q := pageOf(t, r.Ops[1]); q.verf == p.verf {
			t.Error("verifier did not change with the directory")
		}
	})
}

func TestReadDirPseudoAndEmpty(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		fsys := testFS()
		fsys["emptydir"] = &fstest.MapFile{Mode: fs.ModeDir | 0o755}
		e := newEnv(t, minor, fsys, &Options{Export: "/a/b"})
		r := e.do(opPutRoot(), opReadDir(0, nfs4.Verifier4{}, 4096, 4096, nfs4.FATTR4_TYPE, nfs4.FATTR4_FSID, nfs4.FATTR4_MOUNTED_ON_FILEID))
		p := pageOf(t, r.Ops[1])
		if !slices.Equal(p.names, []string{"a"}) || !p.eof {
			t.Fatalf("pseudo root lists %v", p.names)
		}
		a := decodeAttrs(t, p.attrs[0], minor)
		if a.typ != nfs4.NF4DIR || a.fsid != (nfs4.Fsid4{Minor: 1}) {
			t.Errorf("pseudo entry attributes %+v", a)
		}
		// the export appears in the last pseudo directory with its own fsid
		r = e.do(opPutRoot(), opLookup("a"), opReadDir(0, nfs4.Verifier4{}, 4096, 4096, nfs4.FATTR4_FSID, nfs4.FATTR4_FILEID, nfs4.FATTR4_MOUNTED_ON_FILEID))
		p = pageOf(t, r.Ops[2])
		if !slices.Equal(p.names, []string{"b"}) {
			t.Fatalf("pseudo directory lists %v", p.names)
		}
		b := decodeAttrs(t, p.attrs[0], minor)
		if b.fsid != (nfs4.Fsid4{Major: 1, Minor: 1}) || b.mounted == b.fileid {
			t.Errorf("export entry fsid %v fileid %d mounted_on_fileid %d", b.fsid, b.fileid, b.mounted)
		}
		// an empty directory
		r = e.do(opPutRoot(), opLookup("a"), opLookup("b"), opLookup("emptydir"), opReadDir(0, nfs4.Verifier4{}, 4096, 4096))
		if p := pageOf(t, r.Ops[4]); len(p.names) != 0 || !p.eof {
			t.Errorf("empty directory: %v eof=%v", p.names, p.eof)
		}
	})
}

func TestReadLink(t *testing.T) {
	t.Parallel()
	for _, minor := range allMinors {
		t.Run(fmt.Sprint(minor), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, minor, testFS(), nil)
			wrongType := nfs4.NFS4ERR_INVAL
			if minor >= 1 {
				wrongType = nfs4.NFS4ERR_WRONG_TYPE
			}
			r := e.do(opPutFH(e.fh("link")), opReadLink())
			if r.Status != nfs4.NFS4_OK || string(r.Ops[1].Opreadlink.Resok4.Link) != "hello.txt" {
				t.Errorf("READLINK: %v", r.statuses())
			}
			tests := []struct {
				name string
				ops  []nfs4.NfsArgop4
				want nfs4.Nfsstat4
			}{
				{"no filehandle", []nfs4.NfsArgop4{opReadLink()}, nfs4.NFS4ERR_NOFILEHANDLE},
				{"file", []nfs4.NfsArgop4{opPutFH(e.fh("hello.txt")), opReadLink()}, wrongType},
				{"directory", []nfs4.NfsArgop4{opPutFH(e.fh("dir")), opReadLink()}, nfs4.NFS4ERR_ISDIR},
				{"pseudo directory", []nfs4.NfsArgop4{opPutRoot(), opReadLink()}, nfs4.NFS4ERR_ISDIR},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					r := e.do(tt.ops...)
					if st := statusOf(r.Ops[len(r.Ops)-1]); st != tt.want {
						t.Errorf("status = %v, want %v", st, tt.want)
					}
				})
			}
		})
	}
}

func TestSecInfo(t *testing.T) {
	t.Parallel()
	forMinors(t, func(t *testing.T, minor uint32) {
		e := newEnv(t, minor, testFS(), nil)
		r := e.do(opPutRoot(), opLookup("export"), opSecInfo("hello.txt"), opGetFH())
		sec := r.Ops[2].Opsecinfo.Resok4
		if len(sec) != 2 || sec[0].Flavor != nfs4.AUTH_SYS || sec[1].Flavor != nfs4.AUTH_NONE {
			t.Errorf("flavors %+v", sec)
		}
		// 4.0 keeps the current filehandle, 4.1 and later consume it
		got := statusOf(r.Ops[3])
		want := nfs4.NFS4_OK
		if minor >= 1 {
			want = nfs4.NFS4ERR_NOFILEHANDLE
		}
		if got != want {
			t.Errorf("GETFH after SECINFO = %v, want %v", got, want)
		}
		tests := []struct {
			name string
			ops  []nfs4.NfsArgop4
			want nfs4.Nfsstat4
		}{
			{"no filehandle", []nfs4.NfsArgop4{opSecInfo("x")}, nfs4.NFS4ERR_NOFILEHANDLE},
			{"missing", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opSecInfo("nope")}, nfs4.NFS4ERR_NOENT},
			{"empty name", []nfs4.NfsArgop4{opPutRoot(), opLookup("export"), opSecInfo("")}, nfs4.NFS4ERR_INVAL},
			{"in file", []nfs4.NfsArgop4{opPutFH(e.fh("hello.txt")), opSecInfo("x")}, nfs4.NFS4ERR_NOTDIR},
		}
		for _, tt := range tests {
			if r := e.do(tt.ops...); statusOf(r.Ops[len(r.Ops)-1]) != tt.want {
				t.Errorf("%s: %v, want %v", tt.name, r.statuses(), tt.want)
			}
		}
	})
}

func TestSecInfoNoName(t *testing.T) {
	t.Parallel()
	for _, minor := range []uint32{1, 2} {
		t.Run(fmt.Sprint(minor), func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, minor, testFS(), nil)
			noName := func(style nfs4.SecinfoStyle4) nfs4.NfsArgop4 {
				return nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO_NO_NAME, OpsecinfoNoName: nfs4.SECINFONONAME4args(style)}
			}
			tests := []struct {
				name string
				ops  []nfs4.NfsArgop4
				want nfs4.Nfsstat4
			}{
				{"current", []nfs4.NfsArgop4{opPutFH(e.fh("hello.txt")), noName(nfs4.SECINFO_STYLE4_CURRENT_FH)}, nfs4.NFS4_OK},
				{"parent", []nfs4.NfsArgop4{opPutFH(e.fh("hello.txt")), noName(nfs4.SECINFO_STYLE4_PARENT)}, nfs4.NFS4_OK},
				{"parent of pseudo root", []nfs4.NfsArgop4{opPutRoot(), noName(nfs4.SECINFO_STYLE4_PARENT)}, nfs4.NFS4ERR_NOENT},
				{"bad style", []nfs4.NfsArgop4{opPutRoot(), noName(9)}, nfs4.NFS4ERR_INVAL},
				{"no filehandle", []nfs4.NfsArgop4{noName(nfs4.SECINFO_STYLE4_CURRENT_FH)}, nfs4.NFS4ERR_NOFILEHANDLE},
			}
			for _, tt := range tests {
				r := e.do(tt.ops...)
				last := r.Ops[len(r.Ops)-1]
				if st := statusOf(last); st != tt.want {
					t.Errorf("%s: %v, want %v", tt.name, st, tt.want)
				}
				if tt.want == nfs4.NFS4_OK {
					if sec := last.OpsecinfoNoName.Resok4; len(sec) != 2 {
						t.Errorf("%s: flavors %+v", tt.name, sec)
					}
					if g := e.do(append(append([]nfs4.NfsArgop4{}, tt.ops...), opGetFH())...); statusOf(g.Ops[len(g.Ops)-1]) != nfs4.NFS4ERR_NOFILEHANDLE {
						t.Errorf("%s: filehandle not consumed", tt.name)
					}
				}
			}
			// not available in 4.0
			e0 := newEnv(t, 0, testFS(), nil)
			if r := e0.call(0, &nfs4.NfsArgop4{Argop: nfs4.OP_SECINFO_NO_NAME}); r.Status != nfs4.NFS4ERR_OP_ILLEGAL {
				t.Errorf("SECINFO_NO_NAME in 4.0: %v", r.Status)
			}
		})
	}
}
