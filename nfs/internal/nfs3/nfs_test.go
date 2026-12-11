package nfs3

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
)

var fh = []byte{1, 2, 3, 4, 5, 6, 7, 8}

func nfsServer(t *testing.T, hs map[uint32]handler) *sunrpc.Client {
	t.Helper()
	return serve(t, NFS_PROGRAM, NFS_V3, hs)
}

// args decodes the arguments of a call into a T, failing the test on error.
func args[T any, P interface {
	*T
	xdr.Unmarshaler
}](t *testing.T, b []byte) *T {
	t.Helper()
	v, err := DecodeArgs[T, P](b)
	if err != nil {
		t.Errorf("server cannot decode the arguments: %v", err)
		return new(T)
	}
	return v
}

// statusError checks that err is an *Error for op with status st.
func statusError(t *testing.T, err error, op string, st Nfsstat3) {
	t.Helper()
	var ne *Error
	if !errors.As(err, &ne) || ne.Op != op || ne.Status != st {
		t.Fatalf("error = %v, want %s status %v", err, op, st)
	}
	if !strings.Contains(err.Error(), st.String()) || !strings.Contains(err.Error(), op) {
		t.Errorf("error text %q lacks the operation or status", err)
	}
}

func TestNull(t *testing.T) {
	t.Parallel()
	c := nfsServer(t, map[uint32]handler{NFSPROC3_NULL: func([]byte) xdr.Marshaler { return nil }})
	if err := Null(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := PortmapNull(t.Context(), c); err != nil {
		t.Errorf("another NULL: %v", err)
	}
	// An unregistered procedure is an RPC error, not an NFS status.
	_, err := Fsstat(t.Context(), c, fh)
	var ae *sunrpc.AcceptError
	if !errors.As(err, &ae) || ae.Stat != sunrpc.ProcUnavail {
		t.Errorf("unregistered procedure: %v", err)
	}
}

func TestGetattr(t *testing.T) {
	t.Parallel()
	want := sampleAttr(9)
	tests := []struct {
		name   string
		status Nfsstat3
	}{
		{"ok", NFS3_OK},
		{"stale", NFS3ERR_STALE},
		{"bad handle", NFS3ERR_BADHANDLE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := nfsServer(t, map[uint32]handler{NFSPROC3_GETATTR: func(b []byte) xdr.Marshaler {
				if a := args[GETATTR3args](t, b); !bytes.Equal(a.Object.Data, fh) {
					t.Errorf("handle = %x", a.Object.Data)
				}
				if tt.status != NFS3_OK {
					res, _ := ErrorResult(NFSPROC3_GETATTR, tt.status, nil)
					return res
				}
				return &GETATTR3res{Status: NFS3_OK, Resok: &GETATTR3resok{Attributes: *want}}
			}})
			got, err := Getattr(t.Context(), c, fh)
			if tt.status != NFS3_OK {
				statusError(t, err, "GETATTR", tt.status)
				return
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("Getattr = %+v, %v; want %+v", got, err, want)
			}
		})
	}
}

func TestLookup(t *testing.T) {
	t.Parallel()
	attr, dirAttr := sampleAttr(2), sampleAttr(1)
	tests := []struct {
		name    string
		file    string
		reply   func() xdr.Marshaler
		want    *LookupResult
		status  Nfsstat3
		wantErr error
	}{
		{
			name: "found with attributes", file: "a.txt",
			reply: func() xdr.Marshaler {
				return &LOOKUP3res{Resok: &LOOKUP3resok{Object: NfsFh3{Data: []byte{9, 9}}, ObjAttributes: PostAttr(attr), DirAttributes: PostAttr(dirAttr)}}
			},
			want: &LookupResult{Handle: []byte{9, 9}, Attr: attr, DirAttr: dirAttr},
		},
		{
			name: "found without attributes", file: "b",
			reply: func() xdr.Marshaler {
				return &LOOKUP3res{Resok: &LOOKUP3resok{Object: NfsFh3{Data: []byte{9}}}}
			},
			want: &LookupResult{Handle: []byte{9}},
		},
		{
			name: "dot dot is allowed", file: "..",
			reply: func() xdr.Marshaler {
				return &LOOKUP3res{Resok: &LOOKUP3resok{Object: NfsFh3{Data: []byte{9}}}}
			},
			want: &LookupResult{Handle: []byte{9}},
		},
		{
			name: "no such file", file: "x", status: NFS3ERR_NOENT,
			reply: func() xdr.Marshaler { r, _ := ErrorResult(NFSPROC3_LOOKUP, NFS3ERR_NOENT, dirAttr); return r },
		},
		{
			name: "empty handle", file: "x", wantErr: ErrBadReply,
			reply: func() xdr.Marshaler { return &LOOKUP3res{Resok: &LOOKUP3resok{}} },
		},
		{name: "empty name", file: "", wantErr: ErrBadName},
		{name: "slash in name", file: "a/b", wantErr: ErrBadName},
		{name: "NUL in name", file: "a\x00", wantErr: ErrBadName},
		{name: "name too long", file: strings.Repeat("a", MaxNameLen+1), wantErr: ErrBadName},
		{
			name: "longest name", file: strings.Repeat("a", MaxNameLen),
			reply: func() xdr.Marshaler { return &LOOKUP3res{Resok: &LOOKUP3resok{Object: NfsFh3{Data: []byte{1}}}} },
			want:  &LookupResult{Handle: []byte{1}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := nfsServer(t, map[uint32]handler{NFSPROC3_LOOKUP: func(b []byte) xdr.Marshaler {
				a := args[LOOKUP3args](t, b)
				if !bytes.Equal(a.What.Dir.Data, fh) || string(a.What.Name) != tt.file {
					t.Errorf("args = %x %q", a.What.Dir.Data, a.What.Name)
				}
				return tt.reply()
			}})
			got, err := Lookup(t.Context(), c, fh, tt.file)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			case tt.status != NFS3_OK:
				statusError(t, err, "LOOKUP", tt.status)
			case err != nil || !reflect.DeepEqual(got, tt.want):
				t.Errorf("Lookup = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestAccess(t *testing.T) {
	t.Parallel()
	c := nfsServer(t, map[uint32]handler{NFSPROC3_ACCESS: func(b []byte) xdr.Marshaler {
		a := args[ACCESS3args](t, b)
		if a.Access == 0 {
			res, _ := ErrorResult(NFSPROC3_ACCESS, NFS3ERR_ACCES, sampleAttr(1))
			return res
		}
		return &ACCESS3res{Resok: &ACCESS3resok{Access: a.Access & (ACCESS3_READ | ACCESS3_LOOKUP)}}
	}})
	got, err := Access(t.Context(), c, fh, ACCESS3_READ|ACCESS3_MODIFY|ACCESS3_LOOKUP)
	if err != nil || got != ACCESS3_READ|ACCESS3_LOOKUP {
		t.Errorf("Access = %#x, %v", got, err)
	}
	_, err = Access(t.Context(), c, fh, 0)
	statusError(t, err, "ACCESS", NFS3ERR_ACCES)
}

func TestReadlink(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		reply   xdr.Marshaler
		want    string
		status  Nfsstat3
		wantErr error
	}{
		{name: "short", reply: &READLINK3res{Resok: &READLINK3resok{SymlinkAttributes: PostAttr(sampleAttr(1)), Data: "../target"}}, want: "../target"},
		{name: "longest", reply: &READLINK3res{Resok: &READLINK3resok{Data: Nfspath3(strings.Repeat("a", MaxLinkLen))}}, want: strings.Repeat("a", MaxLinkLen)},
		{name: "too long", reply: &READLINK3res{Resok: &READLINK3resok{Data: Nfspath3(strings.Repeat("a", MaxLinkLen+1))}}, wantErr: xdr.ErrTooLarge},
		{name: "empty", reply: &READLINK3res{Resok: &READLINK3resok{}}, wantErr: ErrBadReply},
		{name: "not a link", reply: &READLINK3res{Status: NFS3ERR_INVAL, Resfail: &READLINK3resfail{Attributes: PostAttr(sampleAttr(1))}}, status: NFS3ERR_INVAL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := nfsServer(t, map[uint32]handler{NFSPROC3_READLINK: func(b []byte) xdr.Marshaler {
				if a := args[READLINK3args](t, b); !bytes.Equal(a.Symlink.Data, fh) {
					t.Errorf("handle = %x", a.Symlink.Data)
				}
				return tt.reply
			}})
			got, err := Readlink(t.Context(), c, fh)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			case tt.status != NFS3_OK:
				statusError(t, err, "READLINK", tt.status)
			case err != nil || got != tt.want:
				t.Errorf("Readlink = %q, %v", got, err)
			}
		})
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	data := []byte("hello, world")
	ok := func(count uint32, eof bool, b []byte) xdr.Marshaler {
		return &READ3res{Resok: &READ3resok{FileAttributes: PostAttr(sampleAttr(3)), Count: Count3(count), Eof: eof, Data: b}}
	}
	tests := []struct {
		name    string
		count   uint32
		reply   xdr.Marshaler
		want    *ReadResult
		status  Nfsstat3
		wantErr error
	}{
		{name: "exact", count: 12, reply: ok(12, true, data), want: &ReadResult{Data: data, EOF: true, Attr: sampleAttr(3)}},
		{name: "short read", count: 100, reply: ok(5, false, data[:5]), want: &ReadResult{Data: data[:5], Attr: sampleAttr(3)}},
		{name: "empty at end", count: 10, reply: ok(0, true, nil), want: &ReadResult{EOF: true, Attr: sampleAttr(3)}},
		{name: "more than asked", count: 4, reply: ok(12, false, data), wantErr: xdr.ErrTooLarge},
		{name: "asked for nothing", count: 0, reply: ok(2, false, data[:2]), wantErr: xdr.ErrTooLarge},
		{name: "count disagrees with data", count: 100, reply: ok(3, false, data), wantErr: ErrBadReply},
		{name: "one over", count: 11, reply: ok(12, false, data), wantErr: xdr.ErrTooLarge},
		{name: "io error", count: 10, reply: &READ3res{Status: NFS3ERR_IO, Resfail: &READ3resfail{}}, status: NFS3ERR_IO},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := nfsServer(t, map[uint32]handler{NFSPROC3_READ: func(b []byte) xdr.Marshaler {
				a := args[READ3args](t, b)
				if !bytes.Equal(a.File.Data, fh) || a.Offset != 77 || uint32(a.Count) != tt.count {
					t.Errorf("args = %+v", a)
				}
				return tt.reply
			}})
			got, err := Read(t.Context(), c, fh, 77, tt.count)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			case tt.status != NFS3_OK:
				statusError(t, err, "READ", tt.status)
			case err != nil || !bytes.Equal(got.Data, tt.want.Data) || got.EOF != tt.want.EOF || !reflect.DeepEqual(got.Attr, tt.want.Attr):
				t.Errorf("Read = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestFsOps(t *testing.T) {
	t.Parallel()
	c := nfsServer(t, map[uint32]handler{
		NFSPROC3_FSSTAT: func(b []byte) xdr.Marshaler {
			if a := args[FSSTAT3args](t, b); !bytes.Equal(a.Fsroot.Data, fh) {
				t.Errorf("handle = %x", a.Fsroot.Data)
			}
			return &FSSTAT3res{Resok: &FSSTAT3resok{Tbytes: 100, Fbytes: 50, Abytes: 40, Tfiles: 10, Ffiles: 5, Afiles: 4, Invarsec: 3}}
		},
		NFSPROC3_FSINFO: func(b []byte) xdr.Marshaler {
			if a := args[FSINFO3args](t, b); !bytes.Equal(a.Fsroot.Data, fh) {
				t.Errorf("handle = %x", a.Fsroot.Data)
			}
			return &FSINFO3res{Resok: &FSINFO3resok{Rtmax: 1 << 20, Rtpref: 1 << 19, Dtpref: 4096, Maxfilesize: 1 << 40, TimeDelta: Nfstime3{Seconds: 1}, Properties: FSF3_LINK | FSF3_SYMLINK}}
		},
		NFSPROC3_PATHCONF: func(b []byte) xdr.Marshaler {
			if a := args[PATHCONF3args](t, b); !bytes.Equal(a.Object.Data, fh) {
				t.Errorf("handle = %x", a.Object.Data)
			}
			return &PATHCONF3res{Resok: &PATHCONF3resok{Linkmax: 32000, NameMax: 255, NoTrunc: true, CasePreserving: true}}
		},
	})
	ctx := t.Context()
	if st, err := Fsstat(ctx, c, fh); err != nil || st.Tbytes != 100 || st.Afiles != 4 || st.Invarsec != 3 {
		t.Errorf("Fsstat = %+v, %v", st, err)
	}
	if info, err := Fsinfo(ctx, c, fh); err != nil || info.Rtmax != 1<<20 || info.Dtpref != 4096 || info.Properties != FSF3_LINK|FSF3_SYMLINK {
		t.Errorf("Fsinfo = %+v, %v", info, err)
	}
	if pc, err := Pathconf(ctx, c, fh); err != nil || pc.NameMax != 255 || !pc.NoTrunc || pc.CaseInsensitive {
		t.Errorf("Pathconf = %+v, %v", pc, err)
	}
}

func TestFsOpsStatus(t *testing.T) {
	t.Parallel()
	fail := func(proc uint32) handler {
		return func([]byte) xdr.Marshaler {
			res, ok := ErrorResult(proc, NFS3ERR_STALE, sampleAttr(1))
			if !ok {
				t.Errorf("no error result for procedure %d", proc)
			}
			return res
		}
	}
	c := nfsServer(t, map[uint32]handler{
		NFSPROC3_FSSTAT:   fail(NFSPROC3_FSSTAT),
		NFSPROC3_FSINFO:   fail(NFSPROC3_FSINFO),
		NFSPROC3_PATHCONF: fail(NFSPROC3_PATHCONF),
	})
	ctx := t.Context()
	_, err := Fsstat(ctx, c, fh)
	statusError(t, err, "FSSTAT", NFS3ERR_STALE)
	_, err = Fsinfo(ctx, c, fh)
	statusError(t, err, "FSINFO", NFS3ERR_STALE)
	_, err = Pathconf(ctx, c, fh)
	statusError(t, err, "PATHCONF", NFS3ERR_STALE)
}

// TestCancelled checks that a cancelled context stops a call before it is
// sent.
func TestCancelled(t *testing.T) {
	t.Parallel()
	c := nfsServer(t, map[uint32]handler{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Getattr(ctx, c, fh); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

// TestHandleTooLong checks that an oversized handle fails to encode instead
// of being sent.
func TestHandleTooLong(t *testing.T) {
	t.Parallel()
	c := nfsServer(t, map[uint32]handler{NFSPROC3_GETATTR: func([]byte) xdr.Marshaler {
		t.Error("the call was sent")
		return nil
	}})
	if _, err := Getattr(t.Context(), c, make([]byte, MaxHandle+1)); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("error = %v, want xdr.ErrTooLarge", err)
	}
}

func TestRetryable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		st   Nfsstat3
		want bool
	}{
		{NFS3ERR_JUKEBOX, true},
		{NFS3ERR_NOENT, false},
		{NFS3ERR_IO, false},
	}
	for _, tt := range tests {
		e := &Error{Op: "READ", Status: tt.st}
		if e.Retryable() != tt.want || tt.st.Retryable() != tt.want {
			t.Errorf("%v: Retryable = %v, want %v", tt.st, e.Retryable(), tt.want)
		}
	}
}
