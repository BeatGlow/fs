package nfs3

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/internal/xdr"
)

func mountServer(t *testing.T, hs map[uint32]handler) *sunrpc.Client {
	t.Helper()
	return serve(t, MOUNT_PROGRAM, MOUNT_V3, hs)
}

func TestMnt(t *testing.T) {
	t.Parallel()
	longFlavors := make([]int32, MaxAuthFlavors+1)
	tests := []struct {
		name    string
		path    string
		reply   xdr.Marshaler
		want    *MountResult
		status  Mountstat3
		wantErr error
	}{
		{name: "ok", path: "/export", reply: MntRes(fh, []int32{1, 6}), want: &MountResult{Handle: fh, AuthFlavors: []int32{1, 6}}},
		{name: "no flavors", path: "/export", reply: MntRes(fh, nil), want: &MountResult{Handle: fh}},
		{name: "longest handle", path: "/e", reply: MntRes(make([]byte, MaxHandle), []int32{0}), want: &MountResult{Handle: make([]byte, MaxHandle), AuthFlavors: []int32{0}}},
		{name: "most flavors", path: "/e", reply: MntRes(fh, make([]int32, MaxAuthFlavors)), want: &MountResult{Handle: fh, AuthFlavors: make([]int32, MaxAuthFlavors)}},
		{name: "too many flavors", path: "/e", reply: MntRes(fh, longFlavors), wantErr: xdr.ErrTooLarge},
		{name: "empty handle", path: "/e", reply: MntRes(nil, nil), wantErr: ErrBadReply},
		{name: "handle too long", path: "/e", reply: rawMnt(MaxHandle + 1), wantErr: xdr.ErrTooLarge},
		{name: "access denied", path: "/secret", reply: &Mountres3{FhsStatus: MNT3ERR_ACCES}, status: MNT3ERR_ACCES},
		{name: "no entry", path: "/nowhere", reply: &Mountres3{FhsStatus: MNT3ERR_NOENT}, status: MNT3ERR_NOENT},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mountServer(t, map[uint32]handler{MOUNTPROC3_MNT: func(b []byte) xdr.Marshaler {
				if p := args[Dirpath](t, b); string(*p) != tt.path {
					t.Errorf("path = %q", *p)
				}
				return tt.reply
			}})
			got, err := Mnt(t.Context(), c, tt.path)
			var me *MountError
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			case tt.status != MNT3_OK:
				if !errors.As(err, &me) || me.Status != tt.status || me.Op != "MNT" || !strings.Contains(err.Error(), tt.status.String()) {
					t.Errorf("error = %v, want status %v", err, tt.status)
				}
			case err != nil || !reflect.DeepEqual(got, tt.want):
				t.Errorf("Mnt = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestMntPathTooLong(t *testing.T) {
	t.Parallel()
	c := mountServer(t, map[uint32]handler{})
	_, err := Mnt(t.Context(), c, strings.Repeat("a", MNTPATHLEN+1))
	if !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("error = %v, want xdr.ErrTooLarge", err)
	}
}

func TestMountNullUmnt(t *testing.T) {
	t.Parallel()
	var unmounted string
	c := mountServer(t, map[uint32]handler{
		MOUNTPROC3_NULL: func([]byte) xdr.Marshaler { return nil },
		MOUNTPROC3_UMNT: func(b []byte) xdr.Marshaler {
			unmounted = string(*args[Dirpath](t, b))
			return nil
		},
	})
	if err := MountNull(t.Context(), c); err != nil {
		t.Errorf("MountNull: %v", err)
	}
	if err := Umnt(t.Context(), c, "/export"); err != nil || unmounted != "/export" {
		t.Errorf("Umnt = %v, unmounted %q", err, unmounted)
	}
}

func TestExportList(t *testing.T) {
	t.Parallel()
	many := func(n, groups int) []Export {
		es := make([]Export, n)
		for i := range es {
			es[i].Dir = fmt.Sprintf("/e%d", i)
			for j := range groups {
				es[i].Groups = append(es[i].Groups, fmt.Sprintf("g%d", j))
			}
		}
		return es
	}
	two := []Export{{Dir: "/srv", Groups: []string{"lan", "vpn"}}, {Dir: "/home"}}
	tests := []struct {
		name    string
		reply   xdr.Marshaler
		want    []Export
		wantErr error
	}{
		{name: "none", reply: ExportRes(nil), want: nil},
		{name: "two", reply: ExportRes(two), want: two},
		{name: "most exports", reply: ExportRes(many(MaxExports, 0)), want: many(MaxExports, 0)},
		{name: "too many exports", reply: ExportRes(many(MaxExports+1, 0)), wantErr: ErrBadReply},
		{name: "most groups", reply: ExportRes(many(1, MaxExportGroups)), want: many(1, MaxExportGroups)},
		{name: "too many groups", reply: ExportRes(many(1, MaxExportGroups+1)), wantErr: ErrBadReply},
		{name: "too many groups in all", reply: ExportRes(many(MaxTotalGroups/MaxExportGroups+1, MaxExportGroups)), wantErr: ErrBadReply},
		{name: "path too long", reply: rawExport(strings.Repeat("a", MNTPATHLEN+1)), wantErr: xdr.ErrTooLarge},
		{name: "group name too long", reply: rawExport("/a", strings.Repeat("g", MNTNAMLEN+1)), wantErr: xdr.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mountServer(t, map[uint32]handler{MOUNTPROC3_EXPORT: func(b []byte) xdr.Marshaler {
				if len(b) != 0 {
					t.Errorf("EXPORT sent %d bytes of arguments", len(b))
				}
				return tt.reply
			}})
			got, err := ExportList(t.Context(), c)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			case err != nil || !reflect.DeepEqual(got, tt.want):
				t.Errorf("ExportList = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

// TestExportReplyTruncated cuts a valid EXPORT reply short at every word.
func TestExportReplyTruncated(t *testing.T) {
	t.Parallel()
	wire := marshal(t, ExportRes([]Export{{Dir: "/a", Groups: []string{"x", "y"}}, {Dir: "/b"}}))
	for n := 0; n < len(wire); n += 4 {
		var r exportReply
		if err := r.UnmarshalXDR(xdr.NewDecoder(wire[:n], xdr.Limits{})); err == nil {
			t.Errorf("prefix of %d of %d bytes decoded", n, len(wire))
		}
	}
}

// TestMntReplyTruncated cuts a valid MNT reply short at every word.
func TestMntReplyTruncated(t *testing.T) {
	t.Parallel()
	wire := marshal(t, MntRes(fh, []int32{1, 2}))
	for n := 0; n < len(wire); n += 4 {
		var r mntReply
		if err := r.UnmarshalXDR(xdr.NewDecoder(wire[:n], xdr.Limits{})); err == nil {
			t.Errorf("prefix of %d of %d bytes decoded", n, len(wire))
		}
	}
}

func TestGetport(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		reply   uint32
		want    uint16
		wantErr error
	}{
		{name: "registered", reply: 2049, want: 2049},
		{name: "not registered", reply: 0, want: 0},
		{name: "highest port", reply: 65535, want: 65535},
		{name: "not a port", reply: 65536, wantErr: ErrBadReply},
		{name: "huge", reply: 1 << 31, wantErr: ErrBadReply},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := serve(t, PMAP_PROG, PMAP_VERS, map[uint32]handler{
				PMAPPROC_NULL: func([]byte) xdr.Marshaler { return nil },
				PMAPPROC_GETPORT: func(b []byte) xdr.Marshaler {
					m := args[Mapping](t, b)
					if want := (Mapping{Prog: NFS_PROGRAM, Vers: NFS_V3, Prot: IPPROTO_TCP}); *m != want {
						t.Errorf("mapping = %+v, want %+v", *m, want)
					}
					r := PortRes(tt.reply)
					return &r
				},
			})
			if err := PortmapNull(t.Context(), c); err != nil {
				t.Errorf("PortmapNull: %v", err)
			}
			got, err := Getport(t.Context(), c, NFS_PROGRAM, NFS_V3, IPPROTO_TCP)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
			case err != nil || got != tt.want:
				t.Errorf("Getport = %d, %v; want %d", got, err, tt.want)
			}
		})
	}
}

func TestGetportShortReply(t *testing.T) {
	t.Parallel()
	var r portReply
	if err := r.UnmarshalXDR(xdr.NewDecoder([]byte{0, 0}, xdr.Limits{})); !errors.Is(err, xdr.ErrShortBuffer) {
		t.Errorf("error = %v, want ErrShortBuffer", err)
	}
}

// rawMnt returns a MNT reply with a handle of n bytes, which the generated
// encoder refuses to write if n is over the limit.
func rawMnt(n int) xdr.Marshaler {
	var e xdr.Encoder
	e.Uint32(uint32(MNT3_OK))
	e.Uint32(uint32(n)) //nolint:gosec // n is small
	e.FixedOpaque(make([]byte, n))
	e.Uint32(0)
	return rawResult(e.Bytes())
}

// rawExport returns an EXPORT reply of one export, which the generated
// encoder refuses to write if a name is over its limit.
func rawExport(dir string, groups ...string) xdr.Marshaler {
	var e xdr.Encoder
	str := func(s string) {
		e.Uint32(uint32(len(s))) //nolint:gosec // s is small
		e.FixedOpaque([]byte(s))
	}
	e.Bool(true)
	str(dir)
	for _, g := range groups {
		e.Bool(true)
		str(g)
	}
	e.Bool(false) // end of groups
	e.Bool(false) // end of exports
	return rawResult(e.Bytes())
}
