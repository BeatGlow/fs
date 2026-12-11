package nfstest

import (
	"errors"
	"net"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
)

func TestMnt(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts *Options
		path string
		want nfs3.Mountstat3
	}{
		{"export", nil, "/export", nfs3.MNT3_OK},
		{"trailing slash", nil, "/export/", nfs3.MNT3_OK},
		{"dots", nil, "/export/dir/..", nfs3.MNT3_OK},
		{"subdirectory", nil, "/export/dir/sub", nfs3.MNT3_OK},
		{"file", nil, "/export/hello.txt", nfs3.MNT3ERR_NOTDIR},
		{"missing below export", nil, "/export/nope", nfs3.MNT3ERR_NOENT},
		{"pseudo root", nil, "/", nfs3.MNT3ERR_NOENT},
		{"other path", nil, "/other", nfs3.MNT3ERR_NOENT},
		{"prefix of export", nil, "/exportx", nfs3.MNT3ERR_NOENT},
		{"relative", nil, "export", nfs3.MNT3ERR_NOENT},
		{"empty", nil, "", nfs3.MNT3ERR_NOENT},
		{"escape", nil, "/export/../etc", nfs3.MNT3ERR_NOENT},
		{"nested export", &Options{Export: "/a/b"}, "/a/b", nfs3.MNT3_OK},
		{"nested export parent", &Options{Export: "/a/b"}, "/a", nfs3.MNT3ERR_NOENT},
		{"root export", &Options{Export: "/"}, "/", nfs3.MNT3_OK},
		{"root export subdirectory", &Options{Export: "/"}, "/dir", nfs3.MNT3_OK},
		{"root export missing", &Options{Export: "/"}, "/nope", nfs3.MNT3ERR_NOENT},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newV3(t, v3TestFS(), tt.opts)
			r, err := nfs3.Mnt(ctx, e.mount, tt.path)
			if tt.want == nfs3.MNT3_OK {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := nfs3.Getattr(ctx, e.nfs, r.Handle); err != nil {
					t.Errorf("the handle does not work: %v", err)
				}
				return
			}
			var me *nfs3.MountError
			if !errors.As(err, &me) || me.Status != tt.want {
				t.Errorf("err = %v, want status %v", err, tt.want)
			}
		})
	}
}

func TestMntHandleOfASubdirectory(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	r, err := nfs3.Mnt(ctx, e.mount, "/export/dir")
	if err != nil {
		t.Fatal(err)
	}
	if want := e.walk("dir"); string(r.Handle) != string(want) {
		t.Errorf("MNT of a subdirectory = %x, LOOKUP gives %x", r.Handle, want)
	}
}

func TestMntFlavors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts *Options
		want []int32
	}{
		{"default", nil, []int32{1}},
		{"several", &Options{MountFlavors: []int32{1, 0, 390003}}, []int32{1, 0, 390003}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newV3(t, v3TestFS(), tt.opts)
			r, err := nfs3.Mnt(ctx, e.mount, "/export")
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.AuthFlavors, tt.want) {
				t.Errorf("flavors = %v, want %v", r.AuthFlavors, tt.want)
			}
		})
	}
}

func TestMountFlavorsAreCopied(t *testing.T) {
	t.Parallel()
	flavors := []int32{1}
	e := newV3(t, v3TestFS(), &Options{MountFlavors: flavors})
	flavors[0] = 7
	r, err := nfs3.Mnt(ctx, e.mount, "/export")
	if err != nil || !slices.Equal(r.AuthFlavors, []int32{1}) {
		t.Errorf("MNT = %+v, %v", r, err)
	}
}

func TestMountExportUmntAndTheRest(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{Export: "/srv/data"})
	ex, err := nfs3.ExportList(ctx, e.mount)
	if err != nil || len(ex) != 1 || ex[0].Dir != "/srv/data" || len(ex[0].Groups) != 0 {
		t.Errorf("EXPORT = %+v, %v", ex, err)
	}
	if err := nfs3.Umnt(ctx, e.mount, "/srv/data"); err != nil {
		t.Errorf("UMNT: %v", err)
	}
	if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err != nil {
		t.Errorf("the handle stops working after UMNT: %v", err)
	}
	for _, proc := range []uint32{nfs3.MOUNTPROC3_DUMP, nfs3.MOUNTPROC3_UMNTALL} {
		var res rawResult
		if err := e.mount.Call(ctx, proc, nil, &res); err != nil {
			t.Errorf("procedure %d: %v", proc, err)
		}
	}
	var ae *sunrpc.AcceptError
	if err := e.mount.Call(ctx, 6, nil, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.ProcUnavail {
		t.Errorf("procedure 6: %v, want PROC_UNAVAIL", err)
	}
	for _, proc := range []uint32{nfs3.MOUNTPROC3_MNT, nfs3.MOUNTPROC3_UMNT} {
		if err := e.mount.Call(ctx, proc, rawArgs{0, 0, 0, 1}, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
			t.Errorf("procedure %d with bad arguments: %v", proc, err)
		}
	}
	if err := e.mount.Call(ctx, nfs3.MOUNTPROC3_EXPORT, rawArgs{0, 0, 0, 0}, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
		t.Errorf("EXPORT with arguments: %v", err)
	}
	if err := e.mount.Call(ctx, nfs3.MOUNTPROC3_DUMP, rawArgs{0, 0, 0, 0}, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
		t.Errorf("DUMP with arguments: %v", err)
	}
	calls := e.srv.Stats().Calls
	for _, k := range []string{"mount:MNT", "mount:UMNT", "mount:EXPORT", "mount:DUMP", "mount:UMNTALL"} {
		if calls[k] == 0 {
			t.Errorf("no call counted for %q", k)
		}
	}
}

func TestGetport(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		opts *Options
		prog uint32
		vers uint32
		prot uint32
		want bool // the server's port; otherwise 0
	}{
		{"mount v3", nil, nfs3.MOUNT_PROGRAM, 3, nfs3.IPPROTO_TCP, true},
		{"nfs v3", nil, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_TCP, true},
		{"nfs v4", nil, nfs3.NFS_PROGRAM, 4, nfs3.IPPROTO_TCP, true},
		{"mount v1", nil, nfs3.MOUNT_PROGRAM, 1, nfs3.IPPROTO_TCP, false},
		{"mount v2", nil, nfs3.MOUNT_PROGRAM, 2, nfs3.IPPROTO_TCP, false},
		{"nfs v2", nil, nfs3.NFS_PROGRAM, 2, nfs3.IPPROTO_TCP, false},
		{"nfs v5", nil, nfs3.NFS_PROGRAM, 5, nfs3.IPPROTO_TCP, false},
		{"mount udp", nil, nfs3.MOUNT_PROGRAM, 3, nfs3.IPPROTO_UDP, false},
		{"nfs udp", nil, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_UDP, false},
		{"other protocol", nil, nfs3.NFS_PROGRAM, 3, 1, false},
		{"unknown program", nil, 100021, 4, nfs3.IPPROTO_TCP, false},
		{"portmapper itself", nil, nfs3.PMAP_PROG, 2, nfs3.IPPROTO_TCP, false},
		{"no mount", &Options{NoMountV3: true}, nfs3.MOUNT_PROGRAM, 3, nfs3.IPPROTO_TCP, false},
		{"no mount, nfs", &Options{NoMountV3: true}, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_TCP, true},
		{"no v4, nfs v3", &Options{NoV4: true}, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_TCP, true},
		{"no v4, nfs v4", &Options{NoV4: true}, nfs3.NFS_PROGRAM, 4, nfs3.IPPROTO_TCP, false},
		{"no v4, mount", &Options{NoV4: true}, nfs3.MOUNT_PROGRAM, 3, nfs3.IPPROTO_TCP, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newV3(t, v3TestFS(), tt.opts)
			got, err := nfs3.Getport(ctx, e.pmap, tt.prog, tt.vers, tt.prot)
			if err != nil {
				t.Fatal(err)
			}
			want := uint16(0)
			if tt.want {
				want = e.srv.Port()
			}
			if got != want {
				t.Errorf("port = %d, want %d", got, want)
			}
		})
	}
}

func TestGetportIsTheListenerPort(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	_, portText, err := net.SplitHostPort(e.srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	want, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || want == 0 {
		t.Fatalf("Addr() = %q: %v", e.srv.Addr(), err)
	}
	got, err := nfs3.Getport(ctx, e.pmap, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_TCP)
	if err != nil || uint64(got) != want || uint64(e.srv.Port()) != want {
		t.Errorf("GETPORT = %d, %v; Port() = %d; listener port %d", got, err, e.srv.Port(), want)
	}
}

func TestGetportInMemoryMode(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := newV3(t, v3TestFS(), &Options{Memory: true})
		if p := e.srv.Port(); p != memoryPort {
			t.Errorf("Port() = %d, want %d", p, memoryPort)
		}
		got, err := nfs3.Getport(ctx, e.pmap, nfs3.MOUNT_PROGRAM, 3, nfs3.IPPROTO_TCP)
		if err != nil || got != memoryPort {
			t.Errorf("GETPORT = %d, %v, want %d", got, err, memoryPort)
		}
		if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err != nil {
			t.Errorf("GETATTR over a pipe: %v", err)
		}
	})
}

func TestPortmapProcedures(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	var ae *sunrpc.AcceptError
	for _, proc := range []uint32{nfs3.PMAPPROC_SET, nfs3.PMAPPROC_UNSET, nfs3.PMAPPROC_DUMP, nfs3.PMAPPROC_CALLIT} {
		if err := e.pmap.Call(ctx, proc, nil, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.ProcUnavail {
			t.Errorf("procedure %d: %v, want PROC_UNAVAIL", proc, err)
		}
	}
	if err := e.pmap.Call(ctx, nfs3.PMAPPROC_GETPORT, rawArgs{0, 0}, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
		t.Errorf("GETPORT with short arguments: %v", err)
	}
	if err := e.pmap.Call(ctx, nfs3.PMAPPROC_NULL, rawArgs{0, 0, 0, 0}, nil); !errors.As(err, &ae) || ae.Stat != sunrpc.GarbageArgs {
		t.Errorf("NULL with arguments: %v", err)
	}
}

func TestPortmapNotCalled(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), nil)
	if _, ok := e.srv.Stats().Calls["pmap:GETPORT"]; ok {
		t.Error("GETPORT counted before any call")
	}
	if _, err := nfs3.Getport(ctx, e.pmap, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_TCP); err != nil {
		t.Fatal(err)
	}
	if n := e.srv.Stats().Calls["pmap:GETPORT"]; n != 1 {
		t.Errorf("GETPORT calls = %d, want 1", n)
	}
}
