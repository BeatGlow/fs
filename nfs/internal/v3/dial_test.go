package v3

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// sampleTree is the tree most tests list and read.
type sampleTree struct {
	file, dir, inner, link, big *node
}

func (fk *fakeServer) sample() sampleTree {
	var s sampleTree
	s.file = fk.add(fk.root, "a.txt", nfs3.NF3REG, 0o644, []byte("hello world"))
	s.dir = fk.add(fk.root, "dir", nfs3.NF3DIR, 0o755, nil)
	s.inner = fk.add(s.dir, "inner.txt", nfs3.NF3REG, 0o600, []byte("inner"))
	s.link = fk.add(fk.root, "link", nfs3.NF3LNK, 0o777, nil)
	s.link.link = "a.txt"
	big := make([]byte, 100)
	for i := range big {
		big[i] = byte(i)
	}
	s.big = fk.add(fk.root, "big", nfs3.NF3REG, 0o644, big)
	return s
}

// dialClient dials fk with the config of fk.cfg after applying mut, and
// closes the client when the test ends.
func dialClient(t *testing.T, fk *fakeServer, mut ...func(*proto.Config)) *Client {
	t.Helper()
	cfg := fk.cfg()
	for _, m := range mut {
		if m != nil {
			m(&cfg)
		}
	}
	b, err := Dial(t.Context(), cfg, "3")
	if err != nil {
		t.Fatalf("Dial() = %v", err)
	}
	c, ok := b.(*Client)
	if !ok {
		t.Fatalf("Dial() returned %T, want *Client", b)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func TestDialDiscovery(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		mut  func(*proto.Config)
		want []string
	}{
		{
			name: "portmapper at PortmapAddr",
			want: []string{testPortmap, testMountAdr, testAddr},
		},
		{
			name: "portmapper on port 111 of the host",
			mut:  func(c *proto.Config) { c.PortmapAddr = "" },
			want: []string{"nfs.test:111", testMountAdr, testAddr},
		},
		{
			name: "MountPort skips the portmapper",
			mut:  func(c *proto.Config) { c.MountPort = 5555 },
			want: []string{"nfs.test:5555", testAddr},
		},
		{
			name: "IPv6 host",
			mut: func(c *proto.Config) {
				c.Addr = "[fe80::1]:2049"
				c.PortmapAddr = ""
			},
			want: []string{"[fe80::1]:111", "[fe80::1]:20048", "[fe80::1]:2049"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.sample()
			c := dialClient(t, fk, tc.mut)
			if got := fk.dialedAddrs(); !slices.Equal(got, tc.want) {
				t.Errorf("dialed %q, want %q", got, tc.want)
			}
			if got := c.Version(); got != "3" {
				t.Errorf("Version() = %q, want 3", got)
			}
			root, err := c.Root(t.Context())
			if err != nil {
				t.Fatalf("Root() = %v", err)
			}
			if root.Attr.Type != proto.TypeDir || string(root.Handle) != string(fk.mountFH) {
				t.Errorf("Root() = %+v, want the directory with handle %q", root, fk.mountFH)
			}
		})
	}
}

func TestDialCredentials(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		anonymous bool
		flavors   []int32
		wantNFS   uint32
	}{
		{name: "AUTH_SYS", flavors: []int32{flavorSys}, wantNFS: sunrpc.FlavorSys},
		{name: "AUTH_NONE when anonymous", anonymous: true, flavors: []int32{flavorNone}, wantNFS: sunrpc.FlavorNone},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.flavors = tc.flavors
			dialClient(t, fk, func(c *proto.Config) { c.Anonymous = tc.anonymous })
			if got, _ := fk.flavorOf(nfs3.PMAP_PROG, nfs3.PMAPPROC_GETPORT); got != sunrpc.FlavorNone {
				t.Errorf("GETPORT flavor = %d, want AUTH_NONE", got)
			}
			for _, call := range []struct {
				name       string
				prog, proc uint32
			}{
				{"MNT", nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT},
				{"FSINFO", nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO},
			} {
				if got, _ := fk.flavorOf(call.prog, call.proc); got != tc.wantNFS {
					t.Errorf("%s flavor = %d, want %d", call.name, got, tc.wantNFS)
				}
			}
		})
	}
}

func TestDialFlavors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		flavors   []int32
		anonymous bool
		wantErr   bool
	}{
		{name: "AUTH_SYS", flavors: []int32{1}},
		{name: "AUTH_SYS among others", flavors: []int32{390003, 1, 6}},
		{name: "empty list means AUTH_SYS", flavors: nil},
		{name: "AUTH_NONE only", flavors: []int32{0}, wantErr: true},
		{name: "AUTH_NONE for anonymous", flavors: []int32{0, 1}, anonymous: true},
		{name: "AUTH_SYS only for anonymous", flavors: []int32{1}, anonymous: true, wantErr: true},
		{name: "empty list for anonymous", flavors: nil, anonymous: true, wantErr: true},
		{name: "Kerberos only", flavors: []int32{390003, 390004, 390005, 6, 2, 3, 99}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.flavors = tc.flavors
			cfg := fk.cfg()
			cfg.Anonymous = tc.anonymous
			b, err := Dial(t.Context(), cfg, "3")
			if err == nil {
				_ = b.Close(t.Context())
			}
			if tc.wantErr != (err != nil) {
				t.Fatalf("Dial() = %v, want error: %v", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, ErrUnsupportedAuth) {
				t.Errorf("Dial() = %v, want %v", err, ErrUnsupportedAuth)
			}
		})
	}
}

func TestDialFlavorNames(t *testing.T) {
	t.Parallel()
	err := checkFlavors([]int32{390003, 390004, 390005, 6, 2, 3, 99}, false)
	for _, name := range []string{"krb5", "krb5i", "krb5p", "RPCSEC_GSS", "AUTH_SHORT", "AUTH_DH", "flavor 99", "AUTH_SYS"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("checkFlavors error = %v, want it to name %s", err, name)
		}
	}
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	mntFail := func(fk *fakeServer, st nfs3.Mountstat3) {
		fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func([]byte) reply {
			return ok(fk.t, &nfs3.Mountres3{FhsStatus: st})
		})
	}
	tests := []struct {
		name     string
		prepare  func(fk *fakeServer, cfg *proto.Config)
		wantIs   []error
		wantNot  []error
		wantUmnt int
		status   uint32
	}{
		{
			name:    "MOUNT not registered",
			prepare: func(fk *fakeServer, _ *proto.Config) { fk.mountPort = 0 },
			wantIs:  []error{proto.ErrVersionUnsupported},
		},
		{
			name:    "portmapper refuses the connection",
			prepare: func(fk *fakeServer, _ *proto.Config) { fk.refuse[testPortmap] = true },
			wantIs:  []error{errRefused},
			wantNot: []error{proto.ErrVersionUnsupported},
		},
		{
			name: "portmapper does not know GETPORT",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.set(nfs3.PMAP_PROG, nfs3.PMAPPROC_GETPORT, func([]byte) reply { return reply{accept: acceptProcUnavail} })
			},
			wantNot: []error{proto.ErrVersionUnsupported},
		},
		{
			name:    "MOUNT refuses the connection",
			prepare: func(fk *fakeServer, _ *proto.Config) { fk.refuse[testMountAdr] = true },
			wantIs:  []error{errRefused},
			wantNot: []error{proto.ErrVersionUnsupported},
		},
		{
			name: "MOUNT version mismatch",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_MNT, func([]byte) reply { return reply{accept: acceptProgMismatch} })
			},
			wantIs: []error{proto.ErrVersionUnsupported},
		},
		{
			name:    "export does not exist",
			prepare: func(_ *fakeServer, cfg *proto.Config) { cfg.Export = "/other" },
			wantIs:  []error{fs.ErrNotExist},
			status:  proto.StatusNoEnt,
		},
		{
			name:    "export refused",
			prepare: func(fk *fakeServer, _ *proto.Config) { mntFail(fk, nfs3.MNT3ERR_ACCES) },
			wantIs:  []error{fs.ErrPermission},
			status:  proto.StatusAccess,
		},
		{
			name:    "export not a directory",
			prepare: func(fk *fakeServer, _ *proto.Config) { mntFail(fk, nfs3.MNT3ERR_NOTDIR) },
			status:  proto.StatusNotDir,
		},
		{
			name:    "server fault",
			prepare: func(fk *fakeServer, _ *proto.Config) { mntFail(fk, nfs3.MNT3ERR_SERVERFAULT) },
			status:  10006,
		},
		{
			name: "NFS version mismatch",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO, func([]byte) reply { return reply{accept: acceptProgMismatch} })
			},
			wantIs:   []error{proto.ErrVersionUnsupported},
			wantUmnt: 1,
		},
		{
			name: "NFS program unavailable",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO, func([]byte) reply { return reply{accept: acceptProgUnavail} })
			},
			wantIs:   []error{proto.ErrVersionUnsupported},
			wantUmnt: 1,
		},
		{
			name:     "NFS refuses the connection",
			prepare:  func(fk *fakeServer, _ *proto.Config) { fk.refuse[testAddr] = true },
			wantIs:   []error{errRefused},
			wantNot:  []error{proto.ErrVersionUnsupported},
			wantUmnt: 1,
		},
		{
			name: "FSINFO refused",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_FSINFO, func([]byte) reply {
					return fail(fk.t, nfs3.NFSPROC3_FSINFO, nfs3.NFS3ERR_ACCES)
				})
			},
			wantIs:   []error{fs.ErrPermission},
			wantUmnt: 1,
			status:   proto.StatusAccess,
		},
		{
			name: "root GETATTR refused",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply {
					return fail(fk.t, nfs3.NFSPROC3_GETATTR, nfs3.NFS3ERR_STALE)
				})
			},
			wantIs:   []error{fs.ErrNotExist},
			wantUmnt: 1,
		},
		{
			name: "export is a file",
			prepare: func(fk *fakeServer, _ *proto.Config) {
				fk.mountFH = fk.sample().file.fh
			},
			wantUmnt: 1,
			status:   proto.StatusNotDir,
		},
		{
			name:    "export is not absolute",
			prepare: func(_ *fakeServer, cfg *proto.Config) { cfg.Export = "export" },
		},
		{
			name:    "address without a port",
			prepare: func(_ *fakeServer, cfg *proto.Config) { cfg.Addr = "nfs.test"; cfg.PortmapAddr = "" },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			cfg := fk.cfg()
			tc.prepare(fk, &cfg)
			b, err := Dial(t.Context(), cfg, "3")
			if err == nil {
				_ = b.Close(t.Context())
				t.Fatal("Dial() succeeded, want an error")
			}
			for _, want := range tc.wantIs {
				if !errors.Is(err, want) {
					t.Errorf("Dial() = %v, want it to wrap %v", err, want)
				}
			}
			for _, not := range tc.wantNot {
				if errors.Is(err, not) {
					t.Errorf("Dial() = %v, must not wrap %v", err, not)
				}
			}
			if tc.status != 0 {
				var se *proto.StatusError
				if !errors.As(err, &se) || se.Status != tc.status || se.Version != "3" {
					t.Errorf("Dial() = %v, want a version 3 status error %d", err, tc.status)
				}
			}
			if got := fk.count(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_UMNT); got != tc.wantUmnt {
				t.Errorf("UMNT calls = %d, want %d", got, tc.wantUmnt)
			}
		})
	}
}

func TestDialBadArguments(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	if _, err := Dial(t.Context(), fk.cfg(), "4.0"); err == nil {
		t.Error(`Dial(version "4.0") succeeded, want an error`)
	}
	var nilCtx context.Context
	c, err := Dial(nilCtx, fk.cfg(), "3")
	if err != nil {
		t.Fatalf("Dial(nil ctx) = %v", err)
	}
	_ = c.Close(nilCtx)
}

func TestDialCancelled(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Dial(ctx, fk.cfg(), "3"); !errors.Is(err, context.Canceled) {
		t.Errorf("Dial(cancelled ctx) = %v, want %v", err, context.Canceled)
	}
}

func TestMaxRead(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		rtmax, rtpref uint32
		limit, record uint32
		want          uint32
	}{
		{name: "rtmax", rtmax: 1 << 20, rtpref: 32 << 10, want: 1 << 20},
		{name: "rtmax below rtpref", rtmax: 8192, rtpref: 32 << 10, want: 8192},
		{name: "rtpref when no rtmax", rtpref: 32 << 10, want: 32 << 10},
		{name: "default when neither", want: 64 << 10},
		{name: "configured limit", rtmax: 1 << 20, limit: 4096, want: 4096},
		{name: "limit above rtmax", rtmax: 8192, limit: 1 << 20, want: 8192},
		{name: "record size", rtmax: 1 << 20, record: 16384, want: 16384 - headroom},
		{name: "small record", rtmax: 1 << 20, record: 8192, want: headroom},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fk := newFake(t)
			fk.rtmax, fk.rtpref = tc.rtmax, tc.rtpref
			c := dialClient(t, fk, func(cfg *proto.Config) {
				cfg.MaxReadSize = tc.limit
				cfg.MaxRecordSize = tc.record
			})
			if got := c.MaxRead(); got != tc.want {
				t.Errorf("MaxRead() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestCloseSendsUmnt(t *testing.T) {
	t.Parallel()
	fk := newFake(t)
	b, err := Dial(t.Context(), fk.cfg(), "3")
	if err != nil {
		t.Fatalf("Dial() = %v", err)
	}
	for range 2 {
		if err := b.Close(t.Context()); err != nil {
			t.Fatalf("Close() = %v", err)
		}
	}
	fk.mu.Lock()
	got := slices.Clone(fk.unmounted)
	fk.mu.Unlock()
	if !slices.Equal(got, []string{testExport}) {
		t.Errorf("UMNT paths = %q, want one %q", got, testExport)
	}
	if _, err := b.GetAttr(t.Context(), fk.mountFH); !errors.Is(err, sunrpc.ErrClosed) {
		t.Errorf("GetAttr after Close = %v, want %v", err, sunrpc.ErrClosed)
	}
}

func TestCloseUmntIsBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		fk.set(nfs3.MOUNT_PROGRAM, nfs3.MOUNTPROC3_UMNT, func([]byte) reply {
			select {
			case <-release:
			case <-time.After(time.Hour):
			}
			return reply{}
		})
		cfg := fk.cfg()
		cfg.CallTimeout = time.Second
		b, err := Dial(t.Context(), cfg, "3")
		if err != nil {
			t.Fatalf("Dial() = %v", err)
		}
		start := time.Now()
		if err := b.Close(t.Context()); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if got := time.Since(start); got != time.Second {
			t.Errorf("Close() took %v, want the call timeout of 1s", got)
		}
	})
}

func TestCloseCancelsCallsInFlight(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fk := newFake(t)
		fk.sample()
		c := dialClient(t, fk)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		var once sync.Once
		started := make(chan struct{})
		fk.set(nfs3.NFS_PROGRAM, nfs3.NFSPROC3_GETATTR, func([]byte) reply {
			once.Do(func() { close(started) })
			select {
			case <-release:
			case <-time.After(time.Hour):
			}
			return reply{}
		})
		errc := make(chan error, 1)
		go func() {
			_, err := c.GetAttr(t.Context(), fk.mountFH)
			errc <- err
		}()
		<-started
		if err := c.Close(t.Context()); err != nil {
			t.Fatalf("Close() = %v", err)
		}
		if err := <-errc; !errors.Is(err, sunrpc.ErrClosed) {
			t.Errorf("GetAttr in flight during Close = %v, want %v", err, sunrpc.ErrClosed)
		}
	})
}
