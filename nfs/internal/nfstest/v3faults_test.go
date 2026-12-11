package nfstest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/sunrpc"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
)

func TestVersionDispatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		opts  Options
		prog  uint32
		vers  uint32
		stat  uint32 // accept_stat; 0 means the call works
		low   uint32
		high  uint32
		proc  uint32
		onNFS bool
	}{
		{name: "v4 without V3", opts: Options{}, prog: nfsProgram, vers: 4},
		{name: "v3 without V3", opts: Options{}, prog: nfsProgram, vers: 3, stat: sunrpc.ProgMismatch, low: 4, high: 4},
		{name: "mount without V3", opts: Options{}, prog: mountProgram, vers: 3, stat: sunrpc.ProgUnavail},
		{name: "portmap without V3", opts: Options{}, prog: pmapProgram, vers: 2, stat: sunrpc.ProgUnavail},
		{name: "v3 with V3", opts: Options{V3: true}, prog: nfsProgram, vers: 3},
		{name: "v4 with V3", opts: Options{V3: true}, prog: nfsProgram, vers: 4},
		{name: "v2 with V3", opts: Options{V3: true}, prog: nfsProgram, vers: 2, stat: sunrpc.ProgMismatch, low: 3, high: 4},
		{name: "v5 with V3", opts: Options{V3: true}, prog: nfsProgram, vers: 5, stat: sunrpc.ProgMismatch, low: 3, high: 4},
		{name: "v3 with NoV4", opts: Options{NoV4: true}, prog: nfsProgram, vers: 3},
		{name: "v4 with NoV4", opts: Options{NoV4: true}, prog: nfsProgram, vers: 4, stat: sunrpc.ProgMismatch, low: 3, high: 3},
		{name: "mount v3", opts: Options{V3: true}, prog: mountProgram, vers: 3},
		{name: "mount v1", opts: Options{V3: true}, prog: mountProgram, vers: 1, stat: sunrpc.ProgMismatch, low: 3, high: 3},
		{name: "mount v4", opts: Options{V3: true}, prog: mountProgram, vers: 4, stat: sunrpc.ProgMismatch, low: 3, high: 3},
		{name: "portmap v2", opts: Options{V3: true}, prog: pmapProgram, vers: 2},
		{name: "portmap v3", opts: Options{V3: true}, prog: pmapProgram, vers: 3, stat: sunrpc.ProgMismatch, low: 2, high: 2},
		{name: "unknown program", opts: Options{V3: true}, prog: 100021, vers: 4, stat: sunrpc.ProgUnavail},
		{name: "unknown program with NoV4", opts: Options{NoV4: true}, prog: 100024, vers: 1, stat: sunrpc.ProgUnavail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := NewServer(t, testFS(), &tt.opts)
			c := dialProgram(t, srv, tt.prog, tt.vers)
			err := c.Call(ctx, 0, nil, nil)
			if tt.stat == 0 {
				if err != nil {
					t.Fatalf("NULL: %v", err)
				}
				return
			}
			var ae *sunrpc.AcceptError
			if !errors.As(err, &ae) || ae.Stat != tt.stat || ae.Low != tt.low || ae.High != tt.high {
				t.Errorf("err = %v, want accept_stat %d with range %d to %d", err, tt.stat, tt.low, tt.high)
			}
		})
	}
}

func TestNoV4StillServesV3(t *testing.T) {
	t.Parallel()
	e := newV3(t, v3TestFS(), &Options{NoV4: true})
	if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err != nil {
		t.Fatal(err)
	}
	c4 := dialProgram(t, e.srv, nfsProgram, nfsVersion)
	err := c4.Call(ctx, procCompound, &nfs4.COMPOUND4args{}, &nfs4.COMPOUND4res{})
	var ae *sunrpc.AcceptError
	if !errors.As(err, &ae) || ae.Stat != sunrpc.ProgMismatch || ae.Low != 3 || ae.High != 3 {
		t.Errorf("v4 COMPOUND: %v, want PROG_MISMATCH 3 to 3", err)
	}
	if st := e.srv.Stats(); st.Compounds != 0 {
		t.Errorf("Compounds = %d, want 0", st.Compounds)
	}
}

func TestFailProc(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	h := e.walk("hello.txt")
	tests := []struct {
		proc string
		call func() error
	}{
		{"v3:GETATTR", func() error { _, err := nfs3.Getattr(ctx, e.nfs, h); return err }},
		{"v3:LOOKUP", func() error { _, err := nfs3.Lookup(ctx, e.nfs, e.root, "hello.txt"); return err }},
		{"v3:ACCESS", func() error { _, err := nfs3.Access(ctx, e.nfs, h, 1); return err }},
		{"v3:READLINK", func() error { _, err := nfs3.Readlink(ctx, e.nfs, e.walk("link")); return err }},
		{"v3:READ", func() error { _, err := nfs3.Read(ctx, e.nfs, h, 0, 10); return err }},
		{"v3:READDIR", func() error { _, err := nfs3.Readdir(ctx, e.nfs, e.root, 0, [8]byte{}, 4096); return err }},
		{"v3:READDIRPLUS", func() error { _, err := nfs3.Readdirplus(ctx, e.nfs, e.root, 0, [8]byte{}, 4096, 8192); return err }},
		{"v3:FSSTAT", func() error { _, err := nfs3.Fsstat(ctx, e.nfs, h); return err }},
		{"v3:FSINFO", func() error { _, err := nfs3.Fsinfo(ctx, e.nfs, h); return err }},
		{"v3:PATHCONF", func() error { _, err := nfs3.Pathconf(ctx, e.nfs, h); return err }},
	}
	for _, tt := range tests {
		f.FailProc(tt.proc, nfs3.NFS3ERR_IO, 2)
		for i := range 2 {
			wantStatus(t, tt.call(), nfs3.NFS3ERR_IO)
			if t.Failed() {
				t.Fatalf("%s call %d", tt.proc, i)
			}
		}
		if err := tt.call(); err != nil {
			t.Errorf("%s after the fault ran out: %v", tt.proc, err)
		}
	}
}

func TestFailProcOnlyHitsItsProcedure(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.FailProc("v3:READ", nfs3.NFS3ERR_IO, 5)
	if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err != nil {
		t.Errorf("GETATTR: %v", err)
	}
	f.FailProc("v3:READ", nfs3.NFS3ERR_IO, 0) // cleared
	if _, err := nfs3.Read(ctx, e.nfs, e.walk("hello.txt"), 0, 5); err != nil {
		t.Errorf("READ after clearing: %v", err)
	}
	f.FailProc("v3:NULL", nfs3.NFS3ERR_IO, 1)
	if err := nfs3.Null(ctx, e.nfs); err != nil {
		t.Errorf("NULL has no failure result: %v", err)
	}
}

func TestFailProcOnWriteProcedure(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.JukeboxProc("v3:WRITE", 1)
	var res rawResult
	if err := e.nfs.Call(ctx, nfs3.NFSPROC3_WRITE, rawArgs{}, &res); err != nil {
		t.Fatal(err)
	}
	if w := u32s(res); len(w) != 3 || w[0] != uint32(nfs3.NFS3ERR_JUKEBOX) {
		t.Errorf("result = %v, want JUKEBOX and an empty wcc_data", w)
	}
}

func TestJukeboxProc(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.JukeboxProc("v3:READ", 2)
	h := e.walk("hello.txt")
	for range 2 {
		_, err := nfs3.Read(ctx, e.nfs, h, 0, 5)
		var ne *nfs3.Error
		if !errors.As(err, &ne) || ne.Status != nfs3.NFS3ERR_JUKEBOX || !ne.Retryable() {
			t.Fatalf("READ = %v, want a retryable JUKEBOX", err)
		}
	}
	if r, err := nfs3.Read(ctx, e.nfs, h, 0, 5); err != nil || string(r.Data) != "hello" {
		t.Errorf("READ after the faults = %v, %v", r, err)
	}
	if n := e.srv.Stats().Calls["v3:READ"]; n != 3 {
		t.Errorf("READ calls = %d, want 3", n)
	}
}

func TestFailMount(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.FailMount(nfs3.MNT3ERR_ACCES, 1)
	_, err := nfs3.Mnt(ctx, e.mount, "/export")
	var me *nfs3.MountError
	if !errors.As(err, &me) || me.Status != nfs3.MNT3ERR_ACCES {
		t.Errorf("MNT = %v, want MNT3ERR_ACCES", err)
	}
	if _, err := nfs3.Mnt(ctx, e.mount, "/export"); err != nil {
		t.Errorf("MNT after the fault: %v", err)
	}
}

func TestDropProc(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		proc   string
		client func(e *v3env) *sunrpc.Client
		call   func(e *v3env) error
	}{
		{"read", "v3:READ", func(e *v3env) *sunrpc.Client { return e.nfs }, func(e *v3env) error { _, err := nfs3.Read(ctx, e.nfs, e.root, 0, 1); return err }},
		{"readdirplus", "v3:READDIRPLUS", func(e *v3env) *sunrpc.Client { return e.nfs }, func(e *v3env) error {
			_, err := nfs3.Readdirplus(ctx, e.nfs, e.root, 0, [8]byte{}, 1024, 4096)
			return err
		}},
		{"getport", "pmap:GETPORT", func(e *v3env) *sunrpc.Client { return e.pmap }, func(e *v3env) error {
			_, err := nfs3.Getport(ctx, e.pmap, nfs3.NFS_PROGRAM, 3, nfs3.IPPROTO_TCP)
			return err
		}},
		{"mnt", "mount:MNT", func(e *v3env) *sunrpc.Client { return e.mount }, func(e *v3env) error { _, err := nfs3.Mnt(ctx, e.mount, "/export"); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := new(Faults)
			e := newV3(t, v3TestFS(), &Options{Faults: f})
			f.DropProc(tt.proc, 1)
			if err := tt.call(e); err == nil {
				t.Fatal("call succeeded, want a dropped connection")
			}
			waitDone(t, tt.client(e))
		})
	}
}

func TestDropProcClosesOnlyThatConnection(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.DropProc("v3:GETATTR", 1)
	if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err == nil {
		t.Fatal("GETATTR succeeded, want a dropped connection")
	}
	waitDone(t, e.nfs)
	if err := nfs3.PortmapNull(ctx, e.pmap); err != nil {
		t.Errorf("the portmapper connection died too: %v", err)
	}
	c := dialProgram(t, e.srv, nfs3.NFS_PROGRAM, nfs3.NFS_V3)
	if _, err := nfs3.Getattr(ctx, c, e.root); err != nil {
		t.Errorf("a new connection after the fault: %v", err)
	}
}

func TestStallProc(t *testing.T) {
	t.Parallel()
	f := new(Faults)
	e := newV3(t, v3TestFS(), &Options{Faults: f})
	f.StallProc("v3:GETATTR", 1)
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_, err := nfs3.Getattr(cctx, e.nfs, e.root)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("GETATTR = %v, want a deadline error", err)
	}
	// The stalled connection serves nothing more; a new one is fine.
	c := dialProgram(t, e.srv, nfs3.NFS_PROGRAM, nfs3.NFS_V3)
	if _, err := nfs3.Getattr(ctx, c, e.root); err != nil {
		t.Errorf("GETATTR on a new connection: %v", err)
	}
	if n := e.srv.Stats().Calls["v3:GETATTR"]; n != 2 {
		t.Errorf("GETATTR calls = %d, want 2", n)
	}
}

func TestConnectionFaultsApplyToV3(t *testing.T) {
	t.Parallel()
	t.Run("DropAfter", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		e := newV3(t, v3TestFS(), &Options{Faults: f})
		f.DropAfter(1)
		if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err != nil {
			t.Fatalf("the nth reply must arrive: %v", err)
		}
		waitDone(t, e.nfs)
	})
	t.Run("WrongXID", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		e := newV3(t, v3TestFS(), &Options{Faults: f})
		f.WrongXID(1)
		cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if _, err := nfs3.Getattr(cctx, e.nfs, e.root); err == nil {
			t.Fatal("GETATTR with the wrong XID succeeded")
		}
	})
	t.Run("TruncateReplies", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		e := newV3(t, v3TestFS(), &Options{Faults: f})
		f.TruncateReplies(1)
		if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err == nil {
			t.Fatal("GETATTR with a truncated reply succeeded")
		}
		waitDone(t, e.nfs)
	})
	t.Run("DelayReplies", func(t *testing.T) {
		t.Parallel()
		f := new(Faults)
		e := newV3(t, v3TestFS(), &Options{Faults: f})
		f.DelayReplies(50 * time.Millisecond)
		start := time.Now()
		if _, err := nfs3.Getattr(ctx, e.nfs, e.root); err != nil {
			t.Fatal(err)
		}
		if d := time.Since(start); d < 50*time.Millisecond {
			t.Errorf("reply after %v, want at least 50ms", d)
		}
	})
}
