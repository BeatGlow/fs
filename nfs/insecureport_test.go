package nfs

import (
	"context"
	"errors"
	gofs "io/fs"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/nfs3"
	"github.com/BeatGlow/fs/nfs/internal/nfs4"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

func TestErrInsecurePortIsPermission(t *testing.T) {
	t.Parallel()
	if !errors.Is(ErrInsecurePort, gofs.ErrPermission) {
		t.Error("errors.Is(ErrInsecurePort, fs.ErrPermission) = false")
	}
	if got := fs.Classify(ErrInsecurePort); got != fs.ClassPermission {
		t.Errorf("Classify(ErrInsecurePort) = %v, want %v", got, fs.ClassPermission)
	}
}

// TestEntryRefusedDecision tests the decision with a fake backend, so it does
// not need to bind a privileged source port: the option only changes which
// dialer a real backend would use.
func TestEntryRefusedDecision(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     proto.StatusError
		privileged bool
		want       bool
	}{
		{"v4 PERM at entry", proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: proto.StatusPerm, Entry: true}, false, true},
		{"v4 PERM at entry, port on", proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: proto.StatusPerm, Entry: true}, true, false},
		{"v3 MNT ACCES at entry", proto.StatusError{Version: "3", Op: "MNT", Status: proto.StatusAccess, Entry: true}, false, true},
		{"v3 MNT ACCES at entry, port on", proto.StatusError{Version: "3", Op: "MNT", Status: proto.StatusAccess, Entry: true}, true, false},
		{"v3 PERM at entry", proto.StatusError{Version: "3", Op: "FSINFO", Status: proto.StatusPerm, Entry: true}, false, true},
		{"PERM not at entry", proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: proto.StatusPerm}, false, false},
		{"NOENT at entry", proto.StatusError{Version: "4.0", Op: "LOOKUP", Status: proto.StatusNoEnt, Entry: true}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dial := func(context.Context, proto.Config, string) (proto.Backend, error) {
				se := tt.status
				return nil, &se
			}
			_, err := dialOptions(t.Context(), "h", "/export", &Options{Versions: []string{"4.0"}, PrivilegedPort: tt.privileged, dialBackend: dial})
			if err == nil {
				t.Fatal("Dial succeeded")
			}
			if got := errors.Is(err, ErrInsecurePort); got != tt.want {
				t.Errorf("errors.Is(err, ErrInsecurePort) = %v, want %v (err: %v)", got, tt.want, err)
			}
			if tt.status.Is(gofs.ErrPermission) && !errors.Is(err, gofs.ErrPermission) {
				t.Errorf("err = %v does not match fs.ErrPermission", err)
			}
			var se *proto.StatusError
			if !errors.As(err, &se) || se.Status != tt.status.Status {
				t.Errorf("err = %v lost its status error", err)
			}
			if tt.want && !strings.Contains(err.Error(), "NFS") && !strings.Contains(err.Error(), "nfs") {
				t.Errorf("err text %q lost the original", err)
			}
		})
	}
}

// TestEntryRefusalFake injects refusals into the nfstest server and checks
// the error [Dial] returns, and the one for a permission error deeper in the
// tree.
func TestEntryRefusalFake(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"sub/inner.txt": {Data: []byte("inner")}}
	tests := []struct {
		name     string
		versions []string
		srv      nfstest.Options
		inject   func(f *nfstest.Faults)
		want     bool // the dial error wraps ErrInsecurePort
	}{
		{"v4.0 PERM on LOOKUP into the export", []string{"4.0"}, nfstest.Options{}, func(f *nfstest.Faults) { f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_PERM, 1) }, true},
		{"v4.2 PERM on LOOKUP into the export", []string{"4.2"}, nfstest.Options{}, func(f *nfstest.Faults) { f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_PERM, 1) }, true},
		{"v4 ACCESS on LOOKUP into the export", []string{"4.1"}, nfstest.Options{}, func(f *nfstest.Faults) { f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_ACCESS, 1) }, false},
		{"v4 NOENT on LOOKUP into the export", []string{"4.1"}, nfstest.Options{}, func(f *nfstest.Faults) { f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_NOENT, 1) }, false},
		{"v3 MNT3ERR_ACCES", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailMount(nfs3.MNT3ERR_ACCES, 1) }, true},
		{"v3 MNT3ERR_PERM", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailMount(nfs3.MNT3ERR_PERM, 1) }, true},
		{"v3 MNT3ERR_NOENT", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailMount(nfs3.MNT3ERR_NOENT, 1) }, false},
		{"v3 NFS3ERR_PERM on FSINFO of the root", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailProc("v3:FSINFO", nfs3.NFS3ERR_PERM, 1) }, true},
		{"v3 NFS3ERR_PERM on GETATTR of the root", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailProc("v3:GETATTR", nfs3.NFS3ERR_PERM, 1) }, true},
		{"v3 NFS3ERR_ACCES on the root", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailProc("v3:FSINFO", nfs3.NFS3ERR_ACCES, 1) }, false},
	}
	for _, tt := range tests {
		for _, privileged := range []bool{false, true} {
			name := tt.name + ", privilegedport off"
			if privileged {
				name = tt.name + ", privilegedport on"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := new(nfstest.Faults)
				so := tt.srv // a copy: the subtests run in parallel
				so.Faults = f
				srv := nfstest.NewServer(t, tree, &so)
				tt.inject(f)
				o := Options{Versions: tt.versions, PrivilegedPort: privileged, portmapAddr: srv.Addr()}
				fsys, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
				if err == nil {
					_ = fsys.Close()
					t.Fatal("Dial succeeded")
				}
				if privileged && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
					t.Skipf("cannot bind a privileged source port here: %v", err)
				}
				if got, want := errors.Is(err, ErrInsecurePort), tt.want && !privileged; got != want {
					t.Errorf("errors.Is(err, ErrInsecurePort) = %v, want %v (err: %v)", got, want, err)
				}
				isPerm := errors.Is(err, gofs.ErrPermission)
				if wantPerm := !strings.Contains(tt.name, "NOENT"); isPerm != wantPerm {
					t.Errorf("errors.Is(err, fs.ErrPermission) = %v, want %v (err: %v)", isPerm, wantPerm, err)
				}
				if isPerm {
					if got := fs.Classify(err); got != fs.ClassPermission {
						t.Errorf("Classify(err) = %v, want %v", got, fs.ClassPermission)
					}
					var se *proto.StatusError
					if !errors.As(err, &se) {
						t.Errorf("err = %v lost its status error", err)
					}
				}
			})
		}
	}
}

// TestPermissionDeeperIsNotInsecurePort makes the server refuse a LOOKUP after
// the export was entered.
func TestPermissionDeeperIsNotInsecurePort(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"sub/inner.txt": {Data: []byte("inner")}}
	tests := []struct {
		name     string
		versions []string
		srv      nfstest.Options
		inject   func(f *nfstest.Faults)
	}{
		{"v4 PERM", []string{"4.2"}, nfstest.Options{}, func(f *nfstest.Faults) { f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_PERM, 1) }},
		{"v4 ACCESS", []string{"4.2"}, nfstest.Options{}, func(f *nfstest.Faults) { f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_ACCESS, 1) }},
		{"v3 PERM", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailProc("v3:LOOKUP", nfs3.NFS3ERR_PERM, 1) }},
		{"v3 ACCES", []string{"3"}, nfstest.Options{V3: true}, func(f *nfstest.Faults) { f.FailProc("v3:LOOKUP", nfs3.NFS3ERR_ACCES, 1) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := new(nfstest.Faults)
			tt.srv.Faults = f
			srv := nfstest.NewServer(t, tree, &tt.srv)
			o := Options{Versions: tt.versions, portmapAddr: srv.Addr()}
			fsys, err := dialOptions(t.Context(), srv.Addr(), "/export", &o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = fsys.Close() })
			tt.inject(f)
			_, err = fsys.Stat("sub/inner.txt")
			if err == nil {
				t.Fatal("Stat succeeded")
			}
			if errors.Is(err, ErrInsecurePort) {
				t.Errorf("err = %v matches ErrInsecurePort", err)
			}
			if !errors.Is(err, gofs.ErrPermission) {
				t.Errorf("err = %v does not match fs.ErrPermission", err)
			}
			if got := fs.Classify(err); got != fs.ClassPermission {
				t.Errorf("Classify(err) = %v, want %v", got, fs.ClassPermission)
			}
		})
	}
}

// pseudoTree has an export one level below the pseudo-root; the nfstest
// server gives the pseudo-root and the export different fsids.
func pseudoTree() fstest.MapFS {
	return fstest.MapFS{
		"hello.txt":     {Data: []byte("hello")},
		"sub/inner.txt": {Data: []byte("inner")},
	}
}

// TestCrossIntoExportFromPseudoRoot opens the pseudo-root and refuses the
// first LOOKUP into the export, then a LOOKUP one level deeper.
func TestCrossIntoExportFromPseudoRoot(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		call       func(fsys *FS) error
		view       bool // call on a view of the export, so its first LOOKUP is inside it
		privileged bool // Options.PrivilegedPort
		want       bool // the error wraps ErrInsecurePort
	}{
		{"stat across the crossing", func(fsys *FS) error { _, err := fsys.Stat("export/hello.txt"); return err }, false, false, true},
		{"open across the crossing", func(fsys *FS) error { _, err := fsys.Open("export/hello.txt"); return err }, false, false, true},
		{"readfile across the crossing", func(fsys *FS) error { _, err := fsys.ReadFile("export/hello.txt"); return err }, false, false, true},
		{"readdir across the crossing", func(fsys *FS) error { _, err := fsys.ReadDir("export/sub"); return err }, false, false, true},
		{"stat of the export itself", func(fsys *FS) error { _, err := fsys.Stat("export"); return err }, false, false, true},
		{"one level deeper", func(fsys *FS) error { _, err := fsys.Stat("sub/inner.txt"); return err }, true, false, false},
		{"port on", func(fsys *FS) error { _, err := fsys.Stat("export/hello.txt"); return err }, false, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := new(nfstest.Faults)
			srv := nfstest.NewServer(t, pseudoTree(), &nfstest.Options{Faults: f})
			o := Options{Versions: []string{"4.2"}, PrivilegedPort: tt.privileged, MaxInFlight: 1}
			fsys, err := dialOptions(t.Context(), srv.Addr(), "/", &o)
			if err != nil {
				if tt.privileged && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
					t.Skipf("cannot bind a privileged source port here: %v", err)
				}
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = fsys.Close() })
			if _, err := fsys.ReadDir("."); err != nil {
				t.Fatalf("listing the pseudo-root: %v", err)
			}
			if tt.view {
				v, err := fsys.Sub("export")
				if err != nil {
					t.Fatal(err)
				}
				fsys = v.(*FS)
			}
			f.FailOp(nfs4.OP_LOOKUP, nfs4.NFS4ERR_PERM, 1)
			err = tt.call(fsys)
			if err == nil {
				t.Fatal("call succeeded")
			}
			var pe *gofs.PathError
			if !errors.As(err, &pe) {
				t.Errorf("err = %v (%T), want a *fs.PathError", err, err)
			}
			if got := errors.Is(err, ErrInsecurePort); got != tt.want {
				t.Errorf("errors.Is(err, ErrInsecurePort) = %v, want %v (err: %v)", got, tt.want, err)
			}
			var ne *Error
			if !errors.Is(err, gofs.ErrPermission) || !errors.As(err, &ne) || ne.Status != proto.StatusPerm {
				t.Errorf("err = %v lost fs.ErrPermission or the *Error with status %d", err, proto.StatusPerm)
			}
			if got := fs.Classify(err); got != fs.ClassPermission {
				t.Errorf("Classify(err) = %v, want %v", got, fs.ClassPermission)
			}
		})
	}
}

// TestCrossIntoExportOtherOps refuses an operation other than the LOOKUP that
// enters the export: the GETATTR in the same compound, and the READDIR of the
// export root after a successful LOOKUP. A READDIR of a directory inside the
// export is not the step in.
func TestCrossIntoExportOtherOps(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		op   nfs4.NfsOpnum4
		call func(fsys *FS) error
		want bool
	}{
		{"GETATTR of the entered export", nfs4.OP_GETATTR, func(fsys *FS) error { _, err := fsys.Stat("export"); return err }, true},
		{"READDIR of the export root", nfs4.OP_READDIR, func(fsys *FS) error { _, err := fsys.ReadDir("export"); return err }, true},
		{"READDIR inside the export", nfs4.OP_READDIR, func(fsys *FS) error { _, err := fsys.ReadDir("export/sub"); return err }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := new(nfstest.Faults)
			srv := nfstest.NewServer(t, pseudoTree(), &nfstest.Options{Faults: f})
			fsys, err := dialOptions(t.Context(), srv.Addr(), "/", &Options{Versions: []string{"4.2"}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = fsys.Close() })
			f.FailOp(tt.op, nfs4.NFS4ERR_PERM, 1)
			err = tt.call(fsys)
			if err == nil {
				t.Fatal("call succeeded")
			}
			if got := errors.Is(err, ErrInsecurePort); got != tt.want {
				t.Errorf("errors.Is(err, ErrInsecurePort) = %v, want %v (err: %v)", got, tt.want, err)
			}
			if !errors.Is(err, gofs.ErrPermission) {
				t.Errorf("err = %v does not match fs.ErrPermission", err)
			}
		})
	}
}
