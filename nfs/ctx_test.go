package nfs

import (
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
)

func TestContextMethodsRefuseDoneContext(t *testing.T) {
	t.Parallel()
	fsys := mount(t, newFake())
	file, err := fsys.OpenContext(t.Context(), "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close() //nolint:errcheck // test
	dir, err := fsys.OpenContext(t.Context(), "dir")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close() //nolint:errcheck // test
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls := map[string]func() error{
		"OpenContext":     func() error { _, err := fsys.OpenContext(ctx, "hello.txt"); return err },
		"StatContext":     func() error { _, err := fsys.StatContext(ctx, "hello.txt"); return err },
		"StatTyped":       func() error { _, err := fsys.StatTypedContext(ctx, "hello.txt"); return err },
		"ReadFileContext": func() error { _, err := fsys.ReadFileContext(ctx, "hello.txt"); return err },
		"ReadDirContext":  func() error { _, err := fsys.ReadDirContext(ctx, "dir"); return err },
		"ReadContext":     func() error { _, err := file.ReadContext(ctx, make([]byte, 1)); return err },
		"ReadAtContext":   func() error { _, err := file.ReadAtContext(ctx, make([]byte, 1), 0); return err },
		"SeekContext":     func() error { _, err := file.SeekContext(ctx, 0, io.SeekStart); return err },
		"dir ReadDir":     func() error { _, err := dir.ReadDirContext(ctx, 1); return err },
	}
	for name, call := range calls {
		var pe *gofs.PathError
		if err := call(); !errors.Is(err, context.Canceled) || !errors.As(err, &pe) {
			t.Errorf("%s with a done context: error = %v, want PathError wrapping Canceled", name, err)
		}
	}
	if b := make([]byte, 5); true {
		if n, err := file.ReadAtContext(nil, b, 0); err != nil || n != 5 { //nolint:staticcheck // nil is valid
			t.Errorf("ReadAtContext(nil) = %d, %v", n, err)
		}
	}
}

func TestContextCancelsInFlightCall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFake()
		f.readGate = make(chan struct{})
		fsys := mount(t, f)
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() {
			_, err := fsys.ReadFileContext(ctx, "hello.txt")
			errc <- err
		}()
		synctest.Wait()
		cancel()
		close(f.readGate) // the fake only notices the context after the gate opens
		if err := <-errc; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want nil or Canceled", err)
		}
	})
}

func TestWithTimeoutComposes(t *testing.T) {
	t.Parallel()
	// The one-second timeout covers work that must succeed, so it runs on
	// the bubble's clock, which only moves when every goroutine is blocked.
	synctest.Test(t, func(t *testing.T) {
		fsys := fs.WithTimeout(mount(t, newFake()), time.Second)
		if got, err := fs.ReadFile(fsys, "dir/a.txt"); err != nil || string(got) != "a\n" {
			t.Errorf("ReadFile = %q, %v", got, err)
		}
		ti, err := fs.StatTyped(fsys, "hello.txt")
		if err != nil || ti.FSType() != "nfs" {
			t.Errorf("StatTyped = %v, %v", ti, err)
		}
	})
}

func TestIdentityInfo(t *testing.T) {
	t.Parallel()
	f := newFake()
	fsys := mount(t, f)
	fi, err := fsys.Stat("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := fs.FileID(fi); ok && id == "" {
		t.Error("empty identity")
	}
	ii := fi.(fs.IdentityInfo)
	if ii.FileID() != "0" || ii.Version() != "" {
		t.Errorf("FileID = %q, Version = %q", ii.FileID(), ii.Version())
	}
	a := *fi.Sys().(*Attr)
	a.FSID, a.FileID, a.Change = [2]uint64{7, 3}, 9, 9
	withChange := &fileInfo{name: "x", attr: a, otherFS: true}
	if withChange.FileID() != "7.3:9" || withChange.Version() != "9" {
		t.Errorf("FileID = %q, Version = %q", withChange.FileID(), withChange.Version())
	}
}
