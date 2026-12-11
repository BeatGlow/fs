package ftp

import (
	"context"
	"errors"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"
)

func TestMaxOpenFiles(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, testTree(), nil)
		f := memDial(t, srv, dial, "/", WithMaxOpenFiles(2))
		a, err := f.Open("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.Open("music/a.flac")
		if err != nil {
			t.Fatal(err)
		}
		// A directory holds no slot.
		d, err := f.Open("music")
		if err != nil {
			t.Fatalf("directory: %v", err)
		}
		_ = d.Close()

		// A missing file fails before it takes a slot.
		if _, err := f.Open("missing"); !errors.Is(err, gofs.ErrNotExist) {
			t.Fatalf("Open(missing) = %v", err)
		}

		// The third Open waits until its context ends.
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = f.OpenContext(ctx, "empty")
		var pe *gofs.PathError
		if !errors.As(err, &pe) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("third Open = %v, want a *PathError wrapping DeadlineExceeded", err)
		}
		if got := time.Since(start); got != 100*time.Millisecond {
			t.Errorf("third Open returned after %v, want 100ms", got)
		}

		// With a second Close of a file, a slot is freed once only.
		done := make(chan error, 1)
		go func() {
			c, err := f.OpenContext(context.Background(), "empty")
			if err == nil {
				_ = c.Close()
			}
			done <- err
		}()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Open did not wait: %v", err)
		default:
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("Open after a Close: %v", err)
		}
		if err := a.Close(); !errors.Is(err, gofs.ErrClosed) {
			t.Fatalf("second Close = %v, want ErrClosed", err)
		}
		// b still holds its slot; a's second Close must not have freed one.
		c, err := f.Open("empty")
		if err != nil {
			t.Fatal(err)
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
		defer cancel2()
		if _, err := f.OpenContext(ctx2, "hello.txt"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Open with b and c open = %v, want a deadline error", err)
		}
		_ = b.Close()
		_ = c.Close()
	})
}

func TestMaxOpenFilesFileSystemClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv, dial := memStart(t, testTree(), nil)
		f := memDial(t, srv, dial, "/", WithMaxOpenFiles(1))
		if _, err := f.Open("hello.txt"); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := f.Open("empty")
			done <- err
		}()
		synctest.Wait()
		_ = f.Close()
		if err := <-done; !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("Open waiting while the file system closed = %v, want ErrClosed", err)
		}
	})
}
