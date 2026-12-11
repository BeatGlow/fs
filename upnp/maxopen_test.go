package upnp

import (
	"context"
	"errors"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

const (
	trackA = album + "/01 First.mp3"
	trackB = album + "/02 Second.mp3"
	trackC = album + "/Intro.mp3"
)

func TestMaxOpenFiles(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, f := dialMem(t, library(), WithMaxOpenFiles(2))
		a, err := f.Open(trackA)
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.Open(trackB)
		if err != nil {
			t.Fatal(err)
		}
		// A directory holds no slot.
		d, err := f.Open(album)
		if err != nil {
			t.Fatalf("directory: %v", err)
		}
		_ = d.Close()
		// A missing file fails before it takes a slot.
		if _, err := f.Open(album + "/nothing.mp3"); !errors.Is(err, gofs.ErrNotExist) {
			t.Fatalf("Open(missing) = %v", err)
		}

		// The third Open waits until its context ends.
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = f.OpenContext(ctx, trackC)
		var pe *gofs.PathError
		if !errors.As(err, &pe) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("third Open = %v, want a *PathError wrapping DeadlineExceeded", err)
		}
		if got := time.Since(start); got != 100*time.Millisecond {
			t.Errorf("third Open returned after %v, want 100ms", got)
		}

		// It proceeds when a file closes.
		done := make(chan error, 1)
		go func() {
			c, err := f.OpenContext(context.Background(), trackC)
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

		// A second Close frees nothing: b and c hold both slots.
		if err := a.Close(); !errors.Is(err, gofs.ErrClosed) {
			t.Fatalf("second Close = %v, want ErrClosed", err)
		}
		c, err := f.Open(trackC)
		if err != nil {
			t.Fatal(err)
		}
		ctx2, cancel2 := context.WithTimeout(t.Context(), time.Second)
		defer cancel2()
		if _, err := f.OpenContext(ctx2, trackA); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Open with b and c open = %v, want a deadline error", err)
		}
		_ = b.Close()
		_ = c.Close()
	})
}

func TestMaxOpenFiles_CloseWakesWaiters(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, f := dialMem(t, library(), WithMaxOpenFiles(1))
		if _, err := f.Open(trackA); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := f.Open(trackB)
			done <- err
		}()
		synctest.Wait()
		_ = f.Close()
		if err := <-done; !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("Open waiting while the file system closed = %v, want ErrClosed", err)
		}
	})
}

// TestMaxOpenFiles_AlbumArt: album art takes a slot from the same pool,
// frees it on Close, and frees it when the download fails.
func TestMaxOpenFiles_AlbumArt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		_, f := dialMem(t, artTree(content(100, 1)), WithMaxOpenFiles(1))
		art, err := f.OpenAlbumArt(t.Context(), "Album/Track.mp3")
		if err != nil {
			t.Fatal(err)
		}
		short := func() context.Context {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			t.Cleanup(cancel)
			return ctx
		}
		if _, err := f.OpenContext(short(), "Album/Bare.mp3"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Open with the art open = %v, want a deadline error", err)
		}
		if _, err := f.OpenAlbumArt(short(), "Album"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("OpenAlbumArt with the art open = %v, want a deadline error", err)
		}
		if err := art.Close(); err != nil {
			t.Fatal(err)
		}
		if err := art.Close(); !errors.Is(err, gofs.ErrClosed) {
			t.Fatalf("second Close = %v, want ErrClosed", err)
		}
		// One slot, so each of these would wait if a failure kept it.
		for _, name := range []string{"Album/Bare.mp3", "Album/Gone.mp3", "Album/Nothing.mp3"} {
			if file, err := f.OpenAlbumArt(short(), name); err == nil {
				t.Fatalf("OpenAlbumArt(%q) succeeded", name)
			} else if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("OpenAlbumArt(%q) = %v: a failed open kept its slot", name, err)
			} else if file != nil {
				t.Fatal("file with an error")
			}
		}
		file, err := f.Open("Album/Bare.mp3")
		if err != nil {
			t.Fatalf("Open after the failures: %v", err)
		}
		_ = file.Close()
	})
}

// TestMaxOpenFiles_Precedence: the URL sets the limit, and With* options
// replace it in the order given.
func TestMaxOpenFiles_Precedence(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		desc string
		opts []fs.OpenOption
		want int
	}{
		{name: "default", want: DefaultMaxOpenFiles},
		{name: "URL", desc: "&maxopen=2", want: 2},
		{name: "option over URL", desc: "&maxopen=2", opts: []fs.OpenOption{WithMaxOpenFiles(3)}, want: 3},
		{name: "last option wins", opts: []fs.OpenOption{WithMaxOpenFiles(3), WithMaxOpenFiles(4)}, want: 4},
		{name: "zero keeps the URL", desc: "&maxopen=2", opts: []fs.OpenOption{WithMaxOpenFiles(0)}, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				root := &upnptest.Node{Children: []*upnptest.Node{{Title: "t", Content: content(10, 1)}}}
				ln := memnet.NewListener()
				s := upnptest.NewOn(root, ln)
				t.Cleanup(s.Close)
				opts := append([]fs.OpenOption{WithTransport(ln.Transport())}, tc.opts...)
				f, err := Dial(t.Context(), "upnp://"+memnet.Addr+"/?desc="+s.DescPath+tc.desc, opts...)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				for i := range tc.want {
					if _, err := f.Open("t.mp3"); err != nil {
						t.Fatalf("Open %d of %d: %v", i+1, tc.want, err)
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if _, err := f.OpenContext(ctx, "t.mp3"); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Open %d = %v, want a deadline error", tc.want+1, err)
				}
			})
		})
	}
}

func TestOptions_MaxOpenFiles(t *testing.T) {
	t.Parallel()
	for _, n := range []int{-1, 1<<16 + 1} {
		if _, err := (&Options{MaxOpenFiles: n}).resolved(); !errors.Is(err, errInvalidOption) {
			t.Errorf("resolved with MaxOpenFiles %d = %v, want errInvalidOption", n, err)
		}
	}
	if r, err := (&Options{}).resolved(); err != nil || r.MaxOpenFiles != DefaultMaxOpenFiles {
		t.Errorf("default MaxOpenFiles = %d, %v, want %d", r.MaxOpenFiles, err, DefaultMaxOpenFiles)
	}
	if r, err := (&Options{MaxOpenFiles: 1 << 16}).resolved(); err != nil || r.MaxOpenFiles != 1<<16 {
		t.Errorf("MaxOpenFiles at the bound = %d, %v", r.MaxOpenFiles, err)
	}
	o := Options{MaxOpenFiles: 10}
	WithMaxOpenFiles(0)(&o)
	if o.MaxOpenFiles != 10 {
		t.Errorf("WithMaxOpenFiles(0) changed MaxOpenFiles to %d", o.MaxOpenFiles)
	}
	WithMaxOpenFiles(12)(&o)
	if o.MaxOpenFiles != 12 {
		t.Errorf("WithMaxOpenFiles(12) set MaxOpenFiles to %d", o.MaxOpenFiles)
	}
}
