package http_test

import (
	"context"
	"errors"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/http/internal/idxtest"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
)

// dialMemQuery is dialMem with a URL query and fs options.
func dialMemQuery(t *testing.T, query string, opts ...fs.OpenOption) *http.FS {
	t.Helper()
	ln := memnet.NewListener()
	srv := idxtest.New(tree(), idxtest.Options{Listener: ln})
	t.Cleanup(srv.Close)
	opts = append([]fs.OpenOption{http.WithTransport(ln.Transport())}, opts...)
	f, err := http.Dial(t.Context(), srv.URL+"/"+query, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestMaxOpenFiles(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := dialMemQuery(t, "", http.WithMaxOpenFiles(2))
		a, err := f.Open("a b.txt")
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.Open("zero.txt")
		if err != nil {
			t.Fatal(err)
		}
		// A directory holds no slot.
		d, err := f.Open("docs")
		if err != nil {
			t.Fatalf("directory: %v", err)
		}
		_ = d.Close()
		// A missing file fails before it takes a slot.
		if _, err := f.Open("nothing.txt"); !errors.Is(err, gofs.ErrNotExist) {
			t.Fatalf("Open(missing) = %v", err)
		}

		// The third Open waits until its context ends.
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = f.OpenContext(ctx, "c:d.txt")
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
			c, err := f.OpenContext(context.Background(), "c:d.txt")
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
		c, err := f.Open("c:d.txt")
		if err != nil {
			t.Fatal(err)
		}
		ctx2, cancel2 := context.WithTimeout(t.Context(), time.Second)
		defer cancel2()
		if _, err := f.OpenContext(ctx2, "a b.txt"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Open with b and c open = %v, want a deadline error", err)
		}
		_ = b.Close()
		_ = c.Close()
	})
}

func TestMaxOpenFiles_CloseWakesWaiters(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := dialMemQuery(t, "", http.WithMaxOpenFiles(1))
		if _, err := f.Open("a b.txt"); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := f.Open("zero.txt")
			done <- err
		}()
		synctest.Wait()
		_ = f.Close()
		if err := <-done; !errors.Is(err, gofs.ErrClosed) {
			t.Errorf("Open waiting while the file system closed = %v, want ErrClosed", err)
		}
	})
}

// TestMaxOpenFiles_Precedence: the URL sets the limit, and With* options
// replace it in the order given.
func TestMaxOpenFiles_Precedence(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
		opts  []fs.OpenOption
		want  int
	}{
		{name: "default", want: http.DefaultMaxOpenFiles},
		{name: "URL", query: "?maxopen=2", want: 2},
		{name: "option over URL", query: "?maxopen=2", opts: []fs.OpenOption{http.WithMaxOpenFiles(3)}, want: 3},
		{name: "last option wins", opts: []fs.OpenOption{http.WithMaxOpenFiles(3), http.WithMaxOpenFiles(4)}, want: 4},
		{name: "zero keeps the URL", query: "?maxopen=2", opts: []fs.OpenOption{http.WithMaxOpenFiles(0)}, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := dialMemQuery(t, tc.query, tc.opts...)
				for i := range tc.want {
					if _, err := f.Open("a b.txt"); err != nil {
						t.Fatalf("Open %d of %d: %v", i+1, tc.want, err)
					}
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if _, err := f.OpenContext(ctx, "a b.txt"); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("Open %d = %v, want a deadline error", tc.want+1, err)
				}
			})
		})
	}
}
