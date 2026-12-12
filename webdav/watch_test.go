package webdav

import (
	"context"
	"errors"
	gofs "io/fs"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/memnet"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

// watchFS serves a mutable tree on an in-memory listener, for a test inside a
// [synctest] bubble.
func watchFS(t *testing.T, so *davtest.Options, opts ...fs.OpenOption) (*FS, *davtest.Server, fstest.MapFS) {
	t.Helper()
	tree := fakeTree()
	ln := memnet.NewListener()
	var o davtest.Options
	if so != nil {
		o = *so
	}
	o.Prefix = "/dav"
	o.Listener = ln
	srv := davtest.NewServer(t, tree, &o)
	f, err := Dial(t.Context(), srv.URL(), append([]fs.OpenOption{WithTransport(ln.Transport())}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv, tree
}

type watchResult struct {
	ch  fs.Change
	err error
}

// startWatch runs the watch in a goroutine and returns its results.
func startWatch(ctx context.Context, f *FS, dir string) <-chan watchResult {
	out := make(chan watchResult, 16)
	go func() {
		defer close(out)
		for ch, err := range f.Watch(ctx, dir) {
			out <- watchResult{ch, err}
			if err != nil {
				return
			}
		}
	}()
	return out
}

// next returns the next result after the bubble's clock moved to the next
// poll, or fails the test if none arrives.
func next(t *testing.T, out <-chan watchResult) watchResult {
	t.Helper()
	select {
	case r, ok := <-out:
		if !ok {
			t.Fatal("watch ended")
		}
		return r
	case <-time.After(time.Minute):
		t.Fatal("no change reported")
	}
	return watchResult{}
}

func TestWatchChanges(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv, tree := watchFS(t, nil, WithWatchInterval(5*time.Second))
		ctx, cancel := context.WithCancel(t.Context())
		out := startWatch(ctx, f, "music")
		synctest.Wait() // the first poll is done, the watch waits for its timer

		steps := []struct {
			name   string
			update func()
			want   fs.Change
		}{
			{"create", func() { tree["music/new.flac"] = &fstest.MapFile{Data: []byte("new"), ModTime: fakeMod} },
				fs.Change{Kind: fs.ChangeCreated, Path: "music/new.flac"}},
			{"modify", func() { tree["music/new.flac"] = &fstest.MapFile{Data: []byte("newer!"), ModTime: fakeMod} },
				fs.Change{Kind: fs.ChangeModified, Path: "music/new.flac"}},
			{"modify existing", func() {
				tree["music/Björk #1.flac"] = &fstest.MapFile{Data: []byte("changed!!"), ModTime: fakeMod}
			}, fs.Change{Kind: fs.ChangeModified, Path: "music/Björk #1.flac"}},
			{"delete", func() { delete(tree, "music/new.flac") },
				fs.Change{Kind: fs.ChangeRemoved, Path: "music/new.flac"}},
		}
		for _, s := range steps {
			srv.Update(s.update)
			r := next(t, out)
			if r.err != nil || r.ch != s.want {
				t.Errorf("%s: got %+v, %v; want %+v", s.name, r.ch, r.err, s.want)
			}
		}
		select {
		case r := <-out:
			t.Errorf("unexpected extra result %+v", r)
		default:
		}

		cancel()
		r := next(t, out)
		if !errors.Is(r.err, context.Canceled) {
			t.Errorf("after cancel: %v", r.err)
		}
		synctest.Wait()
	})
}

func TestWatchRename(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv, tree := watchFS(t, nil)
		ctx, cancel := context.WithCancel(t.Context())
		out := startWatch(ctx, f, ".")
		synctest.Wait()
		srv.Update(func() {
			tree["b.txt"] = tree["a.txt"]
			delete(tree, "a.txt")
		})
		got := []fs.Change{next(t, out).ch, next(t, out).ch}
		want := []fs.Change{{Kind: fs.ChangeRemoved, Path: "a.txt"}, {Kind: fs.ChangeCreated, Path: "b.txt"}}
		if got[0] != want[0] || got[1] != want[1] {
			t.Errorf("got %+v, want %+v", got, want)
		}
		cancel()
		next(t, out)
	})
}

func TestWatchExpiredToken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv, tree := watchFS(t, nil)
		ctx, cancel := context.WithCancel(t.Context())
		out := startWatch(ctx, f, ".")
		synctest.Wait()
		srv.Faults().Add(davtest.Fault{Kind: davtest.FaultExpireSyncToken, Count: 1})
		r := next(t, out)
		if r.err != nil || r.ch != (fs.Change{Kind: fs.ChangeRescan, Path: "."}) {
			t.Fatalf("got %+v, %v; want a rescan of .", r.ch, r.err)
		}
		// The watch restarted from a fresh token and knows the members: a new
		// file is created, an existing one modified.
		srv.Update(func() {
			tree["new.txt"] = &fstest.MapFile{Data: []byte("x"), ModTime: fakeMod}
			tree["a.txt"] = &fstest.MapFile{Data: []byte("changed!"), ModTime: fakeMod}
		})
		got := []fs.Change{next(t, out).ch, next(t, out).ch}
		want := []fs.Change{{Kind: fs.ChangeModified, Path: "a.txt"}, {Kind: fs.ChangeCreated, Path: "new.txt"}}
		if got[0] != want[0] || got[1] != want[1] {
			t.Errorf("got %+v, want %+v", got, want)
		}
		cancel()
		next(t, out)
	})
}

func TestWatchUnsupported(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		so   *davtest.Options
		opts []fs.OpenOption
	}{
		{"server without the report", &davtest.Options{NoSync: true}, nil},
		{"disabled by option", nil, []fs.OpenOption{WithNoSync()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, _, _ := syncFS(t, tc.so, tc.opts...)
			n := 0
			for _, err := range f.Watch(context.Background(), ".") {
				n++
				if !errors.Is(err, errors.ErrUnsupported) {
					t.Errorf("err = %v", err)
				}
			}
			if n != 1 {
				t.Errorf("%d results, want 1 error", n)
			}
			// fs.Watch gives the same answer.
			for _, err := range fs.Watch(context.Background(), f, ".") {
				if !errors.Is(err, errors.ErrUnsupported) {
					t.Errorf("fs.Watch err = %v", err)
				}
			}
		})
	}
}

func TestWatchErrors(t *testing.T) {
	t.Parallel()
	f, _, _ := syncFS(t, nil)
	for _, dir := range []string{"/x", "a/../b", "nope"} {
		for _, err := range f.Watch(context.Background(), dir) {
			if !errors.Is(err, gofs.ErrInvalid) && !errors.Is(err, gofs.ErrNotExist) {
				t.Errorf("Watch(%q) = %v", dir, err)
			}
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, err := range f.Watch(canceled, ".") {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("canceled: %v", err)
		}
	}
}

func TestWatchBreakStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv, tree := watchFS(t, nil)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, err := range f.Watch(t.Context(), ".") {
				_ = err
				break
			}
		}()
		synctest.Wait()
		srv.Update(func() { tree["z.txt"] = &fstest.MapFile{Data: []byte("z"), ModTime: fakeMod} })
		<-done
	})
}

func TestWatchIntervalOption(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   time.Duration
		want time.Duration
		ok   bool
	}{
		{"default", 0, DefaultWatchInterval, true},
		{"minimum", time.Second, time.Second, true},
		{"below minimum", time.Second - 1, 0, false},
		{"negative", -time.Second, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := (&Options{WatchInterval: tc.in}).resolved()
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
			if !tc.ok {
				if !errors.Is(err, gofs.ErrInvalid) {
					t.Errorf("err = %v, want ErrInvalid", err)
				}
				return
			}
			if r.WatchInterval != tc.want {
				t.Errorf("WatchInterval = %v, want %v", r.WatchInterval, tc.want)
			}
		})
	}
	var o Options
	WithWatchInterval(3 * time.Second)(&o)
	if o.WatchInterval != 3*time.Second {
		t.Errorf("WithWatchInterval = %v", o.WatchInterval)
	}
}
