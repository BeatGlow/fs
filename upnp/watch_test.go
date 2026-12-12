package upnp

import (
	"context"
	"errors"
	gofs "io/fs"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/upnp/internal/upnptest"
)

type watchResult struct {
	ch  fs.Change
	err error
}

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

func TestWatchRescan(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, f := dialMem(t, library(), WithWatchInterval(5*time.Second))
		ents, err := f.ReadDir("Photos")
		if err != nil || len(ents) != 0 {
			t.Fatalf("ReadDir = %v, %v", ents, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		out := startWatch(ctx, f, "Photos")

		// No change: several polls pass and nothing is reported.
		time.Sleep(20 * time.Second)
		synctest.Wait()
		select {
		case r := <-out:
			t.Fatalf("result without a change: %+v", r)
		default:
		}

		s.Add("photos", &upnptest.Node{Title: "p.jpg", Content: []byte("jpeg")})
		time.Sleep(6 * time.Second)
		synctest.Wait()
		select {
		case r := <-out:
			if want := (fs.Change{Kind: fs.ChangeRescan, Path: "Photos"}); r.err != nil || r.ch != want {
				t.Fatalf("got %+v, %v; want %+v", r.ch, r.err, want)
			}
		default:
			t.Fatal("no rescan after the ID changed")
		}
		// The rescan makes the next listing ask the server again, though the
		// listing cache's TTL (30s) has not run out.
		if ents, err := f.ReadDir("Photos"); err != nil || len(ents) != 1 {
			t.Errorf("ReadDir after rescan = %v, %v", ents, err)
		}
		// One change, one rescan.
		time.Sleep(20 * time.Second)
		synctest.Wait()
		select {
		case r := <-out:
			t.Fatalf("second result: %+v", r)
		default:
		}

		cancel()
		synctest.Wait()
		r, ok := <-out
		if !ok || !errors.Is(r.err, context.Canceled) {
			t.Errorf("after cancel: %+v, %v", r, ok)
		}
	})
}

func TestWatchErrors(t *testing.T) {
	t.Parallel()
	s := newServer(t, library())
	f := dialT(t, s)
	for _, dir := range []string{"/x", "a/../b"} {
		n := 0
		for _, err := range f.Watch(context.Background(), dir) {
			n++
			if !errors.Is(err, gofs.ErrInvalid) {
				t.Errorf("Watch(%q) = %v", dir, err)
			}
		}
		if n != 1 {
			t.Errorf("Watch(%q): %d results", dir, n)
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
		s, f := dialMem(t, library(), WithWatchInterval(time.Second))
		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, err := range f.Watch(t.Context(), ".") {
				_ = err
				break
			}
		}()
		synctest.Wait()
		s.SystemUpdateID.Add(1)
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
