package smb

import (
	"context"
	"errors"
	gofs "io/fs"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// The tests below that use dialPipe run in a testing/synctest bubble: they
// wait for the watch to arm with synctest.Wait, and a goroutine of the
// client or the server left running fails the test when the bubble ends.

// watched is one value of a watch sequence.
type watched struct {
	ch  fs.Change
	err error
}

// collect runs w.Watch in a goroutine and sends what it yields to the
// returned channel, which is closed when the sequence ends.
func collect(ctx context.Context, w fs.Watcher, dir string) <-chan watched {
	out := make(chan watched, 64)
	go func() {
		defer close(out)
		for ch, err := range w.Watch(ctx, dir) {
			out <- watched{ch, err}
		}
	}()
	return out
}

// drain returns what the sequence has yielded so far, and whether it has
// ended. Call it after synctest.Wait.
func drain(out <-chan watched) (got []watched, ended bool) {
	for {
		select {
		case w, ok := <-out:
			if !ok {
				return got, true
			}
			got = append(got, w)
		default:
			return got, false
		}
	}
}

// armed fails the test unless exactly want CHANGE_NOTIFY requests wait on
// the server.
func armed(t *testing.T, srv *smbtest.Server, want int) {
	t.Helper()
	synctest.Wait()
	if n := srv.PendingNotifies(); n != want {
		t.Fatalf("%d pending CHANGE_NOTIFY requests, want %d", n, want)
	}
}

func notifyBuf(entries ...smbtest.NotifyEntry) []byte {
	return smbtest.AppendNotifyInformation(nil, entries...)
}

func changes(got []watched) []fs.Change {
	var out []fs.Change
	for _, w := range got {
		out = append(out, w.ch)
	}
	return out
}

func TestWatchResponses(t *testing.T) {
	t.Parallel()
	const (
		added   = 1
		removed = 2
		mod     = 3
		oldName = 4
		newName = 5
	)
	e := func(action uint32, name string) smbtest.NotifyEntry {
		return smbtest.NotifyEntry{Action: action, Name: name}
	}
	tests := []struct {
		name   string
		status uint32
		buf    []byte
		want   []fs.Change

		// The watch ends with an error after want: an [*Error] with
		// errStatus, or a protocol error.
		errStatus uint32
		protocol  bool
	}{
		{name: "changes", buf: notifyBuf(e(added, "a.txt"), e(mod, `sub\deep.txt`), e(removed, "b.txt")), want: []fs.Change{
			{Kind: fs.ChangeCreated, Path: "dir/a.txt"},
			{Kind: fs.ChangeModified, Path: "dir/sub/deep.txt"},
			{Kind: fs.ChangeRemoved, Path: "dir/b.txt"},
		}},
		{name: "rename", buf: notifyBuf(e(oldName, "a.txt"), e(newName, `sub\c.txt`)), want: []fs.Change{
			{Kind: fs.ChangeRenamed, Path: "dir/sub/c.txt", OldPath: "dir/a.txt"},
		}},
		{name: "rename out of the tree", buf: notifyBuf(e(oldName, "a.txt")), want: []fs.Change{
			{Kind: fs.ChangeRemoved, Path: "dir/a.txt"},
		}},
		{name: "refused names", buf: notifyBuf(e(added, `..\x`), e(added, `C:\x`), e(added, "s:stream"), e(added, `\abs`), e(added, "ok")), want: []fs.Change{
			{Kind: fs.ChangeCreated, Path: "dir/ok"},
		}},
		{name: "buffer overflow", status: smbtest.StatusNotifyEnumDir, want: []fs.Change{{Kind: fs.ChangeRescan, Path: "dir"}}},
		{name: "no changes named", want: []fs.Change{{Kind: fs.ChangeRescan, Path: "dir"}}},
		{name: "malformed buffer", buf: []byte{1, 2, 3}, protocol: true},
		{name: "refused", status: smbtest.StatusAccessDenied, errStatus: smbtest.StatusAccessDenied},
		{name: "handle closed", status: smbtest.StatusNotifyCleanup, errStatus: smbtest.StatusNotifyCleanup},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				out := collect(ctx, f, "dir")
				armed(t, srv, 1)
				if !srv.CompleteNotify(tt.status, tt.buf) {
					t.Fatal("no request to complete")
				}
				synctest.Wait()
				got, ended := drain(out)
				failed := tt.errStatus != 0 || tt.protocol
				if failed {
					if !ended || len(got) == 0 {
						t.Fatalf("got %+v (ended %v), want the watch to end", got, ended)
					}
					last := got[len(got)-1]
					got = got[:len(got)-1]
					var se *Error
					switch {
					case tt.protocol:
						if !errors.Is(last.err, ErrProtocol) {
							t.Errorf("error %v, want a protocol error", last.err)
						}
					case !errors.As(last.err, &se) || se.Status != tt.errStatus:
						t.Errorf("error %v, want status %#x", last.err, tt.errStatus)
					}
				} else if ended {
					t.Fatalf("the watch ended after %+v", got)
				}
				if !slices.Equal(changes(got), tt.want) {
					t.Errorf("changes %+v, want %+v", changes(got), tt.want)
				}
				if !failed {
					armed(t, srv, 1) // the next request was sent
				}
			})
		})
	}
}

// TestWatchCancel checks that ending the context sends CANCEL for the
// pending request by its AsyncId, closes the handle and ends the sequence
// with an error that wraps the context's. The bubble proves that no
// goroutine is left behind.
func TestWatchCancel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
		ctx, cancel := context.WithCancel(t.Context())
		out := collect(ctx, f, "dir")
		armed(t, srv, 1)
		closes := countCommand(srv, smbtest.CommandClose)
		cancel()
		synctest.Wait()
		got, ended := drain(out)
		if !ended || len(got) != 1 || !errors.Is(got[0].err, context.Canceled) {
			t.Fatalf("got %+v (ended %v), want one error wrapping context.Canceled", got, ended)
		}
		var pe *gofs.PathError
		if !errors.As(got[0].err, &pe) || pe.Op != "watch" || pe.Path != "dir" {
			t.Errorf("error %#v, want a *PathError for watch dir", got[0].err)
		}
		if n := srv.PendingNotifies(); n != 0 {
			t.Errorf("%d requests still pending", n)
		}
		var cancels []smbtest.Request
		for _, r := range srv.Requests() {
			if r.Command == smbtest.CommandCancel {
				cancels = append(cancels, r)
			}
		}
		if len(cancels) != 1 || cancels[0].AsyncID == 0 {
			t.Errorf("CANCEL requests %+v, want one with an AsyncId", cancels)
		}
		if n := countCommand(srv, smbtest.CommandClose) - closes; n != 1 {
			t.Errorf("%d CLOSE requests after the cancel, want 1", n)
		}
		// The connection still works.
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatal(err)
		}
		if n := countCommand(srv, smbtest.CommandNegotiate); n != 1 {
			t.Errorf("%d NEGOTIATE requests, want 1", n)
		}
	})
}

// TestWatchCancelledFirst checks a context that is done before the watch
// starts.
func TestWatchCancelledFirst(t *testing.T) {
	t.Parallel()
	f, srv := dialOpts(t, smbtest.Options{}, testTree(), "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, err := range f.Watch(ctx, "dir") {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error %v, want context.Canceled", err)
		}
	}
	if n := countCommand(srv, smbtest.CommandChangeNotify); n != 0 {
		t.Errorf("%d CHANGE_NOTIFY requests", n)
	}
}

// TestWatchBreak checks that leaving the loop cancels the request that is
// already out and closes the handle.
func TestWatchBreak(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
		var first fs.Change
		done := make(chan struct{})
		go func() {
			defer close(done)
			for ch, err := range f.Watch(t.Context(), "dir") {
				if err != nil {
					t.Errorf("error %v", err)
				}
				first = ch
				break
			}
		}()
		armed(t, srv, 1)
		closes := countCommand(srv, smbtest.CommandClose)
		srv.CompleteNotify(0, notifyBuf(smbtest.NotifyEntry{Action: 1, Name: "a"}))
		<-done
		synctest.Wait()
		if first != (fs.Change{Kind: fs.ChangeCreated, Path: "dir/a"}) {
			t.Errorf("first change %+v", first)
		}
		if n := srv.PendingNotifies(); n != 0 {
			t.Errorf("%d requests still pending", n)
		}
		if n := countCommand(srv, smbtest.CommandCancel); n != 1 {
			t.Errorf("%d CANCEL requests, want 1", n)
		}
		if n := countCommand(srv, smbtest.CommandClose) - closes; n != 1 {
			t.Errorf("%d CLOSE requests, want 1", n)
		}
	})
}

// TestWatchRequest checks the CHANGE_NOTIFY request that goes out.
func TestWatchRequest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
		out := collect(t.Context(), f, "dir/sub")
		armed(t, srv, 1)
		var req, create smbtest.Request
		for _, r := range srv.Requests() {
			switch {
			case r.Command == smbtest.CommandChangeNotify:
				req = r
			case r.Command == smbtest.CommandCreate && r.Name == `dir\sub`:
				create = r
			}
		}
		if create.DesiredAccess&0x1 == 0 || create.DesiredAccess&0x2 != 0 {
			t.Errorf("CREATE access %#x, want FILE_LIST_DIRECTORY and no write", create.DesiredAccess)
		}
		const want = wire.NotifyChangeFileName | wire.NotifyChangeDirName | wire.NotifyChangeSize | wire.NotifyChangeLastWrite | wire.NotifyChangeCreation
		if req.NotifyFlags != wire.NotifyWatchTree || req.CompletionFilter != want {
			t.Errorf("flags %#x, filter %#x; want the whole tree and %#x", req.NotifyFlags, req.CompletionFilter, want)
		}
		if req.Length == 0 || req.Length > 64<<10 {
			t.Errorf("output buffer of %d bytes", req.Length)
		}
		_ = out
	})
}

// TestWatchLongWait checks that a pending watch outlives CallTimeout by
// far, that the keepalive goes on, and that the request holds no
// in-flight slot: MaxInFlight is 1 and other requests still go through.
func TestWatchLongWait(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "?timeout=200ms&maxinflight=1")
		out := collect(t.Context(), f, "dir")
		armed(t, srv, 1)
		time.Sleep(2 * time.Hour)
		if got, ended := drain(out); len(got) != 0 || ended {
			t.Fatalf("got %+v (ended %v) before any change, error %v", got, ended, got[0].err)
		}
		if _, err := f.Stat("hello.txt"); err != nil {
			t.Fatalf("Stat while watching: %v", err)
		}
		armed(t, srv, 1)
		if got, ended := drain(out); len(got) != 0 || ended {
			t.Fatalf("got %+v (ended %v) before any change", got, ended)
		}
		if n := countCommand(srv, smbtest.CommandEcho); n < 100 {
			t.Errorf("%d ECHO requests in two hours, want the keepalive to run", n)
		}
		if n := countCommand(srv, smbtest.CommandNegotiate); n != 1 {
			t.Errorf("%d NEGOTIATE requests, want 1: the watch cost the connection", n)
		}
		srv.CompleteNotify(0, notifyBuf(smbtest.NotifyEntry{Action: 3, Name: "a.txt"}))
		synctest.Wait()
		got, _ := drain(out)
		if want := []fs.Change{{Kind: fs.ChangeModified, Path: "dir/a.txt"}}; !slices.Equal(changes(got), want) {
			t.Errorf("got %+v, want %+v", changes(got), want)
		}
	})
}

// TestWatchReconnect checks that a lost connection is dialed again, the
// request armed on the new one and a rescan reported, and that changes
// then come through as before.
func TestWatchReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
		out := collect(t.Context(), f, "dir")
		armed(t, srv, 1)
		if n := srv.DropConnections(); n != 1 {
			t.Fatalf("dropped %d connections, want 1", n)
		}
		armed(t, srv, 1)
		got, ended := drain(out)
		if want := []fs.Change{{Kind: fs.ChangeRescan, Path: "dir"}}; ended || !slices.Equal(changes(got), want) {
			t.Fatalf("got %+v (ended %v), want %+v", got, ended, want)
		}
		if n := connCount(srv); n != 2 {
			t.Errorf("%d connections, want 2", n)
		}
		srv.CompleteNotify(0, notifyBuf(smbtest.NotifyEntry{Action: 1, Name: "new.txt"}))
		synctest.Wait()
		got, _ = drain(out)
		if want := []fs.Change{{Kind: fs.ChangeCreated, Path: "dir/new.txt"}}; !slices.Equal(changes(got), want) {
			t.Errorf("got %+v, want %+v", got, want)
		}
		armed(t, srv, 1)
	})
}

// TestWatchReconnectFails checks that the watch yields the error and ends
// when the server does not come back.
func TestWatchReconnectFails(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "?retrytimeout=2s")
		out := collect(t.Context(), f, "dir")
		armed(t, srv, 1)
		_ = srv.Close()
		time.Sleep(10 * time.Second) // the redials back off
		got, ended := drain(out)
		if !ended || len(got) != 1 || !errors.Is(got[0].err, ErrConnLost) {
			t.Fatalf("got %+v (ended %v), want one error wrapping ErrConnLost", got, ended)
		}
	})
}

// TestWatchReconnectDisabled checks that without reconnects a lost
// connection ends the watch.
func TestWatchReconnectDisabled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "?retrytimeout=-1s")
		out := collect(t.Context(), f, "dir")
		armed(t, srv, 1)
		srv.DropConnections()
		synctest.Wait()
		got, ended := drain(out)
		if !ended || len(got) != 1 || !errors.Is(got[0].err, ErrConnLost) {
			t.Fatalf("got %+v (ended %v), want one error wrapping ErrConnLost", got, ended)
		}
	})
}

// TestWatchSub checks that paths are relative to the root of the view the
// watch was started on.
func TestWatchSub(t *testing.T) {
	t.Parallel()
	tests := []struct {
		dir  string
		want string
	}{
		{".", "x"},
		{"sub", "sub/x"},
	}
	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
				sub, err := f.Sub("dir")
				if err != nil {
					t.Fatal(err)
				}
				w, ok := sub.(fs.Watcher)
				if !ok {
					t.Fatalf("%T is no fs.Watcher", sub)
				}
				out := collect(t.Context(), w, tt.dir)
				armed(t, srv, 1)
				srv.CompleteNotify(0, notifyBuf(smbtest.NotifyEntry{Action: 1, Name: "x"}))
				synctest.Wait()
				got, _ := drain(out)
				if want := []fs.Change{{Kind: fs.ChangeCreated, Path: tt.want}}; !slices.Equal(changes(got), want) {
					t.Errorf("got %+v, want %+v", got, want)
				}
				var create smbtest.Request
				for _, r := range srv.Requests() {
					if r.Command == smbtest.CommandCreate && r.Name != "" {
						create = r
					}
				}
				if wantName := map[string]string{".": "dir", "sub": `dir\sub`}[tt.dir]; create.Name != wantName {
					t.Errorf("opened %q, want %q", create.Name, wantName)
				}
			})
		})
	}
}

func TestWatchErrors(t *testing.T) {
	t.Parallel()
	notSupported := func(r smbtest.Request) uint32 {
		if r.Command == smbtest.CommandChangeNotify {
			return smbtest.StatusNotSupported
		}
		return 0
	}
	tests := []struct {
		name string
		opts smbtest.Options
		host bool
		dir  string
		want error
	}{
		{name: "file", dir: "hello.txt", want: errNotDir},
		{name: "missing", dir: "nope", want: gofs.ErrNotExist},
		{name: "invalid", dir: "../x", want: gofs.ErrInvalid},
		{name: "stream", dir: "dir:s", want: gofs.ErrInvalid},
		{name: "server without CHANGE_NOTIFY", opts: smbtest.Options{Fail: notSupported}, dir: "dir", want: errors.ErrUnsupported},
		{name: "list of shares", host: true, dir: ".", want: errors.ErrUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var f *FS
			if tt.host {
				tt.opts.Shares = map[string]gofs.FS{"share": testTree()}
				srv, err := smbtest.NewServer(tt.opts)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = srv.Close() })
				f = dialHost(t, srv, "")
			} else {
				f, _ = dialOpts(t, tt.opts, testTree(), "")
			}
			n := 0
			for _, err := range fs.Watch(t.Context(), f, tt.dir) {
				n++
				var pe *gofs.PathError
				if !errors.Is(err, tt.want) || !errors.As(err, &pe) || pe.Op != "watch" {
					t.Errorf("error %v, want a *PathError for watch wrapping %v", err, tt.want)
				}
			}
			if n != 1 {
				t.Errorf("%d values, want one error", n)
			}
		})
	}
}

// TestWatchClosed checks that closing the FS ends a watch.
func TestWatchClosed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := dialPipe(t, smbtest.Options{}, testTree(), "")
		out := collect(t.Context(), f, "dir")
		armed(t, srv, 1)
		_ = f.Close()
		synctest.Wait()
		got, ended := drain(out)
		if !ended || len(got) != 1 || !errors.Is(got[0].err, gofs.ErrClosed) {
			t.Fatalf("got %+v (ended %v), want one error wrapping fs.ErrClosed", got, ended)
		}
		out = collect(t.Context(), f, "dir")
		synctest.Wait()
		if got, ended := drain(out); !ended || len(got) != 1 || !errors.Is(got[0].err, gofs.ErrClosed) {
			t.Fatalf("on a closed FS got %+v (ended %v), want one error wrapping fs.ErrClosed", got, ended)
		}
	})
}
