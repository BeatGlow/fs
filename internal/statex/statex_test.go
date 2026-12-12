package statex

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/BeatGlow/fs"
)

// recorder collects the states delivered to it.
type recorder struct {
	mu  sync.Mutex
	got []fs.State
}

func (r *recorder) f(s fs.State, _ error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, s)
}

func (r *recorder) states() []fs.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

func TestNilReporter(t *testing.T) {
	t.Parallel()
	var r *Reporter
	r.Set(fs.StateConnected, nil)
	r.Observe(context.Background(), errors.New("x"))
	r.Close()
	if New(nil) != nil {
		t.Error("New(nil) != nil")
	}
	if FromConfig(nil) != nil || FromConfig(&fs.OpenConfig{}) != nil {
		t.Error("FromConfig without StateFunc != nil")
	}
}

func TestReporterOrderAndDedup(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		run  func(r *Reporter)
		want []fs.State
	}{
		{
			name: "open and close",
			run: func(r *Reporter) {
				r.Set(fs.StateConnecting, nil)
				r.Set(fs.StateConnected, nil)
				r.Close()
			},
			want: []fs.State{fs.StateConnecting, fs.StateConnected, fs.StateClosed},
		},
		{
			name: "repeats dropped",
			run: func(r *Reporter) {
				r.Set(fs.StateConnected, nil)
				r.Set(fs.StateConnected, errors.New("other error, same state"))
				r.Set(fs.StateReconnecting, nil)
				r.Set(fs.StateReconnecting, nil)
				r.Set(fs.StateConnected, nil)
			},
			want: []fs.State{fs.StateConnected, fs.StateReconnecting, fs.StateConnected},
		},
		{
			name: "closed once and last",
			run: func(r *Reporter) {
				r.Set(fs.StateConnected, nil)
				r.Close()
				r.Close()
				r.Set(fs.StateUnreachable, nil)
			},
			want: []fs.State{fs.StateConnected, fs.StateClosed},
		},
		{
			name: "set of closed ignored",
			run: func(r *Reporter) {
				r.Set(fs.StateClosed, nil)
				r.Set(fs.StateConnected, nil)
			},
			want: []fs.State{fs.StateConnected},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var rec recorder
				r := New(rec.f)
				tt.run(r)
				synctest.Wait()
				if got := rec.states(); !slices.Equal(got, tt.want) {
					t.Errorf("states = %v, want %v", got, tt.want)
				}
			})
		})
	}
}

// TestReporterDropsOldest blocks the callback, queues more changes than fit,
// and checks that the newest ones and Closed arrive.
func TestReporterDropsOldest(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var rec recorder
		first := true
		r := New(func(s fs.State, err error) {
			if first {
				first = false
				<-release
			}
			rec.f(s, err)
		})
		r.Set(fs.StateConnecting, nil) // taken by the blocked callback
		synctest.Wait()
		cycle := []fs.State{fs.StateConnected, fs.StateReconnecting}
		for i := range 3 * queueLen {
			r.Set(cycle[i%2], nil)
		}
		closed := make(chan struct{})
		go func() { r.Close(); close(closed) }()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close returned while the callback was still blocked")
		default:
		}
		close(release)
		<-closed
		got := rec.states()
		if len(got) != queueLen+1 {
			t.Fatalf("delivered %d states, want %d: %v", len(got), queueLen+1, got)
		}
		if got[0] != fs.StateConnecting || got[len(got)-1] != fs.StateClosed {
			t.Errorf("states = %v, want Connecting first and Closed last", got)
		}
		if got[len(got)-2] != fs.StateReconnecting {
			t.Errorf("state before Closed = %v, want the newest set, reconnecting", got[len(got)-2])
		}
	})
}

// TestReporterCallbackCanCallBack checks that the callback runs without the
// lock held, so it may report again.
func TestReporterCallbackCanCallBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var rec recorder
		var r *Reporter
		r = New(func(s fs.State, err error) {
			rec.f(s, err)
			if s == fs.StateConnecting {
				r.Set(fs.StateConnected, nil)
			}
		})
		r.Set(fs.StateConnecting, nil)
		synctest.Wait()
		r.Close()
		want := []fs.State{fs.StateConnecting, fs.StateConnected, fs.StateClosed}
		if got := rec.states(); !slices.Equal(got, want) {
			t.Errorf("states = %v, want %v", got, want)
		}
	})
}

// TestCloseWaitsForDelivery checks that Close returns only after StateClosed
// reached the callback, for the first and for later calls, including one that
// races the first.
func TestCloseWaitsForDelivery(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		sets []fs.State
	}{
		{"empty queue", nil},
		{"queued changes", []fs.State{fs.StateConnecting, fs.StateConnected}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var rec recorder
				release := make(chan struct{})
				r := New(func(s fs.State, err error) {
					<-release
					rec.f(s, err)
				})
				for _, s := range tt.sets {
					r.Set(s, nil)
				}
				var returned [2]bool
				var mu sync.Mutex
				for i := range returned {
					go func() {
						r.Close()
						mu.Lock()
						returned[i] = true
						mu.Unlock()
					}()
				}
				synctest.Wait()
				mu.Lock()
				if returned[0] || returned[1] {
					t.Errorf("Close returned before the callback finished: %v", returned)
				}
				mu.Unlock()
				close(release)
				synctest.Wait()
				want := append(slices.Clone(tt.sets), fs.StateClosed)
				if got := rec.states(); !slices.Equal(got, want) {
					t.Errorf("states = %v, want %v", got, want)
				}
				if !returned[0] || !returned[1] {
					t.Errorf("Close calls returned = %v, want both", returned)
				}
				r.Close() // done already: returns at once
			})
		})
	}
}

func TestObserve(t *testing.T) {
	t.Parallel()
	done, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want []fs.State
	}{
		{"success", context.Background(), nil, []fs.State{fs.StateConnected}},
		{"nil context", nil, nil, []fs.State{fs.StateConnected}},
		{"auth", context.Background(), fs.ErrAuth, []fs.State{fs.StateAuthRequired}},
		{"refused", context.Background(), &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, []fs.State{fs.StateUnreachable}},
		{"caller gave up", done, context.Canceled, nil},
		{"caller context done hides a timeout", done, context.DeadlineExceeded, nil},
		{"unclassified", context.Background(), errors.New("boom"), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var rec recorder
				r := New(rec.f)
				r.Observe(tt.ctx, tt.err)
				synctest.Wait()
				if got := rec.states(); !slices.Equal(got, tt.want) {
					t.Errorf("states = %v, want %v", got, tt.want)
				}
			})
		})
	}
}

func TestStateOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err    error
		want   fs.State
		wantOK bool
	}{
		{nil, fs.StateConnected, true},
		{fs.ErrAuth, fs.StateAuthRequired, true},
		{fs.ErrUntrusted, fs.StateTrustRequired, true},
		{fmt.Errorf("x: %w", fs.ErrNoCredentials), fs.StateAuthRequired, true},
		{fs.ErrServerChanged, fs.StateUnreachable, true},
		{context.DeadlineExceeded, fs.StateUnreachable, true},
		{syscall.ECONNRESET, fs.StateUnreachable, true},
		{fs.ErrPermission, fs.StateConnected, true},
		{fs.ErrNotExist, fs.StateConnected, true},
		{errors.ErrUnsupported, fs.StateConnected, true},
		{context.Canceled, 0, false},
		{fs.ErrClosed, 0, false},
		{errors.New("boom"), 0, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprint(tt.err), func(t *testing.T) {
			t.Parallel()
			got, ok := StateOf(tt.err)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("StateOf(%v) = %v, %v, want %v, %v", tt.err, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestFail(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want []fs.State
	}{
		{"nil", nil, nil},
		{"auth", fs.ErrAuth, []fs.State{fs.StateAuthRequired}},
		{"untrusted", fs.ErrUntrusted, []fs.State{fs.StateTrustRequired}},
		{"server changed", fs.ErrServerChanged, []fs.State{fs.StateUnreachable}},
		{"refused", syscall.ECONNREFUSED, []fs.State{fs.StateUnreachable}},
		{"not found", fs.ErrNotExist, []fs.State{fs.StateUnreachable}},
		{"unclassified", errors.New("boom"), []fs.State{fs.StateUnreachable}},
		{"canceled", fmt.Errorf("dial: %w", context.Canceled), nil},
		{"closed", fs.ErrClosed, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var rec recorder
				r := New(rec.f)
				r.Fail(tt.err)
				synctest.Wait()
				if got := rec.states(); !slices.Equal(got, tt.want) {
					t.Errorf("states = %v, want %v", got, tt.want)
				}
			})
		})
	}
}
