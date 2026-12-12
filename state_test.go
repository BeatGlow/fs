package fs

import (
	"context"
	"errors"
	"testing"
	"time"
)

type pingFS struct {
	FS
	err      error
	deadline bool
}

func (p *pingFS) Ping(ctx context.Context) error {
	_, p.deadline = ctx.Deadline()
	return p.err
}

func TestStateString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		s    State
		want string
	}{
		{StateConnecting, "connecting"},
		{StateConnected, "connected"},
		{StateReconnecting, "reconnecting"},
		{StateAuthRequired, "auth-required"},
		{StateTrustRequired, "trust-required"},
		{StateUnreachable, "unreachable"},
		{StateClosed, "closed"},
		{State(-1), "State(-1)"},
		{State(42), "State(42)"},
	}
	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("State(%d).String() = %q, want %q", int(tt.s), got, tt.want)
		}
	}
}

func TestPing(t *testing.T) {
	t.Parallel()
	mem := NewMemory(map[string][]byte{"d/f": []byte("x")})
	boom := errors.New("boom")
	sub := func(f FS) FS {
		s, err := Sub(f, "d")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	tests := []struct {
		name        string
		fsys        FS
		want        error
		unsupported bool
	}{
		{"not a pinger", mem, nil, true},
		{"pinger ok", &pingFS{FS: mem}, nil, false},
		{"pinger error", &pingFS{FS: mem, err: boom}, boom, false},
		{"timeout wrapper", WithTimeout(&pingFS{FS: mem, err: boom}, time.Second), boom, false},
		{"timeout wrapper of non-pinger", WithTimeout(mem, time.Second), nil, true},
		{"sub view", sub(&pingFS{FS: mem, err: boom}), boom, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := Ping(context.Background(), tt.fsys)
			if tt.unsupported {
				if !errors.Is(err, errors.ErrUnsupported) {
					t.Errorf("Ping = %v, want ErrUnsupported", err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("Ping = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestTimeoutPingDeadline(t *testing.T) {
	t.Parallel()
	p := &pingFS{FS: NewMemory(nil)}
	//nolint:staticcheck // a nil context means no deadline of the caller's own
	if err := Ping(nil, WithTimeout(p, time.Second)); err != nil {
		t.Fatal(err)
	}
	if !p.deadline {
		t.Error("Ping through WithTimeout with a nil context had no deadline")
	}
}

func TestWithStateFunc(t *testing.T) {
	t.Parallel()
	called := false
	cfg, err := NewOpenConfig("memory", WithStateFunc(func(State, error) { called = true }))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateFunc == nil {
		t.Fatal("StateFunc not set")
	}
	cfg.StateFunc(StateConnected, nil)
	if !called {
		t.Error("StateFunc did not call the function given")
	}
}
