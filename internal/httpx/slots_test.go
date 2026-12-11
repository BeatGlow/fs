package httpx

import (
	"context"
	"errors"
	gofs "io/fs"
	"testing"
)

func TestSlotsAcquire(t *testing.T) {
	t.Parallel()
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	closedCh := make(chan struct{})
	close(closedCh)
	tests := []struct {
		name   string
		ctx    context.Context
		closed <-chan struct{}
		full   bool
		want   error
	}{
		{name: "free slot", ctx: context.Background()},
		{name: "free slot, nil context", ctx: nil},
		{name: "free slot, ended context", ctx: ended},
		{name: "free slot, closed", ctx: context.Background(), closed: closedCh},
		{name: "full, ended context", ctx: ended, full: true, want: context.Canceled},
		{name: "full, closed", ctx: context.Background(), closed: closedCh, full: true, want: gofs.ErrClosed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := NewSlots(1)
			if tc.full {
				s.ch <- struct{}{}
			}
			if err := s.Acquire(tc.ctx, tc.closed); !errors.Is(err, tc.want) {
				t.Errorf("Acquire = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSlotsRelease(t *testing.T) {
	t.Parallel()
	s := NewSlots(1)
	if err := s.Acquire(nil, nil); err != nil { //nolint:staticcheck // nil means no cancellation
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Acquire(context.Background(), nil) }()
	s.Release()
	if err := <-done; err != nil {
		t.Errorf("Acquire after Release = %v", err)
	}
}
