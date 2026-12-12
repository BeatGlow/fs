package errx

import (
	"errors"
	"testing"
)

var (
	errA = errors.New("a")
	errB = errors.New("b")
)

type typed struct{}

func (typed) Error() string { return "typed" }

func TestNew(t *testing.T) {
	t.Parallel()
	err := New("pkg: failed", errA, errB)
	if got := err.Error(); got != "pkg: failed" {
		t.Errorf("Error() = %q, want %q", got, "pkg: failed")
	}
	for _, target := range []error{errA, errB, err} {
		if !errors.Is(err, target) {
			t.Errorf("errors.Is(err, %v) = false, want true", target)
		}
	}
	if errors.Is(err, ErrConnLost) {
		t.Error("errors.Is(err, ErrConnLost) = true, want false")
	}
}

func TestWrap(t *testing.T) {
	t.Parallel()
	if Wrap(nil, errA) != nil {
		t.Error("Wrap(nil) != nil")
	}
	err := Wrap(typed{}, errA)
	if got := err.Error(); got != "typed" {
		t.Errorf("Error() = %q, want %q", got, "typed")
	}
	if !errors.Is(err, errA) {
		t.Error("errors.Is(err, errA) = false, want true")
	}
	var tv typed
	if !errors.As(err, &tv) {
		t.Error("errors.As(err, *typed) = false, want true")
	}
}
