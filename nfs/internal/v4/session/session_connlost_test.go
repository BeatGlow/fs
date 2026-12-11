package session

import (
	"errors"
	"fmt"
	"testing"

	"github.com/BeatGlow/fs/internal/errx"
)

func TestErrConnLostMatchesShared(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
	}{
		{"sentinel", ErrConnLost},
		{"wrapped", fmt.Errorf("%w: read: EOF", ErrConnLost)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !errors.Is(tt.err, ErrConnLost) || !errors.Is(tt.err, errx.ErrConnLost) {
				t.Errorf("errors.Is(%v, ...) lost a sentinel", tt.err)
			}
		})
	}
	if got := ErrConnLost.Error(); got != "session: connection lost" {
		t.Errorf("text = %q", got)
	}
}
