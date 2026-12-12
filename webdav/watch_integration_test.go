//go:build integration

package webdav_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
)

// Neither Apache mod_dav nor the SabreDAV container implements
// sync-collection on plain file collections, so watching them must fail at
// once with an error matching errors.ErrUnsupported, which tells the caller
// to poll instead. The events themselves are tested against davtest.
func TestWatchUnsupported(t *testing.T) {
	t.Parallel()
	for _, env := range []string{"WEBDAV_TEST_URL", sabreURL} {
		t.Run(env, func(t *testing.T) {
			t.Parallel()
			f := dial(t, env, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			n := 0
			for c, err := range fs.Watch(ctx, f, ".") {
				n++
				if !errors.Is(err, errors.ErrUnsupported) {
					t.Errorf("got (%+v, %v), want an error matching errors.ErrUnsupported", c, err)
				}
			}
			if n != 1 {
				t.Errorf("got %d results, want 1", n)
			}
		})
	}
}
