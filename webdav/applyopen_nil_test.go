package webdav

import (
	"testing"

	pfs "github.com/BeatGlow/fs"
)

// TestApplyOpenL1NilOption checks that a nil Option does not panic when
// applied.
func TestApplyOpenL1NilOption(t *testing.T) {
	t.Parallel()
	var o Option
	o.ApplyOpen(&pfs.OpenConfig{})
}
