package fs_test

import (
	"errors"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/http"
	"github.com/BeatGlow/fs/sftp"
	"github.com/BeatGlow/fs/smb"
	"github.com/BeatGlow/fs/webdav"
)

// TestSharedErrors checks that the shared errors match fs.ErrInvalid and
// that each protocol's ErrChanged wraps the shared one, so a caller can test
// for a changed file without knowing the protocol.
func TestSharedErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want error
	}{
		{"ErrChanged is ErrInvalid", fs.ErrChanged, fs.ErrInvalid},
		{"ErrFileTooLarge is ErrInvalid", fs.ErrFileTooLarge, fs.ErrInvalid},
		{"http.ErrChanged", http.ErrChanged, fs.ErrChanged},
		{"sftp.ErrChanged", sftp.ErrChanged, fs.ErrChanged},
		{"smb.ErrChanged", smb.ErrChanged, fs.ErrChanged},
		{"webdav.ErrChanged", webdav.ErrChanged, fs.ErrChanged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if !errors.Is(tt.err, tt.want) {
				t.Errorf("errors.Is(%v, %v) = false, want true", tt.err, tt.want)
			}
		})
	}
}
