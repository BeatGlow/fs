package all_test

import (
	"slices"
	"testing"

	"github.com/BeatGlow/fs"
	_ "github.com/BeatGlow/fs/all"
)

func TestKinds(t *testing.T) {
	t.Parallel()
	want := []string{
		"file", "ftp", "ftps", "http", "https", "memory", "nfs",
		"sftp", "smb", "upnp", "webdav", "webdavs",
	}
	if got := fs.Kinds(); !slices.Equal(got, want) {
		t.Errorf("fs.Kinds() = %q, want %q", got, want)
	}
}
