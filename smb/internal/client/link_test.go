package client

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/smb/internal/smbtest"
)

func TestValidPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want bool
	}{
		{".", true},
		{"a/b.txt", true},
		{"ünï/cödé", true},
		{"", false},
		{"/a", false},
		{"a/../b", false},
		{`a\b`, false},
		{"a.txt:secret", false},
		{"a\x00b", false},
		{"a\xffb", false},
	}
	for _, tt := range tests {
		if got := ValidPath(tt.name); got != tt.want {
			t.Errorf("ValidPath(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestLinkConfinement follows links below a root inside the share: they
// must stay in the root, and their targets must be valid paths.
func TestLinkConfinement(t *testing.T) {
	t.Parallel()
	link := func(target string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(target), Mode: fs.ModeSymlink}
	}
	tree := fstest.MapFS{
		"music/a.txt":        {Data: []byte("a")},
		"music/sub/b.txt":    {Data: []byte("b")},
		"music/in":           link("sub/b.txt"),
		"music/sub/up":       link("../a.txt"),
		"music/out":          link("../private/x"),
		"music/sub/out":      link("../../private/x"),
		"music/ads":          link("a.txt:secret"),
		"music/wild":         link("a?.txt"),
		"music/nul":          link("a\x00.txt"),
		"private/x":          {Data: []byte("secret")},
		"alias":              link("music"),
		"deep/alias":         link("../music/sub"),
		"music/sub/dirlink":  link("."),
		"music/sub/rootlink": link("../.."),
	}
	c, _ := newClient(t, smbtest.Options{}, tree)
	tests := []struct {
		root, name string
		want       string // path opened
		err        error
	}{
		{".", "music/in", "music/sub/b.txt", nil},
		{"music", "music/in", "music/sub/b.txt", nil},
		{"music", "music/sub/up", "music/a.txt", nil},
		{"music/sub", "music/sub/up", "", ErrSymlinkEscapes},
		{".", "music/out", "private/x", nil},
		{"music", "music/out", "", ErrSymlinkEscapes},
		{"music", "music/sub/out", "", ErrSymlinkEscapes},
		{"music/sub", "music/sub/dirlink", "music/sub", nil},
		{"music/sub", "music/sub/rootlink", "", ErrSymlinkEscapes},
		{".", "music/ads", "", ErrBadSymlink},
		{".", "music/wild", "", ErrBadSymlink},
		{".", "music/nul", "", ErrBadSymlink},
		// A link in the root path moves the root to its target.
		{"alias", "alias/a.txt", "music/a.txt", nil},
		{"alias", "alias/in", "music/sub/b.txt", nil},
		{"alias", "alias/out", "", ErrSymlinkEscapes},
		{"deep/alias", "deep/alias/up", "", ErrSymlinkEscapes},
		{"deep/alias", "deep/alias/b.txt", "music/sub/b.txt", nil},
	}
	for _, tt := range tests {
		h, err := c.Open(t.Context(), tt.root, tt.name)
		if err != nil {
			if tt.err == nil || !errors.Is(err, tt.err) {
				t.Errorf("Open(%q, %q) = %v, want %v", tt.root, tt.name, err, tt.err)
			}
			continue
		}
		c.closeDetached(h.ID)
		if tt.err != nil || h.Path != tt.want {
			t.Errorf("Open(%q, %q) opened %q, want %q, %v", tt.root, tt.name, h.Path, tt.want, tt.err)
		}
	}
}
