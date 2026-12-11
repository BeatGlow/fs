package ftp

import (
	"testing"
	"testing/synctest"

	"github.com/BeatGlow/fs"
)

// TestNilContext: a nil context means no cancellation, so Dial and
// fs.Open connect instead of panicking in the login's WithTimeout.
func TestNilContext(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		open func(url string, opt fs.OpenOption) (fs.FS, error)
	}{
		{name: "Dial", open: func(url string, opt fs.OpenOption) (fs.FS, error) {
			return Dial(nil, url, opt) //nolint:staticcheck // a nil context is valid by contract
		}},
		{name: "fs.Open", open: func(url string, opt fs.OpenOption) (fs.FS, error) {
			return fs.Open(nil, url, opt) //nolint:staticcheck // a nil context is valid by contract
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv, dial := memStart(t, testTree(), nil)
				f, err := tc.open(urlFor(srv, "ftp", "/", ""), dial)
				if err != nil {
					t.Fatalf("open with a nil context: %v", err)
				}
				defer func() { _ = f.(interface{ Close() error }).Close() }()
				if got, err := fs.ReadFile(f, "hello.txt"); err != nil || string(got) != "hello, world\n" {
					t.Errorf("ReadFile = %q, %v", got, err)
				}
			})
		})
	}
}
