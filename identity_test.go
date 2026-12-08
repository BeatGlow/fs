package fs

import (
	"testing"
	"testing/fstest"
	"time"
)

type idInfo struct {
	FileInfo
	id, ver string
}

func (i idInfo) FileID() string  { return i.id }
func (i idInfo) Version() string { return i.ver }

func plainInfo(t *testing.T) FileInfo {
	t.Helper()
	fi, err := fstest.MapFS{"f": {Data: []byte("abc"), ModTime: time.Unix(100, 0), Mode: 0o644}}.Stat("f")
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestFileID(t *testing.T) {
	t.Parallel()
	plain := plainInfo(t)
	tests := []struct {
		name   string
		fi     FileInfo
		want   string
		wantOK bool
	}{
		{"no IdentityInfo", plain, "", false},
		{"empty id", idInfo{plain, "", "v"}, "", false},
		{"id", idInfo{plain, "42", "v"}, "42", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := FileID(tt.fi)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("FileID() = %q, %v; want %q, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestVersion(t *testing.T) {
	t.Parallel()
	plain := plainInfo(t)
	derived := Version(plain)
	if derived == "" {
		t.Fatal("Version(plain) is empty; want a derived token")
	}
	if got := Version(idInfo{plain, "1", ""}); got != derived {
		t.Errorf("Version with empty token = %q; want derived %q", got, derived)
	}
	if got := Version(idInfo{plain, "1", "etag-7"}); got != "etag-7" {
		t.Errorf("Version with token = %q; want etag-7", got)
	}
	other, err := fstest.MapFS{"f": {Data: []byte("abcd"), ModTime: time.Unix(100, 0), Mode: 0o644}}.Stat("f")
	if err != nil {
		t.Fatal(err)
	}
	if Version(other) == derived {
		t.Error("derived Version ignores size; want different tokens for different sizes")
	}
}

func TestWithFSTypePreservesIdentity(t *testing.T) {
	t.Parallel()
	plain := plainInfo(t)
	tests := []struct {
		name string
		fi   FileInfo
		kind string
	}{
		{"identity", idInfo{plain, "42", "v1"}, "nfs"},
		{"plain", plain, "memory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := WithFSType(tt.fi, tt.kind)
			if got.FSType() != tt.kind {
				t.Errorf("FSType() = %q; want %q", got.FSType(), tt.kind)
			}
			if ii, ok := tt.fi.(IdentityInfo); ok {
				gi, ok := got.(IdentityInfo)
				if !ok || gi.FileID() != ii.FileID() || gi.Version() != ii.Version() {
					t.Errorf("tagged info lost IdentityInfo: %#v", got)
				}
			} else if _, ok := got.(IdentityInfo); ok {
				t.Error("tagged plain info gained IdentityInfo")
			}
			if again := WithFSType(got, tt.kind); again != got {
				t.Error("WithFSType on an info already tagged with kind should return it unchanged")
			}
		})
	}
}
