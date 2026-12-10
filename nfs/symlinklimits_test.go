package nfs

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/beatglow/fs/nfs/internal/proto"
)

// TestSymlinkLimits covers L1: a symlink target longer than 4096 bytes, and a
// walk that expands links into more than 4096 path components, fail with
// fs.ErrInvalid instead of being followed.
func TestSymlinkLimits(t *testing.T) {
	t.Parallel()
	f := newFake()
	link := func(target string) fnode { return fnode{typ: proto.TypeSymlink, target: target} }
	f.nodes["long-target"] = link(strings.Repeat("x", maxLinkTarget+1))
	// 583 "dir/../" pairs and a name: 4090 bytes, 1167 components.
	f.nodes["big-ok"] = link(strings.Repeat("dir/../", 583) + "hello.txt")
	// Each hop is 570 pairs plus the next link, 1141 components. Five hops
	// are 5705 components with only five links followed.
	for i := 1; i <= 5; i++ {
		next := fmt.Sprintf("walk%d", i+1)
		if i == 5 {
			next = "hello.txt"
		}
		f.nodes[fmt.Sprintf("walk%d", i)] = link(strings.Repeat("dir/../", 570) + next)
	}
	fsys := mount(t, f)

	tests := []struct {
		path    string
		want    string
		wantErr error
	}{
		{path: "big-ok", want: "hello, world\n"},
		{path: "walk4", want: "hello, world\n"}, // 3 hops, 3423 components: under the cap
		{path: "long-target", wantErr: errLongLink},
		{path: "walk1", wantErr: errLongWalk},
	}
	for _, tt := range tests {
		t.Run(tt.path[:min(len(tt.path), 12)], func(t *testing.T) {
			t.Parallel()
			got, err := fsys.ReadFile(tt.path)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || !errors.Is(err, fs.ErrInvalid) {
					t.Errorf("ReadFile(%.20q...) error = %v, want %v wrapping fs.ErrInvalid", tt.path, err, tt.wantErr)
				}
				return
			}
			if err != nil || string(got) != tt.want {
				t.Errorf("ReadFile(%.20q...) = %q, %v; want %q", tt.path, got, err, tt.want)
			}
		})
	}
}
