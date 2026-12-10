package v4_test

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/nfs/internal/nfstest"
	"github.com/BeatGlow/fs/nfs/internal/proto"
	v4 "github.com/BeatGlow/fs/nfs/internal/v4"
)

// listAll pages through dir with ReadDir and returns the names in order.
func listAll(t *testing.T, c *v4.Client, dir proto.Handle) []string {
	t.Helper()
	var (
		names  []string
		cookie uint64
		verf   [8]byte
	)
	for range 50 {
		ents, next, eof, err := c.ReadDir(t.Context(), dir, cookie, verf, 32<<10)
		if err != nil {
			t.Fatalf("ReadDir(cookie %d): %v", cookie, err)
		}
		for _, e := range ents {
			names = append(names, e.Name)
		}
		if eof {
			return names
		}
		if len(ents) == 0 {
			t.Fatalf("ReadDir(cookie %d) returned no entries and no EOF", cookie)
		}
		cookie, verf = ents[len(ents)-1].Cookie, next
	}
	t.Fatal("listing did not end")
	return nil
}

// TestReadDirDropsInvalidNames covers M4: names a client must not act on
// are dropped from a listing, however the server places them.
func TestReadDirDropsInvalidNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		rename map[string]string
		perRep int // entries per READDIR reply
		want   []string
	}{
		{
			name:   "empty, slash, NUL, dot and dotdot",
			rename: map[string]string{"b": "", "c": "x/y", "d": "n\x00ul", "e": ".", "f": ".."},
			want:   []string{"a", "g"},
		},
		{
			name:   "repeated name in one page",
			rename: map[string]string{"c": "a", "e": "a"},
			want:   []string{"a", "b", "d", "f", "g"},
		},
		{
			name:   "last entries of the page are dropped",
			rename: map[string]string{"f": "..", "g": "bad/name"},
			want:   []string{"a", "b", "c", "d", "e"},
		},
		{
			name:   "a whole page of invalid names",
			rename: map[string]string{"a": "", "b": "/", "c": "."},
			perRep: 3,
			want:   []string{"d", "e", "f", "g"},
		},
	}
	for _, tt := range tests {
		for _, version := range allVersions {
			t.Run(strings.ReplaceAll(tt.name, " ", "_")+"/"+version, func(t *testing.T) {
				t.Parallel()
				fsys := fstest.MapFS{}
				for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
					fsys["dir/"+n] = &fstest.MapFile{Data: []byte(n)}
				}
				faults := new(nfstest.Faults)
				srv := nfstest.NewServer(t, fsys, &nfstest.Options{Faults: faults, ReaddirMax: tt.perRep})
				c := mustDial(t, srv, version, nil)
				root, _ := c.Root(t.Context())
				ents, err := c.LookupPath(t.Context(), root.Handle, []string{"dir"})
				if err != nil {
					t.Fatal(err)
				}
				faults.RenameDirEntries(tt.rename)
				if got := listAll(t, c, ents[0].Handle); !slices.Equal(got, tt.want) {
					t.Errorf("listing = %q, want %q", got, tt.want)
				}
			})
		}
	}
}
