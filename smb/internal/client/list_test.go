package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/smb/internal/session"
	"github.com/BeatGlow/fs/smb/internal/smbtest"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

// dotsPage returns a successful QUERY_DIRECTORY response with header hdr
// whose buffer holds only "." and "..", as FileIdBothDirectoryInformation
// entries ([MS-FSCC] 2.4.22).
func dotsPage(hdr []byte) []byte {
	var buf []byte
	for i, name := range []string{".", ".."} {
		u := wire.AppendUTF16(nil, name)
		e := make([]byte, 104, 112)
		binary.LittleEndian.PutUint32(e[56:], wire.AttrDirectory)
		binary.LittleEndian.PutUint32(e[60:], uint32(len(u))) //nolint:gosec // short test name
		e = append(e, u...)
		if i == 0 {
			for len(e)%8 != 0 {
				e = append(e, 0)
			}
			binary.LittleEndian.PutUint32(e[0:], uint32(len(e))) //nolint:gosec // short test entry
		}
		buf = append(buf, e...)
	}
	msg := append([]byte(nil), hdr...)
	binary.LittleEndian.PutUint32(msg[8:], 0) // STATUS_SUCCESS
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:], 9)
	binary.LittleEndian.PutUint16(body[2:], wire.HeaderSize+8)
	binary.LittleEndian.PutUint32(body[4:], uint32(len(buf))) //nolint:gosec // short test buffer
	return append(append(msg, body...), buf...)
}

// dotsForever rewrites every QUERY_DIRECTORY response in a response chain
// into a page holding only "." and "..", so a listing never ends.
func dotsForever(resp []byte) []byte {
	var parts [][]byte
	for len(resp) >= wire.HeaderSize {
		next := int(binary.LittleEndian.Uint32(resp[20:]))
		if next == 0 || next > len(resp) {
			parts = append(parts, resp)
			break
		}
		parts = append(parts, resp[:next])
		resp = resp[next:]
	}
	var out []byte
	for i, p := range parts {
		if binary.LittleEndian.Uint16(p[12:]) == smbtest.CommandQueryDirectory {
			p = dotsPage(p[:wire.HeaderSize])
		} else {
			p = append([]byte(nil), p...)
		}
		if i < len(parts)-1 {
			for len(p)%8 != 0 {
				p = append(p, 0)
			}
			binary.LittleEndian.PutUint32(p[20:], uint32(len(p))) //nolint:gosec // short test message
		} else {
			binary.LittleEndian.PutUint32(p[20:], 0)
		}
		out = append(out, p...)
	}
	return out
}

// TestListDotsForever checks that a server that answers every directory
// query with only "." and ".." cannot keep a listing going.
func TestListDotsForever(t *testing.T) {
	t.Parallel()
	tree := fstest.MapFS{"d/x": {Data: []byte("x")}}
	c, _ := newClient(t, smbtest.Options{Mutate: dotsForever}, tree)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := c.List(ctx, ".", "d"); !errors.Is(err, session.ErrProtocol) {
		t.Errorf("List = %v, want ErrProtocol", err)
	}
	h, err := c.Open(ctx, ".", "d")
	if err != nil {
		t.Fatal(err)
	}
	defer c.closeDetached(h.ID)
	if _, err := c.ListOpen(ctx, h); !errors.Is(err, session.ErrProtocol) {
		t.Errorf("ListOpen = %v, want ErrProtocol", err)
	}
	if ctx.Err() != nil {
		t.Error("the listing ran into the test's deadline")
	}
}

// TestListLimits checks the bounds of one listing: entries the client
// skips count towards MaxEntries, and the names held count towards
// MaxListBytes.
func TestListLimits(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", 200)
	tree := fstest.MapFS{}
	for i := range 10 {
		tree[fmt.Sprintf("bad/%d\\x", i)] = &fstest.MapFile{Data: []byte("x")}
		tree[fmt.Sprintf("long/%s%d", long, i)] = &fstest.MapFile{Data: []byte("x")}
	}
	tree["bad/ok"] = &fstest.MapFile{Data: []byte("x")}
	tree["empty"] = &fstest.MapFile{Mode: fs.ModeDir | 0o755}
	const longEntry = 201 + entryOverhead
	tests := []struct {
		name  string
		cfg   Config
		dir   string
		batch int
		want  int // entries; -1 for ErrTooManyEntries
	}{
		{"skipped entries within MaxEntries", Config{MaxEntries: 11}, "bad", 0, 1},
		{"skipped entries count", Config{MaxEntries: 5}, "bad", 0, -1},
		{"skipped entries count when paging", Config{MaxEntries: 5}, "bad", 2, -1},
		{"empty directory at MaxEntries 1", Config{MaxEntries: 1}, "empty", 0, 0},
		{"names within the byte budget", Config{MaxListBytes: 10 * longEntry}, "long", 0, 10},
		{"names past the byte budget", Config{MaxListBytes: 10*longEntry - 1}, "long", 0, -1},
		{"names past the byte budget when paging", Config{MaxListBytes: 3 * longEntry}, "long", 2, -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _ := newClient(t, smbtest.Options{DirBatch: tt.batch}, tree, tt.cfg)
			ents, err := c.List(t.Context(), ".", tt.dir)
			if tt.want < 0 {
				if !errors.Is(err, ErrTooManyEntries) {
					t.Errorf("List = %d entries, %v; want ErrTooManyEntries", len(ents), err)
				}
				return
			}
			if err != nil || len(ents) != tt.want {
				t.Errorf("List = %d entries, %v; want %d", len(ents), err, tt.want)
			}
		})
	}
}

// TestEntryOverheadCoversEntry guards the per-entry estimate behind
// MaxListBytes: a decoded entry, its file info and its slice slot cost
// at least 280 bytes, so a smaller figure undercounts the memory a
// listing holds.
func TestEntryOverheadCoversEntry(t *testing.T) {
	t.Parallel()
	const measured = 88 + 176 + 16 // wire.DirEntry, file info, fs.DirEntry slot
	if entryOverhead < measured {
		t.Errorf("entryOverhead = %d, want at least %d", entryOverhead, measured)
	}
}
