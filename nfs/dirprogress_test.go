package nfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"

	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// scriptDir answers ReadDir from page and cancels the call context after
// maxCalls pages, so an unguarded paging loop fails the test instead of
// hanging it.
type scriptDir struct {
	*fakeBackend
	page     func(call, cookie uint64) ([]proto.DirEntry, bool)
	maxCalls uint64
	cancel   context.CancelFunc
	calls    uint64
}

func (s *scriptDir) ReadDir(ctx context.Context, _ proto.Handle, cookie uint64, verf [8]byte, _ uint32) ([]proto.DirEntry, [8]byte, bool, error) {
	s.calls++
	if s.calls > s.maxCalls {
		s.cancel()
	}
	if err := ctx.Err(); err != nil {
		return nil, verf, false, err
	}
	ents, eof := s.page(s.calls, cookie)
	return ents, verf, eof, nil
}

func dirEnt(name string, cookie uint64) proto.DirEntry {
	a := proto.Attr{Type: proto.TypeRegular}
	return proto.DirEntry{Name: name, Cookie: cookie, Attr: &a}
}

// TestReadDirNoProgress covers H1: a server that repeats a cookie or a page,
// or never ends the listing, makes ReadDir fail instead of looping forever.
func TestReadDirNoProgress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		page    func(call, cookie uint64) ([]proto.DirEntry, bool)
		limits  dirLimits
		wantErr error
	}{
		{
			name:    "same cookie and page every time",
			page:    func(uint64, uint64) ([]proto.DirEntry, bool) { return []proto.DirEntry{dirEnt("a", 7)}, false },
			wantErr: io.ErrNoProgress,
		},
		{
			name: "cookie does not advance past the start cookie",
			page: func(call, _ uint64) ([]proto.DirEntry, bool) {
				return []proto.DirEntry{dirEnt(fmt.Sprint("f", call), 0)}, false
			},
			wantErr: io.ErrNoProgress,
		},
		{
			name: "cookies alternate between two values",
			page: func(call, _ uint64) ([]proto.DirEntry, bool) {
				return []proto.DirEntry{dirEnt(fmt.Sprint("f", call), call%2+1)}, false
			},
			wantErr: io.ErrNoProgress,
		},
		{
			name: "fresh cookies but the same names",
			page: func(call, _ uint64) ([]proto.DirEntry, bool) {
				return []proto.DirEntry{dirEnt("a", call), dirEnt("b", call+1000)}, false
			},
			wantErr: io.ErrNoProgress,
		},
		{
			name: "endless fresh entries hit the entry cap",
			page: func(call, _ uint64) ([]proto.DirEntry, bool) {
				return []proto.DirEntry{dirEnt(fmt.Sprint("f", call), call)}, false
			},
			limits:  dirLimits{entries: 10, pages: 1 << 20},
			wantErr: errDirLimit,
		},
		{
			name: "endless pages hit the page cap",
			page: func(call, _ uint64) ([]proto.DirEntry, bool) {
				return []proto.DirEntry{dirEnt(fmt.Sprint("f", call), call)}, false
			},
			limits:  dirLimits{entries: 1 << 20, pages: 10},
			wantErr: errDirLimit,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFake()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sd := &scriptDir{fakeBackend: f, page: tt.page, maxCalls: 100, cancel: cancel}
			fsys := mount(t, f)
			fsys.c.b = sd
			if tt.limits != (dirLimits{}) {
				fsys.c.dirLimits = tt.limits
			}
			d, err := fsys.Open("dir")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck // test
			_, err = d.(*File).ReadDirContext(ctx, -1)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadDir(-1) error = %v after %d pages, want %v", err, sd.calls, tt.wantErr)
			}
			if sd.calls > 20 {
				t.Errorf("ReadDir asked for %d pages before giving up, want a handful", sd.calls)
			}
			if errors.Is(tt.wantErr, errDirLimit) && !errors.Is(err, fs.ErrInvalid) {
				t.Errorf("limit error %v does not match fs.ErrInvalid", err)
			}
		})
	}
}

// TestReadDirRestartMayRepeatNames checks that the no-new-entries guard does
// not fire for the all-duplicate pages that follow a legitimate restart.
func TestReadDirRestartMayRepeatNames(t *testing.T) {
	t.Parallel()
	f := newFake()
	f.pageSize = 2
	stale := &proto.StatusError{Version: "4.0", Op: "READDIR", Status: proto.StatusNotSame}
	sd := &staleDir{fakeBackend: f, fail: func(c int) error { return failOn(c, stale, 3) }}
	fsys := mount(t, f)
	fsys.c.b = sd
	ents, err := fsys.ReadDir("dir")
	if err != nil {
		t.Fatalf("ReadDir(dir) after a restart: %v", err)
	}
	if len(ents) != 5 {
		t.Errorf("ReadDir(dir) listed %d entries, want 5", len(ents))
	}
}
