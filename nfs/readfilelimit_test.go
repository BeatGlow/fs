package nfs

import (
	"context"
	"errors"
	gofs "io/fs"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/nfs/internal/proto"
)

// endlessBackend serves bytes from every READ and never reports EOF, whatever
// size GETATTR gave the file.
type endlessBackend struct {
	*fakeBackend
	served atomic.Int64
}

func (e *endlessBackend) Read(_ context.Context, _ proto.Handle, _ uint64, n uint32) ([]byte, bool, error) {
	n = min(n, e.maxRead)
	e.served.Add(int64(n))
	return make([]byte, n), false, nil
}

func mountOpts(t *testing.T, f *fakeBackend, opts Options) *FS {
	t.Helper()
	opts.dialBackend = dialFake(f, "4.0", "4.1", "4.2")
	fsys, err := dialOptions(t.Context(), "host", "/export", &opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fsys.Close() })
	return fsys
}

// TestReadFileStopsAtLimit covers L2: ReadFile gives up on a file that yields
// more than its reported size plus slack, or more than MaxReadFile.
func TestReadFileStopsAtLimit(t *testing.T) {
	t.Parallel()
	t.Run("server never ends the file", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.maxRead = 1 << 16
		e := &endlessBackend{fakeBackend: f}
		fsys := mountOpts(t, f, Options{})
		fsys.c.b = e
		_, err := fsys.ReadFile("hello.txt") // GETATTR says 13 bytes
		if !errors.Is(err, errBigFile) || !errors.Is(err, fs.ErrFileTooLarge) || !errors.Is(err, gofs.ErrInvalid) {
			t.Fatalf("ReadFile error = %v, want errBigFile wrapping fs.ErrFileTooLarge and fs.ErrInvalid", err)
		}
		if got, limit := e.served.Load(), int64(13+readFileSlack+1<<16); got > limit {
			t.Errorf("the server was asked for %d bytes, want at most %d", got, limit)
		}
	})
	t.Run("hard cap", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		f.nodes["exact"] = fnode{typ: proto.TypeRegular, data: strings.Repeat("x", 100)}
		f.nodes["over"] = fnode{typ: proto.TypeRegular, data: strings.Repeat("x", 101)}
		fsys := mountOpts(t, f, Options{MaxReadFile: 100})
		if got, err := fsys.ReadFile("exact"); err != nil || len(got) != 100 {
			t.Errorf("ReadFile(exact) = %d bytes, %v; want 100, nil", len(got), err)
		}
		if _, err := fsys.ReadFile("over"); !errors.Is(err, errBigFile) {
			t.Errorf("ReadFile(over) error = %v, want errBigFile", err)
		}
	})
	t.Run("growth within the slack", func(t *testing.T) {
		t.Parallel()
		f := newFake()
		fsys := mountOpts(t, f, Options{})
		// LOOKUP reports 13 bytes; the data grew to 5000 before the read.
		fsys.c.b = &growBackend{fakeBackend: f, data: strings.Repeat("g", 5000), h: "hello.txt"}
		got, err := fsys.ReadFile("hello.txt")
		if err != nil || len(got) != 5000 {
			t.Errorf("ReadFile = %d bytes, %v; want 5000, nil", len(got), err)
		}
	})
}

// growBackend serves data for handle h regardless of the size reported.
type growBackend struct {
	*fakeBackend
	data string
	h    string // handle that serves data
}

func (g *growBackend) Read(ctx context.Context, h proto.Handle, off uint64, n uint32) ([]byte, bool, error) {
	if string(h) != g.h {
		return g.fakeBackend.Read(ctx, h, off, n)
	}
	n = min(n, g.maxRead)
	start := min(int(off), len(g.data)) //nolint:gosec // test
	end := min(start+int(n), len(g.data))
	return []byte(g.data[start:end]), end == len(g.data), nil
}

func TestMaxReadFileOption(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		in      int64
		want    int64
		wantErr bool
	}{
		{"default", 0, DefaultMaxReadFile, false},
		{"explicit", 4096, 4096, false},
		{"negative", -1, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := (&Options{MaxReadFile: tt.in}).resolved()
			if (err != nil) != tt.wantErr || (err == nil && got.MaxReadFile != tt.want) {
				t.Errorf("resolved() MaxReadFile = %d, %v; want %d, error %v", got.MaxReadFile, err, tt.want, tt.wantErr)
			}
		})
	}
}
