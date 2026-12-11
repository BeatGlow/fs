package ftp

import (
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ftptest"
)

// endlessReader never ends. It records how far the buffers it was given
// reach: bytes handed out so far plus the capacity left.
type endlessReader struct {
	total int64
	reach int64
	end   int64 // the data ends here; 0 never

	// peak is the most bytes two consecutive buffers held at once: the
	// capacity before a growth plus the capacity after it.
	peak int64
	prev int64
}

func (r *endlessReader) Read(_ context.Context, p []byte) (int, error) {
	r.reach = max(r.reach, r.total+int64(cap(p)))
	if c := r.total + int64(cap(p)); c != r.prev && cap(p) > 1 { // a 1-byte p is the end probe, not a buffer
		r.peak = max(r.peak, r.prev+c)
		r.prev = c
	}
	n := len(p)
	if r.end > 0 && r.total+int64(n) >= r.end {
		n = int(r.end - r.total)
		r.total += int64(n)
		return n, io.EOF
	}
	r.total += int64(n)
	return n, nil
}

func TestReadCapped(t *testing.T) {
	t.Parallel()
	const limit = 4 << 20
	tests := []struct {
		name    string
		end     int64
		hint    int64
		wantErr error
		wantLen int64
	}{
		{name: "endless", wantErr: errOverLimit},
		{name: "one over", end: limit + 1, wantErr: errOverLimit},
		{name: "exactly the limit", end: limit, wantLen: limit},
		{name: "exactly the limit with hint", end: limit, hint: limit, wantLen: limit},
		{name: "small", end: 100, hint: 100, wantLen: 100},
		{name: "hint far too big", end: 10, hint: 1 << 40, wantLen: 10},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &endlessReader{end: tc.end}
			b, err := readCapped(context.Background(), r, limit, tc.hint, nil)
			if !errors.Is(err, tc.wantErr) || int64(len(b)) != tc.wantLen {
				t.Fatalf("readCapped = %d bytes, %v; want %d bytes, %v", len(b), err, tc.wantLen, tc.wantErr)
			}
			if r.reach > limit+1 {
				t.Errorf("buffers reached %d bytes, want at most limit+1 = %d", r.reach, limit+1)
			}
			if tc.wantErr != nil && r.total > limit+1 {
				t.Errorf("read %d bytes before failing, want at most limit+1 = %d", r.total, limit+1)
			}
		})
	}
}

// bigTree serves one file of n bytes.
func bigTree(n int) fstest.MapFS {
	return fstest.MapFS{"big": {Data: content(7, n), Mode: 0o644, ModTime: modTime}}
}

func TestListingOverLimitFails(t *testing.T) {
	t.Parallel()
	// 3 x the limit of listing lines.
	const limit = 64 << 10
	extra := make([]string, 0, 3*limit/40)
	for len(extra)*40 < 3*limit {
		extra = append(extra, "type=file;size=1;modify=20240310123456; "+strings.Repeat("n", 20)+string(rune('a'+len(extra)%26)))
	}
	srv := start(t, bigTree(10), &ftptest.Options{ExtraList: extra})
	f := dialTo(t, srv, "/", WithLimits(limit, 0, 0, 0))
	if _, err := f.ReadDir("."); !errors.Is(err, ErrTooMany) {
		t.Errorf("ReadDir of 3x maxlistbytes: error = %v, want ErrTooMany", err)
	}
}

func TestReadFileOverLimitFails(t *testing.T) {
	t.Parallel()
	// The server reports no size, so the limit is what stops the read.
	srv := start(t, bigTree(3<<20), &ftptest.Options{NoMLSD: true, NoSIZE: true, ListFormat: ftptest.ListGarbage})
	f := dialTo(t, srv, "/", WithLimits(0, 0, 0, 1<<20))
	if _, err := f.ReadFile("big"); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("ReadFile of 3x maxreadfile: error = %v, want ErrInvalid", err)
	}
}

func TestSmallFileThatGrew(t *testing.T) {
	t.Parallel()
	m := ftptest.NewMutFS(bigTree(100))
	srv := start(t, m, nil)
	f := dialTo(t, srv, "/", WithReads(0, 1000))
	file, err := f.Open("big")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	m.Set("big", &fstest.MapFile{Data: content(8, 5000), Mode: 0o644, ModTime: modTime}) // grows past SmallFile after Open
	_, err = file.Read(make([]byte, 10))
	if !errors.Is(err, fs.ErrChanged) || errors.Is(err, ErrTooMany) {
		t.Errorf("Read of a small file that grew: error = %v, want fs.ErrChanged and not ErrTooMany", err)
	}
}

func TestReadCappedPeak(t *testing.T) {
	t.Parallel()
	const limit = 4 << 20
	tests := []struct {
		name string
		end  int64
		hint int64
	}{
		{name: "endless"},
		{name: "understated hint", hint: 1000},
		{name: "exactly the limit", end: limit},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &endlessReader{end: tc.end}
			_, _ = readCapped(context.Background(), r, limit, tc.hint, nil)
			if want := int64(limit + limit/2 + 2); r.peak > want {
				t.Errorf("two buffers held %d bytes at once, want at most %d", r.peak, want)
			}
		})
	}
}
