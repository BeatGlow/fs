package http_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	gohttp "net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/BeatGlow/fs/http/internal/idxtest"
)

// cutRanges returns an Intercept hook that cuts the body of the first n ranged
// GET requests for big.bin after the given number of bytes, with the full
// Content-Length promised, and serves the others normally.
func cutRanges(t *testing.T, n int, after int, hits *atomic.Int32) func(gohttp.ResponseWriter, *gohttp.Request) bool {
	t.Helper()
	info, err := gofs.Stat(tree(), "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	data := content(bigSize)
	return func(w gohttp.ResponseWriter, r *gohttp.Request) bool {
		if r.Method != gohttp.MethodGet || r.URL.Path != "/big.bin" || r.Header.Get("Range") == "" {
			return false
		}
		if int(hits.Add(1)) > n {
			return false
		}
		var first, last int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &first, &last); err != nil {
			return false
		}
		last = min(last, bigSize-1)
		h := w.Header()
		h.Set("ETag", idxtest.ETag(info))
		h.Set("Last-Modified", info.ModTime().UTC().Format(gohttp.TimeFormat))
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", first, last, bigSize))
		h.Set("Content-Length", strconv.Itoa(last-first+1))
		w.WriteHeader(gohttp.StatusPartialContent)
		_, _ = w.Write(data[first : first+after])
		w.(gohttp.Flusher).Flush()
		panic(gohttp.ErrAbortHandler)
	}
}

func TestReadRetry(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		cuts    int // consecutive ranged requests that are cut
		stream  bool
		wantErr error
		hits    int32
	}{
		{name: "ReadAt cut once", cuts: 1, hits: 2},
		{name: "stream cut once", cuts: 1, stream: true, hits: 2},
		{name: "ReadAt cut twice in a row", cuts: 2, wantErr: io.ErrUnexpectedEOF, hits: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var hits atomic.Int32
			f, _ := dialMem(t, idxtest.Options{Intercept: cutRanges(t, tc.cuts, 20_000, &hits)}, nil)
			file, err := f.Open("big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			want := content(bigSize)
			var got []byte
			if tc.stream {
				got, err = io.ReadAll(file)
			} else {
				got = make([]byte, bigSize)
				var n int
				n, err = file.(io.ReaderAt).ReadAt(got, 0)
				got = got[:n]
			}
			if tc.wantErr == nil {
				if err != nil && !errors.Is(err, io.EOF) || !bytes.Equal(got, want) {
					t.Errorf("read %d of %d bytes, err %v", len(got), len(want), err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if n := hits.Load(); n != tc.hits {
				t.Errorf("%d ranged requests, want %d", n, tc.hits)
			}
		})
	}
}
