package webdav

import (
	"bytes"
	"context"
	"errors"
	"io"
	gofs "io/fs"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

// retryContent is larger than the 256 KiB read-ahead buffer, so a sequential
// read of it takes three GET requests. Each byte differs from its neighbours'
// positions, so a retry that resumes at the wrong offset changes the content.
var retryContent = func() []byte {
	b := make([]byte, 600<<10)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}
	return b
}()

// retryFS dials a fake server holding retryContent as big.bin, on an
// in-memory listener so that it can run inside a [synctest] bubble.
func retryFS(t *testing.T, o *Options) (*FS, *davtest.Server) {
	t.Helper()
	ln := memnet.NewListener()
	tree := fstest.MapFS{"big.bin": {Data: retryContent, ModTime: fakeMod}}
	srv := davtest.NewServer(t, tree, &davtest.Options{Prefix: "/dav", Listener: ln})
	if o == nil {
		o = &Options{}
	}
	f, err := Dial(context.Background(), srv.URL(), use(o), WithTransport(ln.Transport()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv
}

// readMode is how TestReadRetry reads the file.
type readMode int

const (
	// readAll streams the file with io.ReadAll, which fills the 256 KiB
	// read-ahead buffer. A fill that fails after delivering bytes hands
	// them out and drops the error; the next Read then sends a new request.
	readAll readMode = iota

	// readDirect reads 512 KiB with one Read, which is larger than the
	// read-ahead buffer and so reports a failure to the caller.
	readDirect

	// readAt calls ReadAt for 5000 bytes at offset 300000.
	readAt
)

func TestReadRetry(t *testing.T) {
	t.Parallel()
	cut := davtest.Fault{Kind: davtest.FaultTruncate, Method: "GET", After: 100_000}
	cutTwice := cut
	cutTwice.Count = 2
	cutAgain := cut
	cutAgain.Skip = 1
	changed := davtest.Fault{Kind: davtest.FaultETagChange, Method: "GET"}
	small := davtest.Fault{Kind: davtest.FaultTruncate, Method: "GET", After: 1000}
	smallTwice := small
	smallTwice.Count = 2
	tests := []struct {
		name    string
		mode    readMode
		faults  []davtest.Fault
		wantErr error
		gets    int // GET requests the server saw
	}{
		{name: "no fault", gets: 3},
		{name: "stream cut once", faults: []davtest.Fault{cut}, gets: 4},
		{name: "stream cut, recovered, cut again", faults: []davtest.Fault{cut, cutAgain}, gets: 5},
		{name: "direct read cut once", mode: readDirect, faults: []davtest.Fault{cut}, gets: 2},
		{name: "direct read cut on two consecutive requests", mode: readDirect, faults: []davtest.Fault{cutTwice}, wantErr: io.ErrUnexpectedEOF, gets: 2},
		{name: "direct read cut, then the content changes", mode: readDirect, faults: []davtest.Fault{cut, changed}, wantErr: fs.ErrChanged, gets: 2},
		{name: "ReadAt cut once", mode: readAt, faults: []davtest.Fault{small}, gets: 2},
		{name: "ReadAt cut on two consecutive requests", mode: readAt, faults: []davtest.Fault{smallTwice}, wantErr: io.ErrUnexpectedEOF, gets: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, srv := retryFS(t, &Options{RetryTimeout: -1})
			file, err := f.Open("big.bin")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			for _, ft := range tc.faults {
				srv.Faults().Add(ft)
			}
			var got, want []byte
			switch tc.mode {
			case readAll:
				got, err = io.ReadAll(file)
				want = retryContent
			case readDirect:
				got = make([]byte, 512<<10)
				var n int
				n, err = file.Read(got)
				got, want = got[:n], retryContent[:512<<10]
			case readAt:
				const off = 300_000
				got = make([]byte, 5000)
				var n int
				n, err = file.(io.ReaderAt).ReadAt(got, off)
				got, want = got[:n], retryContent[off:off+5000]
			}
			if tc.wantErr == nil {
				if err != nil || len(got) != len(want) {
					t.Fatalf("read %d of %d bytes, err %v", len(got), len(want), err)
				}
			} else {
				var pe *gofs.PathError
				if !errors.As(err, &pe) || !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %v (%T), want a *PathError wrapping %v", err, err, tc.wantErr)
				}
				want = want[:len(got)]
			}
			if !bytes.Equal(got, want) {
				t.Error("bytes differ from the file")
			}
			if n := srv.Stats().Methods["GET"]; n != tc.gets {
				t.Errorf("%d GET requests, want %d", n, tc.gets)
			}
		})
	}
}

// TestReadRetryStall cuts a read with the stall timer: the server goes silent
// 100 KB into the body, and the retry fetches the rest.
func TestReadRetryStall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, srv := retryFS(t, &Options{RetryTimeout: -1, StallTimeout: 10 * time.Second})
		file, err := f.Open("big.bin")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStall, Method: "GET", After: 100_000})
		start := time.Now()
		got, err := io.ReadAll(file)
		if err != nil || !bytes.Equal(got, retryContent) {
			t.Fatalf("read %d bytes, err %v", len(got), err)
		}
		if d := time.Since(start); d != 10*time.Second {
			t.Errorf("recovered after %v, want one stall timeout (10s)", d)
		}
		if n := srv.Stats().Methods["GET"]; n != 4 {
			t.Errorf("%d GET requests, want 4", n)
		}
	})
}
