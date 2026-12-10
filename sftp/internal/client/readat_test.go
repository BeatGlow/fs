package client

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"

	"github.com/BeatGlow/fs/sftp/internal/sftptest"
	"github.com/BeatGlow/fs/sftp/internal/wire"
)

func TestReadAt(t *testing.T) {
	t.Parallel()
	data := content(1, 10_000)
	tests := []struct {
		name    string
		so      *sftptest.Options
		cfg     Config
		fault   *sftptest.Fault
		off     int64
		len     int
		wantN   int
		wantEOF bool
	}{
		{"whole file one chunk", nil, Config{}, nil, 0, 10_000, 10_000, false},
		{"many chunks", nil, Config{MaxReadSize: 100}, nil, 0, 10_000, 10_000, false},
		{"unaligned", nil, Config{MaxReadSize: 100}, nil, 37, 5_001, 5_001, false},
		{"smaller than chunk", nil, Config{MaxReadSize: 100}, nil, 5, 7, 7, false},
		{"exact chunk", nil, Config{MaxReadSize: 100}, nil, 100, 100, 100, false},
		{"exact end", nil, Config{MaxReadSize: 100}, nil, 9_900, 100, 100, false},
		{"runs past end", nil, Config{MaxReadSize: 100}, nil, 9_950, 500, 50, true},
		{"starts at end", nil, Config{MaxReadSize: 100}, nil, 10_000, 10, 0, true},
		{"far past end", nil, Config{MaxReadSize: 100}, nil, 1 << 40, 1000, 0, true},
		{"large buffer past end", nil, Config{MaxReadSize: 100}, nil, 9_000, 100_000, 1_000, true},
		{"window of one", nil, Config{MaxReadSize: 100, MaxInFlight: 1}, nil, 0, 10_000, 10_000, false},
		{"window of three", nil, Config{MaxReadSize: 100, MaxInFlight: 3}, nil, 0, 10_000, 10_000, false},
		{"server caps reads", &sftptest.Options{MaxRead: 64}, Config{MaxReadSize: 1000}, nil, 0, 10_000, 10_000, false},
		{"server caps reads to 1 byte", &sftptest.Options{MaxRead: 1}, Config{MaxReadSize: 64}, nil, 0, 200, 200, false},
		{"short replies", nil, Config{MaxReadSize: 1000}, &sftptest.Fault{ShortRead: 77}, 0, 10_000, 10_000, false},
		{"short replies single chunk", nil, Config{}, &sftptest.Fault{ShortRead: 333}, 11, 4_000, 4_000, false},
		{"short replies then EOF", nil, Config{MaxReadSize: 1000}, &sftptest.Fault{ShortRead: 77}, 9_000, 5_000, 1_000, true},
		{"serial server", &sftptest.Options{Serial: true}, Config{MaxReadSize: 100}, nil, 0, 10_000, 10_000, false},
		{"no limits extension", &sftptest.Options{NoLimits: true}, Config{}, nil, 0, 10_000, 10_000, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, _ := startInit(t, testFS(), tc.so, tc.cfg)
			if tc.fault != nil {
				p.b.Faults().Add(*tc.fault)
			}
			ctx, cancel := ctx5()
			defer cancel()
			h, err := p.c.Open(ctx, "/big.bin")
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, tc.len)
			n, err := p.c.ReadAt(ctx, h, buf, tc.off)
			if n != tc.wantN {
				t.Fatalf("n = %d, want %d (err %v)", n, tc.wantN, err)
			}
			if tc.wantEOF != errors.Is(err, io.EOF) || (!tc.wantEOF && err != nil) {
				t.Fatalf("err = %v, want EOF %v", err, tc.wantEOF)
			}
			if n > 0 {
				mustEqual(t, buf[:n], data[tc.off:tc.off+int64(n)])
			}
		})
	}
}

func TestReadAtDegenerate(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{})
	ctx, cancel := ctx5()
	defer cancel()
	h, err := p.c.Open(ctx, "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := p.c.ReadAt(ctx, h, nil, 0); n != 0 || err != nil {
		t.Fatalf("empty buffer: %d, %v", n, err)
	}
	if n, err := p.c.ReadAt(ctx, h, make([]byte, 4), -1); n != 0 || err == nil {
		t.Fatalf("negative offset: %d, %v", n, err)
	}
}

func TestReadAtPipelines(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{MaxReadSize: 100, MaxInFlight: 8})
	ctx, cancel := ctx5()
	defer cancel()
	h, err := p.c.Open(ctx, "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	// Delay every read a little so that overlap is certain.
	p.b.Faults().Add(sftptest.Fault{Op: wire.TypeRead, Delay: 2_000_000}) // 2ms
	buf := make([]byte, 10_000)
	if n, err := p.c.ReadAt(ctx, h, buf, 0); n != 10_000 || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	st := p.b.Stats()
	if st.MaxInFlight < 2 || st.MaxInFlight > 8 {
		t.Fatalf("server saw up to %d requests in flight, want between 2 and 8", st.MaxInFlight)
	}
	if got := st.Requests[wire.TypeRead]; got != 100 {
		t.Fatalf("%d READs, want 100 chunks", got)
	}
}

func TestReadAtError(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{MaxReadSize: 1000, MaxInFlight: 2})
	ctx, cancel := ctx5()
	defer cancel()
	h, err := p.c.Open(ctx, "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	// One of the ten chunk reads fails; the real error must win over the
	// cancellations it causes in the other workers.
	p.b.Faults().Add(sftptest.Fault{Op: wire.TypeRead, HasStatus: true, Status: wire.StatusFailure, Times: 1})
	n, err := p.c.ReadAt(ctx, h, make([]byte, 10_000), 0)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != wire.StatusFailure {
		t.Fatalf("n=%d err = %v", n, err)
	}
	if n >= 10_000 {
		t.Fatalf("n = %d on error", n)
	}
	// The client is still usable.
	if _, err := p.c.Stat(ctx, "/hello.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestReadAtConcurrent(t *testing.T) {
	t.Parallel()
	data := content(1, 10_000)
	p, _ := startInit(t, testFS(), nil, Config{MaxReadSize: 128, MaxInFlight: 16})
	ctx, cancel := ctx5()
	defer cancel()
	h, err := p.c.Open(ctx, "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			off := (i * 97) % 9_000
			buf := make([]byte, 700+i)
			n, err := p.c.ReadAt(ctx, h, buf, int64(off))
			if err != nil && !errors.Is(err, io.EOF) {
				t.Errorf("ReadAt: %v", err)
				return
			}
			if n != min(len(buf), 10_000-off) {
				t.Errorf("n = %d", n)
			}
			if string(buf[:n]) != string(data[off:off+n]) {
				t.Errorf("data mismatch at %d", off)
			}
		}()
	}
	wg.Wait()
	if st := p.b.Stats(); st.MaxInFlight > 16 {
		t.Fatalf("%d in flight with cap 16", st.MaxInFlight)
	}
}

func TestReadAtNoProgress(t *testing.T) {
	t.Parallel()
	conn := rawServer(t, func(req wire.Message, send func(wire.Message)) {
		if r, ok := req.(*wire.Read); ok {
			send(&wire.Data{Header: wire.Header{ID: r.ID}, Data: []byte{}})
		}
	})
	c := New(conn, Config{MaxReadSize: 10})
	defer func() { _ = c.Close() }()
	if _, err := c.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{5, 100} {
		if _, err := c.ReadAt(context.Background(), "h", make([]byte, size), 0); !errors.Is(err, ErrNoProgress) {
			t.Fatalf("size %d: err = %v", size, err)
		}
	}
}

func TestReadAtContextCancelled(t *testing.T) {
	t.Parallel()
	p, _ := startInit(t, testFS(), nil, Config{MaxReadSize: 100, MaxInFlight: 4})
	h, err := p.c.Open(context.Background(), "/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := p.c.ReadAt(ctx, h, make([]byte, 10_000), 0)
	if !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
