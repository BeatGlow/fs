//go:build integration

package sftp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/sftp"
)

// delayConn delays everything it reads by latency, as a link with that
// round-trip time would (the delay applies on the way back from the
// server, which is where a request waits for its answer). Data keeps
// its order and its rate: a reader goroutine stamps each chunk on arrival and
// Read hands it out once the stamp plus latency has passed.
type delayConn struct {
	net.Conn

	latency time.Duration
	chunks  chan delayedChunk
	closing chan struct{}
	once    sync.Once
	rest    []byte
	err     error
}

type delayedChunk struct {
	data []byte
	at   time.Time
	err  error
}

func newDelayConn(c net.Conn, latency time.Duration) *delayConn {
	d := &delayConn{Conn: c, latency: latency, chunks: make(chan delayedChunk, 1024), closing: make(chan struct{})}
	go d.pump()
	return d
}

func (d *delayConn) pump() {
	for {
		buf := make([]byte, 32<<10)
		n, err := d.Conn.Read(buf)
		select {
		case d.chunks <- delayedChunk{data: buf[:n], at: time.Now().Add(d.latency), err: err}:
		case <-d.closing:
			return
		}
		if err != nil {
			return
		}
	}
}

func (d *delayConn) Read(p []byte) (int, error) {
	for len(d.rest) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		var c delayedChunk
		select {
		case c = <-d.chunks:
		case <-d.closing:
			return 0, net.ErrClosed
		}
		time.Sleep(time.Until(c.at))
		d.rest, d.err = c.data, c.err
	}
	n := copy(p, d.rest)
	d.rest = d.rest[n:]
	return n, nil
}

func (d *delayConn) Close() error {
	d.once.Do(func() { close(d.closing) })
	return d.Conn.Close()
}

// dialDelayed returns an option that dials with a one-way delay on reads.
func dialDelayed(latency time.Duration) fs.OpenOption {
	return sftp.WithDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if latency == 0 {
			return c, nil
		}
		return newDelayConn(c, latency), nil
	})
}

// copyBig copies big.bin through a new file system made with opts and
// returns its checksum and the time the copy took (dial and open excluded).
func copyBig(t *testing.T, e env, opts ...fs.OpenOption) (string, time.Duration, int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	all := append([]fs.OpenOption{sftp.WithIdentity(e.key), sftp.WithKnownHosts(e.knownHosts)}, opts...)
	f, err := sftp.Dial(ctx, e.url(""), all...)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer func() { _ = f.Close() }()
	file, err := f.OpenContext(ctx, "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	start := time.Now()
	n, err := io.Copy(h, fs.NewReader(ctx, file))
	took := time.Since(start)
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	return hex.EncodeToString(h.Sum(nil)), took, n
}

func mbps(n int64, d time.Duration) float64 { return float64(n) / (1 << 20) / d.Seconds() }

// TestIntegrationThroughput compares a copy with the default pipelining
// (32 requests in flight) with a window of one request, which is what
// WithConnLimits(1, 0) gives: MaxInFlight has no lower setting. It runs
// only when SFTP_TEST_THROUGHPUT=1.
//
// On loopback the round trip is so short that the two can come close, so the
// test adds a 10 ms delay to the link (delayConn) and requires pipelining to be
// at least twice as fast as the window of one. With 10 ms and 256 KiB reads a
// window of one cannot move a 5 MiB file in under about 0.2 s while 32 in
// flight need a handful of round trips; a factor of two leaves a wide margin.
// The same copy without delay is only logged. Both reads must give the same
// SHA-256, and it must be the one in big.bin.sha256.
func TestIntegrationThroughput(t *testing.T) {
	if os.Getenv("SFTP_TEST_THROUGHPUT") != "1" {
		t.Skip("SFTP_TEST_THROUGHPUT is not 1")
	}
	e := testEnv(t)
	if e.key == "" || e.knownHosts == "" {
		t.Skip("SFTP_TEST_KEY and SFTP_TEST_KNOWN_HOSTS are not set")
	}
	want := bigHash(t, dialKey(t, ""))

	const latency = 10 * time.Millisecond
	tests := []struct {
		name    string
		latency time.Duration
		strict  bool
	}{
		{"loopback", 0, false},
		{"10ms", latency, true},
	}
	for _, tt := range tests {
		pipeSum, pipe, size := copyBig(t, e, dialDelayed(tt.latency))
		oneSum, one, _ := copyBig(t, e, dialDelayed(tt.latency), sftp.WithConnLimits(1, 0))
		t.Logf("%s: pipelined %.1f MB/s (%v), window 1: %.1f MB/s (%v), speedup %.1fx",
			tt.name, mbps(size, pipe), pipe, mbps(size, one), one, float64(one)/float64(pipe))
		if pipeSum != want || oneSum != want {
			t.Fatalf("%s: sha256 pipelined %s, window 1 %s, want %s", tt.name, pipeSum, oneSum, want)
		}
		if tt.strict && one < 2*pipe {
			t.Errorf("%s: pipelined copy took %v, window 1 took %v; want pipelined at least twice as fast", tt.name, pipe, one)
		}
	}
}
