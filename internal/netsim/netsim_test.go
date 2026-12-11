package netsim_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/BeatGlow/fs/internal/netsim"
)

// echoServer accepts connections on a loopback port and echoes each one.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func newProxy(t *testing.T, p netsim.Profile) *netsim.Proxy {
	t.Helper()
	px, err := netsim.New(echoServer(t), p, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = px.Close() })
	return px
}

func TestProxyEchoes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		profile netsim.Profile
		size    int
		minTime time.Duration
	}{
		{name: "plain", size: 1 << 20},
		{
			name:    "delayed",
			profile: netsim.Profile{Up: netsim.Link{Delay: 20 * time.Millisecond}, Down: netsim.Link{Delay: 20 * time.Millisecond}},
			size:    100,
			minTime: 40 * time.Millisecond,
		},
		{
			name:    "bandwidth",
			profile: netsim.Profile{Down: netsim.Link{Bandwidth: 1 << 20}},
			size:    256 << 10,
			minTime: 200 * time.Millisecond,
		},
		{
			name:    "every chunk spikes",
			profile: netsim.Profile{Down: netsim.Link{SpikeRate: 1, Spike: 30 * time.Millisecond}},
			size:    10,
			minTime: 30 * time.Millisecond,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			px := newProxy(t, tt.profile)
			c, err := net.Dial("tcp", px.Addr())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			want := make([]byte, tt.size)
			for i := range want {
				want[i] = byte(i * 13)
			}
			start := time.Now()
			go func() { _, _ = c.Write(want) }()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatal(err)
			}
			if elapsed := time.Since(start); elapsed < tt.minTime {
				t.Errorf("echo took %v, want at least %v", elapsed, tt.minTime)
			}
			if !bytes.Equal(got, want) {
				t.Error("echoed data differs")
			}
		})
	}
}

func TestProxyCut(t *testing.T) {
	t.Parallel()
	px := newProxy(t, netsim.Profile{})
	c, err := net.Dial("tcp", px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	px.Cut()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("read after Cut succeeded")
	} else if errors.Is(err, net.ErrClosed) || isTimeout(err) {
		t.Fatalf("read after Cut: %v, want the peer to close", err)
	}

	// New connections still work.
	c2, err := net.Dial("tcp", px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	if _, err := c2.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c2, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestProxyCloseWithOpenConnection(t *testing.T) {
	t.Parallel()
	px, err := netsim.New(echoServer(t), netsim.Profile{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- px.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
}

type fakeReporter map[string]float64

func (r fakeReporter) ReportMetric(n float64, unit string) { r[unit] = n }

// stepReader returns one byte per call and then io.EOF.
type stepReader struct{ left int }

func (r *stepReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	r.left--
	p[0] = 1
	return 1, nil
}

func TestStats(t *testing.T) {
	t.Parallel()
	var s netsim.Stats
	if got := s.Quantile(0.99); got != 0 {
		t.Errorf("Quantile on no reads = %v, want 0", got)
	}
	if err := s.Drain(&stepReader{left: 10}, 4); err != nil {
		t.Fatal(err)
	}
	if got := s.Bytes(); got != 10 {
		t.Errorf("Bytes = %d, want 10", got)
	}
	if s.Max() < s.Quantile(0.5) {
		t.Error("Max is below the median")
	}
	r := fakeReporter{}
	s.Report(r)
	if _, ok := r["p99-ms"]; !ok {
		t.Error("Report did not add p99-ms")
	}
	if _, ok := r["max-ms"]; !ok {
		t.Error("Report did not add max-ms")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestStatsDrainError(t *testing.T) {
	t.Parallel()
	var s netsim.Stats
	if err := s.Drain(errReader{}, 4); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Drain = %v, want io.ErrUnexpectedEOF", err)
	}
}
