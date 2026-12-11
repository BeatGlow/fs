// Package netsim puts a slow, lossy link between a client and a test server.
//
// A [Proxy] listens on a loopback TCP port and forwards every connection to
// a target address. Each direction delays the data by a fixed one-way
// latency, limits it to a bandwidth, and now and then holds it back longer,
// the way a lost segment waits for a TCP retransmission on a lossy Wi-Fi
// link. [Proxy.Cut] drops every open connection, for measuring how long a
// client stalls while it reconnects.
//
// Benchmarks use it with real sockets and real time. Code inside a
// [testing/synctest] bubble uses package memnet instead.
//
// The package is for test code only.
package netsim

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"
)

// chunkSize is the most bytes one read from a connection forwards at once.
const chunkSize = 32 << 10

// queueLen is how many chunks a direction holds in flight before it stops
// reading from its source.
const queueLen = 256

// Link describes one direction of the simulated link. The zero Link forwards
// data unchanged.
type Link struct {
	// Delay is the one-way latency added to every chunk.
	Delay time.Duration

	// Bandwidth caps the rate in bytes per second. Zero means no cap.
	Bandwidth int64

	// SpikeRate is the chance, from 0 to 1, that a chunk is held back by
	// Spike on top of Delay. Later chunks wait behind it, as they do behind
	// a retransmitted segment.
	SpikeRate float64

	// Spike is the extra delay of a held-back chunk.
	Spike time.Duration
}

// Profile is a named pair of links, client to server and back.
type Profile struct {
	// Name labels the profile in benchmark names.
	Name string

	// Up is the direction from the client to the server.
	Up Link

	// Down is the direction from the server to the client.
	Down Link
}

// Profiles are the links streaming benchmarks run over: a quiet LAN (0.5 ms
// round trip), a busy Wi-Fi link (20 ms round trip) that loses about one
// segment in a hundred, and a poor one (20 ms round trip, 1 MiB/s) that loses
// one in twenty-five. A loss costs a 200 or 300 ms retransmission wait. The Wi-Fi bandwidths are what an 802.11n client
// gets a few rooms away from the access point.
var Profiles = []Profile{
	{
		Name: "lan",
		Up:   Link{Delay: 250 * time.Microsecond},
		Down: Link{Delay: 250 * time.Microsecond},
	},
	{
		Name: "wifi",
		Up:   Link{Delay: 10 * time.Millisecond, Bandwidth: 5 << 20, SpikeRate: 0.01, Spike: 200 * time.Millisecond},
		Down: Link{Delay: 10 * time.Millisecond, Bandwidth: 5 << 20, SpikeRate: 0.01, Spike: 200 * time.Millisecond},
	},
	{
		Name: "poor-wifi",
		Up:   Link{Delay: 10 * time.Millisecond, Bandwidth: 1 << 20, SpikeRate: 0.04, Spike: 300 * time.Millisecond},
		Down: Link{Delay: 10 * time.Millisecond, Bandwidth: 1 << 20, SpikeRate: 0.04, Spike: 300 * time.Millisecond},
	},
}

// Proxy forwards loopback TCP connections to a target over simulated links.
type Proxy struct {
	ln      net.Listener
	target  string
	profile Profile
	seed    uint64

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	n      uint64
	closed bool
	wg     sync.WaitGroup
}

// New starts a proxy to target, the "host:port" of a TCP server, over the
// links of p. Spikes are drawn from a generator seeded with seed, so a run
// can be repeated.
func New(target string, p Profile, seed uint64) (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	px := &Proxy{ln: ln, target: target, profile: p, seed: seed, conns: map[net.Conn]struct{}{}}
	px.wg.Go(px.serve)
	return px, nil
}

// Addr returns the "host:port" clients dial instead of the target.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Cut closes every open connection, on both sides. The proxy keeps
// accepting new ones.
func (p *Proxy) Cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns {
		_ = c.Close()
	}
	clear(p.conns)
}

// Close stops the proxy, closes its connections and waits for its
// goroutines.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	err := p.ln.Close()
	p.Cut()
	p.wg.Wait()
	return err
}

func (p *Proxy) serve() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		server, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = client.Close()
			continue
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			_ = client.Close()
			_ = server.Close()
			return
		}
		p.conns[client] = struct{}{}
		p.conns[server] = struct{}{}
		p.n++
		seed := p.seed + 2*p.n
		p.mu.Unlock()
		p.wg.Go(func() { p.pipe(server, client, p.profile.Up, seed) })
		p.wg.Go(func() { p.pipe(client, server, p.profile.Down, seed+1) })
	}
}

// chunk is data waiting to be written at due.
type chunk struct {
	data []byte
	due  time.Time
}

// pipe copies src to dst over l until either side fails, then closes both.
func (p *Proxy) pipe(dst, src net.Conn, l Link, seed uint64) {
	defer p.drop(dst, src)
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // repeatable test spikes, not secrets
	q := make(chan chunk, queueLen)
	go func() {
		defer close(q)
		var last time.Time
		for {
			buf := make([]byte, chunkSize)
			n, err := src.Read(buf)
			if n > 0 {
				due := time.Now().Add(l.Delay)
				if l.SpikeRate > 0 && rng.Float64() < l.SpikeRate {
					due = due.Add(l.Spike)
				}
				if due.Before(last) {
					due = last
				}
				last = due
				q <- chunk{data: buf[:n], due: due}
			}
			if err != nil {
				return
			}
		}
	}()
	var next time.Time // when the bandwidth cap lets the next byte go
	for c := range q {
		at := c.due
		if l.Bandwidth > 0 {
			if next.After(at) {
				at = next
			}
			start := at
			if now := time.Now(); now.After(start) {
				start = now
			}
			next = start.Add(time.Duration(int64(len(c.data)) * int64(time.Second) / l.Bandwidth))
			at = next
		}
		if d := time.Until(at); d > 0 {
			time.Sleep(d)
		}
		if _, err := dst.Write(c.data); err != nil {
			_ = src.Close()
			for c := range q { // drain so the reader can exit
				_ = c
			}
			return
		}
	}
}

// drop closes both connections and forgets them.
func (p *Proxy) drop(a, b net.Conn) {
	_ = a.Close()
	_ = b.Close()
	p.mu.Lock()
	delete(p.conns, a)
	delete(p.conns, b)
	p.mu.Unlock()
}

// Stats collects the duration of each read in a stream.
type Stats struct {
	reads []time.Duration
	bytes int64
}

// Read reads from r into p, recording how long the call took.
func (s *Stats) Read(r io.Reader, p []byte) (int, error) {
	start := time.Now()
	n, err := r.Read(p)
	s.reads = append(s.reads, time.Since(start))
	s.bytes += int64(n)
	return n, err
}

// Drain reads r to the end in reads of size bytes, recording each. It
// returns the first error other than io.EOF.
func (s *Stats) Drain(r io.Reader, size int) error {
	p := make([]byte, size)
	for {
		_, err := s.Read(r, p)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Quantile returns the q-quantile (0 to 1) of the recorded read durations,
// or 0 when nothing was recorded.
func (s *Stats) Quantile(q float64) time.Duration {
	if len(s.reads) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), s.reads...)
	slices.Sort(sorted)
	i := int(q * float64(len(sorted)-1))
	return sorted[i]
}

// Max returns the longest recorded read.
func (s *Stats) Max() time.Duration { return s.Quantile(1) }

// Bytes returns the bytes read so far.
func (s *Stats) Bytes() int64 { return s.bytes }

// Reporter is the part of [testing.B] that [Stats.Report] needs.
type Reporter interface {
	ReportMetric(n float64, unit string)
}

// Report adds the p99 and maximum read latency in milliseconds to a
// benchmark's results.
func (s *Stats) Report(b Reporter) {
	b.ReportMetric(float64(s.Quantile(0.99))/float64(time.Millisecond), "p99-ms")
	b.ReportMetric(float64(s.Max())/float64(time.Millisecond), "max-ms")
}
