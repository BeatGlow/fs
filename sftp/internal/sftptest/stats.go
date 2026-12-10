package sftptest

import (
	"maps"
	"sync"

	"github.com/BeatGlow/fs/sftp/internal/wire"
)

// Stats is a snapshot of what the server has seen.
type Stats struct {
	// Requests counts requests by packet type, including types the server
	// does not implement.
	Requests map[wire.Type]int

	// Conns is the number of SSH connections that completed the handshake
	// (zero for a bare [Backend]); Sessions the number of SFTP sessions
	// served; AuthFailures the failed password and key attempts.
	Conns        int
	Sessions     int
	AuthFailures int

	// OpenHandles is the number of handles open now, MaxHandles the most
	// open at once.
	OpenHandles int
	MaxHandles  int

	// BytesRead is the total of file data sent in DATA replies.
	BytesRead int64

	// MaxInFlight is the most requests being handled at once.
	MaxInFlight int
}

// Total returns the number of requests of all types.
func (s Stats) Total() int {
	n := 0
	for _, c := range s.Requests {
		n += c
	}
	return n
}

type stats struct {
	mu       sync.Mutex
	s        Stats
	inFlight int
}

func (s *stats) request(t wire.Type) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.s.Requests == nil {
		s.s.Requests = make(map[wire.Type]int)
	}
	s.s.Requests[t]++
	s.inFlight++
	s.s.MaxInFlight = max(s.s.MaxInFlight, s.inFlight)
}

func (s *stats) done() {
	s.mu.Lock()
	s.inFlight--
	s.mu.Unlock()
}

func (s *stats) add(f func(*Stats)) {
	s.mu.Lock()
	f(&s.s)
	s.mu.Unlock()
}

func (s *stats) snapshot() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.s
	out.Requests = maps.Clone(s.s.Requests)
	return out
}
