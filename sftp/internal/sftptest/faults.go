package sftptest

import (
	"sync"
	"time"

	"github.com/beatglow/fs/sftp/internal/wire"
)

// Fault is one fault injection rule. A request matches when Op and Path
// match; the first matching rule applies. Exactly one action field should be
// set.
type Fault struct {
	// Op restricts the rule to one request type. Zero matches every type.
	Op wire.Type

	// Path restricts the rule to requests for this SFTP path (as sent by the
	// client). For handle requests it is the path the handle was opened
	// with. Empty matches every path.
	Path string

	// Times is how many matching requests the rule applies to. Zero means
	// every matching request.
	Times int

	// Status answers with a STATUS reply carrying this code (the message is
	// "injected"). Use [Fault.HasStatus] to say it is set, because
	// [wire.StatusOK] is zero.
	Status    wire.Status
	HasStatus bool

	// Delay waits this long before handling the request, then handles it
	// normally. Delayed requests can be overtaken by later ones.
	Delay time.Duration

	// Drop closes the connection without answering.
	Drop bool

	// Hang swallows the request and never answers.
	Hang bool

	// WrongID answers with the request ID plus this offset.
	WrongID uint32

	// Oversize answers a READ with a DATA packet carrying this many bytes,
	// to exceed the client's packet limit.
	Oversize int

	// ShortRead caps the data of READ replies at this many bytes.
	ShortRead int

	// Hostile replaces NAME entries' filenames with these, for READDIR.
	Names []string
}

// Faults is a mutable, concurrency-safe list of [Fault] rules.
type Faults struct {
	mu    sync.Mutex
	rules []*rule
}

type rule struct {
	Fault
	used int
}

// Add appends a rule.
func (f *Faults) Add(r Fault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, &rule{Fault: r})
}

// Reset removes every rule.
func (f *Faults) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = nil
}

// match returns the first rule that applies to a request and counts a use.
func (f *Faults) match(op wire.Type, path string) (Fault, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.rules {
		if r.Op != 0 && r.Op != op {
			continue
		}
		if r.Path != "" && r.Path != path {
			continue
		}
		if r.Times > 0 && r.used >= r.Times {
			continue
		}
		r.used++
		return r.Fault, true
	}
	return Fault{}, false
}
