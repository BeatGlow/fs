package session

import (
	"context"
	"errors"
	"sync"
)

// ErrSequencerClosed is returned by [Sequencer.Acquire] after
// [Sequencer.Close] and when no live slot is left.
var ErrSequencerClosed = errors.New("session: sequencer closed")

// ErrNoSlots reports that every slot of the table was retired. The session
// needs to be re-created.
var ErrNoSlots = errors.New("session: no usable slots left")

// Outcome tells [Sequencer.Release] what happened to a request, which
// decides the slot's next sequence ID.
type Outcome int

const (
	// Advance means the server executed SEQUENCE successfully, so the
	// sequence ID is consumed. The next request on the slot uses seq+1.
	Advance Outcome = iota

	// Keep means SEQUENCE failed with an error. RFC 8881 section 2.10.6.1.2
	// says the server leaves the slot untouched, so the next request
	// reuses the same sequence ID.
	Keep

	// Unknown means no reply arrived: so the server may or may not have seen the
	// request. The slot is flagged and the next user must probe it first
	// (see [Slot.Uncertain]).
	Unknown

	// Retire means the slot's state is out of sync and cannot be repaired. It
	// is never handed out again by this [Sequencer].
	Retire
)

// Slot is a slot reserved by [Sequencer.Acquire]. It belongs to the caller
// until it is passed to [Sequencer.Release].
type Slot struct {
	ID uint32

	// Seq is the sequence ID to send.
	Seq uint32

	// Highest is the highest slot ID in use, this one included.
	Highest uint32

	// Uncertain reports that an earlier request on this slot got no reply.
	// Send a SEQUENCE-only probe with the same Seq before anything else.
	Uncertain bool
}

type slotState struct {
	seq       uint32 // last consumed sequence ID; 0 before first use
	busy      bool
	retired   bool
	uncertain bool
}

// Sequencer is the client side slot table of one session: a bounded set of
// slots, each with a sequence ID, handed out to concurrent callers. It is
// safe for concurrent use.
//
// Slots are handed out lowest ID first so that the highest slot in use
// stays small, which lets the server shrink the table. The usable size
// follows the target the server reports in SEQUENCE replies.
type Sequencer struct {
	mu     sync.Mutex
	slots  []slotState
	target int           // usable slots: IDs below target may be handed out
	wake   chan struct{} // closed and replaced whenever a waiter may proceed
	closed bool
}

// NewSequencer returns a table with n slots, all usable. n below one is
// treated as one.
func NewSequencer(n int) *Sequencer {
	n = max(n, 1)
	return &Sequencer{slots: make([]slotState, n), target: n, wake: make(chan struct{})}
}

// broadcast wakes every waiter. The caller holds q.mu.
func (q *Sequencer) broadcast() {
	close(q.wake)
	q.wake = make(chan struct{})
}

// Acquire reserves a slot, waiting for one to be released if all usable
// slots are busy. It returns early with ctx's error, or with
// [ErrSequencerClosed] or [ErrNoSlots].
func (q *Sequencer) Acquire(ctx context.Context) (Slot, error) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return Slot{}, ErrSequencerClosed
		}
		if err := ctx.Err(); err != nil {
			q.mu.Unlock()
			return Slot{}, err
		}
		live, free := 0, -1
		highest := -1
		for i := range q.slots {
			s := &q.slots[i]
			if s.retired {
				continue
			}
			rank := live
			live++
			if s.busy {
				highest = i
			} else if free < 0 && rank < q.target {
				free = i
			}
		}
		if live == 0 {
			q.mu.Unlock()
			return Slot{}, ErrNoSlots
		}
		if free >= 0 {
			s := &q.slots[free]
			s.busy = true
			sl := Slot{ID: uint32(free), Seq: nextSeq(s.seq), Highest: uint32(max(highest, free)), Uncertain: s.uncertain} //nolint:gosec // bounded by the slot count
			if s.uncertain {
				sl.Seq = s.seq // the probe repeats the unanswered ID
			}
			q.mu.Unlock()
			return sl, nil
		}
		wake := q.wake
		q.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return Slot{}, ctx.Err()
		}
	}
}

// nextSeq returns the sequence ID after s. Zero is used on wrap-around, as
// the RFC requires.
func nextSeq(s uint32) uint32 { return s + 1 }

// Release returns sl to the table. outcome says how to treat its sequence
// ID. Releasing a slot twice is a programming error and is ignored.
func (q *Sequencer) Release(sl Slot, outcome Outcome) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if int(sl.ID) >= len(q.slots) || !q.slots[sl.ID].busy {
		return
	}
	s := &q.slots[sl.ID]
	s.busy = false
	switch outcome {
	case Advance:
		s.seq = sl.Seq
		s.uncertain = false
	case Keep:
		// Nothing changes. An uncertain slot stays so, because the probe
		// has not reached a verdict.
	case Unknown:
		s.seq = sl.Seq
		s.uncertain = true
	case Retire:
		s.retired = true
	}
	if !s.retired && q.rank(int(sl.ID)) >= q.target {
		// The server dropped this slot: its state starts over if it comes
		// back (RFC 8881 section 2.10.6.1: first use sends sequence ID 1).
		*s = slotState{}
	}
	q.broadcast()
}

// rank returns how many live slots precede slot id. A slot is usable when
// its rank is below the target. The caller holds q.mu.
func (q *Sequencer) rank(id int) int {
	r := 0
	for i := 0; i < id; i++ {
		if !q.slots[i].retired {
			r++
		}
	}
	return r
}

// SetTarget sets the number of usable slots, as granted by the server in
// target_highest_slotid+1. It is clamped to between one and the table
// size. Idle slots above the new target start over at sequence ID zero;
// busy ones are reset when released.
func (q *Sequencer) SetTarget(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n = min(max(n, 1), len(q.slots))
	if n == q.target {
		return
	}
	q.target = n
	rank := 0
	for i := range q.slots {
		s := &q.slots[i]
		if s.retired {
			continue
		}
		if rank >= n && !s.busy {
			*s = slotState{}
		}
		rank++
	}
	q.broadcast()
}

// Target returns the number of usable slots.
func (q *Sequencer) Target() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.target
}

// Size returns the table size chosen at creation.
func (q *Sequencer) Size() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.slots)
}

// Live returns the number of slots that are not retired.
func (q *Sequencer) Live() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for i := range q.slots {
		if !q.slots[i].retired {
			n++
		}
	}
	return n
}

// Close makes every current and future [Sequencer.Acquire] fail with
// [ErrSequencerClosed]. It is safe to call more than once.
func (q *Sequencer) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		q.broadcast()
	}
}
