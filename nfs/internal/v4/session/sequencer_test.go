package session

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func mustAcquire(t *testing.T, q *Sequencer) Slot {
	t.Helper()
	sl, err := q.Acquire(t.Context())
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	return sl
}

func TestSequencerOutcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		outcome     Outcome
		wantSeq     uint32 // sequence ID of the next Acquire of the same slot
		wantUncert  bool
		wantRetired bool
	}{
		{name: "advance", outcome: Advance, wantSeq: 2},
		{name: "keep", outcome: Keep, wantSeq: 1},
		{name: "unknown", outcome: Unknown, wantSeq: 1, wantUncert: true},
		{name: "retire", outcome: Retire, wantRetired: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q := NewSequencer(2)
			first := mustAcquire(t, q)
			if first.ID != 0 || first.Seq != 1 || first.Highest != 0 || first.Uncertain {
				t.Fatalf("first Acquire = %+v, want slot 0 seq 1 highest 0", first)
			}
			q.Release(first, tt.outcome)
			if tt.wantRetired {
				if got := q.Live(); got != 1 {
					t.Errorf("Live() = %d, want 1", got)
				}
				if next := mustAcquire(t, q); next.ID != 1 {
					t.Errorf("next slot = %d, want 1 after retiring 0", next.ID)
				}
				return
			}
			next := mustAcquire(t, q)
			if next.ID != 0 || next.Seq != tt.wantSeq || next.Uncertain != tt.wantUncert {
				t.Errorf("next = %+v, want slot 0 seq %d uncertain %v", next, tt.wantSeq, tt.wantUncert)
			}
		})
	}
}

func TestSequencerHighestAndLowestFirst(t *testing.T) {
	t.Parallel()
	q := NewSequencer(4)
	a, b, c := mustAcquire(t, q), mustAcquire(t, q), mustAcquire(t, q)
	if a.ID != 0 || b.ID != 1 || c.ID != 2 || a.Highest != 0 || b.Highest != 1 || c.Highest != 2 {
		t.Fatalf("slots = %+v %+v %+v", a, b, c)
	}
	q.Release(b, Advance)
	d := mustAcquire(t, q)
	if d.ID != 1 || d.Highest != 2 {
		t.Errorf("after releasing slot 1: %+v, want slot 1 with highest 2", d)
	}
}

func TestSequencerWraparound(t *testing.T) {
	t.Parallel()
	q := NewSequencer(1)
	q.slots[0].seq = 0xFFFFFFFF
	sl := mustAcquire(t, q)
	if sl.Seq != 0 {
		t.Errorf("Seq after 0xFFFFFFFF = %d, want 0", sl.Seq)
	}
	q.Release(sl, Advance)
	if sl := mustAcquire(t, q); sl.Seq != 1 {
		t.Errorf("Seq after wrap = %d, want 1", sl.Seq)
	}
}

func TestSequencerNoSlots(t *testing.T) {
	t.Parallel()
	q := NewSequencer(2)
	q.Release(mustAcquire(t, q), Retire)
	q.Release(mustAcquire(t, q), Retire)
	if _, err := q.Acquire(t.Context()); !errors.Is(err, ErrNoSlots) {
		t.Errorf("Acquire with every slot retired: error = %v, want ErrNoSlots", err)
	}
}

func TestSequencerSizeFloor(t *testing.T) {
	t.Parallel()
	if got := NewSequencer(0).Size(); got != 1 {
		t.Errorf("NewSequencer(0).Size() = %d, want 1", got)
	}
}

func TestSequencerReleaseTwice(t *testing.T) {
	t.Parallel()
	q := NewSequencer(1)
	sl := mustAcquire(t, q)
	q.Release(sl, Advance)
	q.Release(sl, Advance) // ignored
	q.Release(Slot{ID: 9}, Advance)
	if next := mustAcquire(t, q); next.Seq != 2 {
		t.Errorf("Seq = %d, want 2: a double release must not advance twice", next.Seq)
	}
}

func TestSequencerTarget(t *testing.T) {
	t.Parallel()
	q := NewSequencer(4)
	s0, s1, s2 := mustAcquire(t, q), mustAcquire(t, q), mustAcquire(t, q)
	q.Release(s0, Advance)
	q.Release(s1, Advance)
	q.Release(s2, Advance)

	q.SetTarget(2)
	if got := q.Target(); got != 2 {
		t.Fatalf("Target() = %d, want 2", got)
	}
	a, b := mustAcquire(t, q), mustAcquire(t, q)
	if a.ID != 0 || b.ID != 1 {
		t.Fatalf("slots after shrink = %d, %d, want 0 and 1", a.ID, b.ID)
	}
	if a.Seq != 2 || b.Seq != 2 {
		t.Errorf("sequence IDs kept below the target: %d, %d, want 2, 2", a.Seq, b.Seq)
	}
	q.Release(a, Advance)
	q.Release(b, Advance)

	// Growing again starts the dropped slots over at sequence ID one.
	q.SetTarget(4)
	got := []Slot{mustAcquire(t, q), mustAcquire(t, q), mustAcquire(t, q)}
	if got[2].ID != 2 || got[2].Seq != 1 {
		t.Errorf("regrown slot = %+v, want slot 2 with seq 1", got[2])
	}

	q.SetTarget(0)
	if got := q.Target(); got != 1 {
		t.Errorf("Target after SetTarget(0) = %d, want 1", got)
	}
	q.SetTarget(100)
	if got := q.Target(); got != 4 {
		t.Errorf("Target after SetTarget(100) = %d, want 4", got)
	}
}

func TestSequencerBusySlotResetsWhenReleasedAboveTarget(t *testing.T) {
	t.Parallel()
	q := NewSequencer(2)
	a, b := mustAcquire(t, q), mustAcquire(t, q)
	q.SetTarget(1)
	q.Release(b, Advance) // slot 1 is above the target now
	q.Release(a, Advance)
	q.SetTarget(2)
	mustAcquire(t, q)
	if second := mustAcquire(t, q); second.ID != 1 || second.Seq != 1 {
		t.Errorf("slot 1 = %+v, want seq 1 after being dropped and regrown", second)
	}
}

func TestSequencerRetiredSlotsDoNotCountAgainstTarget(t *testing.T) {
	t.Parallel()
	q := NewSequencer(3)
	s0 := mustAcquire(t, q)
	q.Release(s0, Retire)
	q.SetTarget(1)
	// One live slot below the target must remain usable although its ID is 1.
	sl, err := q.Acquire(t.Context())
	if err != nil || sl.ID != 1 {
		t.Fatalf("Acquire = %+v, %v, want slot 1", sl, err)
	}
	q.Release(sl, Advance)
	if next := mustAcquire(t, q); next.ID != 1 || next.Seq != 2 {
		t.Errorf("slot = %+v, want slot 1 seq 2: sequence ID must survive a release below the target", next)
	}
}

func TestSequencerWaitsForRelease(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q := NewSequencer(1)
		held := mustAcquire(t, q)
		got := make(chan Slot)
		go func() {
			sl, err := q.Acquire(t.Context())
			if err != nil {
				t.Errorf("waiter: %v", err)
			}
			got <- sl
		}()
		synctest.Wait()
		select {
		case <-got:
			t.Fatal("Acquire returned while the only slot was held")
		default:
		}
		q.Release(held, Advance)
		sl := <-got
		if sl.ID != 0 || sl.Seq != 2 {
			t.Errorf("waiter got %+v, want slot 0 seq 2", sl)
		}
		q.Release(sl, Advance)
	})
}

func TestSequencerWaitCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q := NewSequencer(1)
		mustAcquire(t, q)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		_, err := q.Acquire(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Acquire error = %v, want DeadlineExceeded", err)
		}
		if el := time.Since(start); el != time.Second {
			t.Errorf("waited %v, want 1s", el)
		}
		done, stop := context.WithCancel(t.Context())
		stop()
		if _, err := q.Acquire(done); !errors.Is(err, context.Canceled) {
			t.Errorf("Acquire with a cancelled context: error = %v", err)
		}
	})
}

func TestSequencerClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q := NewSequencer(1)
		mustAcquire(t, q)
		var wg sync.WaitGroup
		var failed atomic.Int32
		for range 3 {
			wg.Go(func() {
				if _, err := q.Acquire(t.Context()); errors.Is(err, ErrSequencerClosed) {
					failed.Add(1)
				}
			})
		}
		synctest.Wait()
		q.Close()
		q.Close() // idempotent
		wg.Wait()
		if failed.Load() != 3 {
			t.Errorf("%d of 3 waiters saw ErrSequencerClosed", failed.Load())
		}
		if _, err := q.Acquire(t.Context()); !errors.Is(err, ErrSequencerClosed) {
			t.Errorf("Acquire after Close: error = %v", err)
		}
	})
}

func TestSequencerTargetWakesNobodyEarly(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q := NewSequencer(3)
		a, b := mustAcquire(t, q), mustAcquire(t, q)
		q.SetTarget(2)
		done := make(chan Slot)
		go func() {
			sl, _ := q.Acquire(t.Context())
			done <- sl
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("a third slot was handed out with a target of two")
		default:
		}
		q.SetTarget(3)
		sl := <-done
		if sl.ID != 2 {
			t.Errorf("slot = %d, want 2 after the target grew", sl.ID)
		}
		q.Release(a, Advance)
		q.Release(b, Advance)
		q.Release(sl, Advance)
	})
}

// TestSequencerConcurrent hammers one table from many goroutines under -race
// and checks that no slot is ever held twice and that sequence IDs on a slot
// only go up by one or start over.
func TestSequencerConcurrent(t *testing.T) {
	t.Parallel()
	const slots, workers, rounds = 4, 32, 200
	q := NewSequencer(slots)
	var mu sync.Mutex
	holder := map[uint32]bool{}
	last := map[uint32]uint32{}
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				sl, err := q.Acquire(t.Context())
				if err != nil {
					t.Errorf("Acquire: %v", err)
					return
				}
				mu.Lock()
				if holder[sl.ID] {
					t.Errorf("slot %d handed out twice", sl.ID)
				}
				holder[sl.ID] = true
				// A slot dropped by a target change starts over at one.
				if sl.Seq != last[sl.ID]+1 && sl.Seq != 1 {
					t.Errorf("slot %d seq %d after %d", sl.ID, sl.Seq, last[sl.ID])
				}
				last[sl.ID] = sl.Seq
				mu.Unlock()
				if i%50 == 0 {
					q.SetTarget(1 + (w+i)%slots) // the target moves while others wait
				}
				mu.Lock()
				holder[sl.ID] = false
				mu.Unlock()
				q.Release(sl, Advance)
			}
		})
	}
	wg.Wait()
}
