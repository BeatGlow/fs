package discover

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/discover/internal/mdns"
	"github.com/BeatGlow/fs/discover/internal/registry"
)

// eventResult is one value of the Events sequence.
type eventResult struct {
	ev  Event
	err error
}

// watcher runs Events in a goroutine and collects what it yields.
type watcher struct {
	out    chan eventResult
	cancel context.CancelFunc
	done   chan struct{}
}

// watch starts Events on the fake backends. The goroutine ends when the test
// does: inside a synctest bubble that is also the leak check.
func watch(t *testing.T, bs []*fakeBackend, opts ...fs.OpenOption) *watcher {
	t.Helper()
	var all []fs.OpenOption
	for _, b := range bs {
		all = append(all, withBackends(b))
	}
	return watchWith(t, append(all, opts...)...)
}

func watchWith(t *testing.T, opts ...fs.OpenOption) *watcher {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w := &watcher{out: make(chan eventResult, 64), cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(w.done)
		for ev, err := range Events(ctx, opts...) {
			w.out <- eventResult{ev, err}
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-w.done
	})
	return w
}

// drain waits until everything is idle and returns the events yielded so far.
func (w *watcher) drain() []eventResult {
	synctest.Wait()
	var got []eventResult
	for {
		select {
		case r := <-w.out:
			got = append(got, r)
		default:
			return got
		}
	}
}

// brief is an event reduced to what the tests compare.
type brief struct {
	kind EventKind
	name string
}

func briefs(t *testing.T, got []eventResult) []brief {
	t.Helper()
	out := make([]brief, len(got))
	for i, r := range got {
		if r.err != nil {
			t.Fatalf("event %d: unexpected error %v", i, r.err)
		}
		out[i] = brief{r.ev.Kind, r.ev.Info.Name}
	}
	return out
}

func equalBriefs(a, b []brief) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestEventKindString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		kind EventKind
		want string
	}{
		{EventAdded, "added"},
		{EventUpdated, "updated"},
		{EventRemoved, "removed"},
		{0, "EventKind(0)"},
		{9, "EventKind(9)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			t.Parallel()
			if got := tt.kind.String(); got != tt.want {
				t.Errorf("String() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEventsLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		w := watch(t, []*fakeBackend{m})
		base := ann(registry.MDNS, "a", "Music", "nas.local", "192.168.1.20:2049")
		renamed := base
		renamed.Name = "Tunes"
		tagged := renamed
		tagged.Attrs = map[string]string{"model": "x1"}
		gone := tagged
		gone.Gone = true

		steps := []struct {
			name string
			send registry.Announcement
			want []brief
		}{
			{"added", base, []brief{{EventAdded, "Music"}}},
			{"same content again", base, nil},
			{"name changed", renamed, []brief{{EventUpdated, "Tunes"}}},
			{"attribute added", tagged, []brief{{EventUpdated, "Tunes"}}},
			{"goodbye", gone, []brief{{EventRemoved, "Tunes"}}},
		}
		var srv *Server
		for _, st := range steps {
			m.send(st.send)
			got := w.drain()
			if b := briefs(t, got); !equalBriefs(b, st.want) {
				t.Fatalf("%s: events %v, want %v", st.name, b, st.want)
			}
			for _, r := range got {
				if srv == nil {
					srv = r.ev.Server
				}
				if r.ev.Server != srv {
					t.Errorf("%s: event concerns another Server value", st.name)
				}
			}
		}
	})
}

func TestEventsUpdateCarriesContent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		w := watch(t, []*fakeBackend{m})
		a := ann(registry.MDNS, "a", "Music", "nas.local", "192.168.1.20:2049")
		m.send(a)
		added := w.drain()
		a.Attrs = map[string]string{"model": "x1"}
		m.send(a)
		updated := w.drain()
		if len(added) != 1 || len(updated) != 1 {
			t.Fatalf("got %d added, %d updated events, want 1 each", len(added), len(updated))
		}
		if updated[0].ev.Info.Version <= added[0].ev.Info.Version {
			t.Errorf("version %d after %d", updated[0].ev.Info.Version, added[0].ev.Info.Version)
		}
		if got := updated[0].ev.Info.Attrs["model"]; got != "x1" {
			t.Errorf("Info.Attrs[model] = %q, want x1", got)
		}
		if _, ok := added[0].ev.Info.Attrs["model"]; ok {
			t.Error("the added event's Info changed afterwards")
		}
	})
}

func TestEventsKnownServersFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		m.send(ann(registry.MDNS, "a", "Music", "nas.local", "192.168.1.20:2049"))
		m.send(ann(registry.MDNS, "b", "Video", "box.local", "192.168.1.21:2049"))
		w := watch(t, []*fakeBackend{m})
		got := briefs(t, w.drain())
		want := []brief{{EventAdded, "Music"}, {EventAdded, "Video"}}
		if !equalBriefs(got, want) {
			t.Errorf("events %v, want %v", got, want)
		}
	})
}

func TestEventsSimultaneousChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		a := ann(registry.MDNS, "a", "A", "a.local", "192.168.1.20:2049")
		b := ann(registry.MDNS, "b", "B", "b.local", "192.168.1.21:2049")
		w := watch(t, []*fakeBackend{m})
		m.send(a)
		m.send(b)
		w.drain()

		// Changes that land together: wake-ups may merge them.
		a2 := a
		a2.Name = "A2"
		b2 := b
		b2.Gone = true
		c := ann(registry.MDNS, "c", "C", "c.local", "192.168.1.22:2049")
		for _, x := range []registry.Announcement{a2, b2, c} {
			m.send(x)
		}
		got := briefs(t, w.drain())
		// How the three changes split across looks is not fixed, so require
		// the set, not an order.
		seen := map[brief]bool{}
		for _, g := range got {
			seen[g] = true
		}
		for _, want := range []brief{{EventUpdated, "A2"}, {EventRemoved, "B"}, {EventAdded, "C"}} {
			if !seen[want] {
				t.Errorf("missing event %v in %v", want, got)
			}
		}
	})
}

func TestEventsExpiryAndReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.MDNS)
		w := watch(t, []*fakeBackend{m})
		a := ann(registry.MDNS, "a", "Music", "nas.local", "192.168.1.20:2049")
		a.Expires = time.Now().Add(time.Minute)
		m.send(a)
		first := w.drain()
		if len(first) != 1 || first[0].ev.Kind != EventAdded {
			t.Fatalf("events %v, want one added", first)
		}

		time.Sleep(59 * time.Second)
		if got := w.drain(); len(got) != 0 {
			t.Fatalf("events %v before the TTL ran out", got)
		}
		time.Sleep(2 * time.Second)
		gone := w.drain()
		if len(gone) != 1 || gone[0].ev.Kind != EventRemoved || gone[0].ev.Server != first[0].ev.Server {
			t.Fatalf("events %v, want the server removed", gone)
		}
		if gone[0].ev.Info.Name != "Music" {
			t.Errorf("removed Info.Name = %q, want the last info", gone[0].ev.Info.Name)
		}
		// A removed server stays usable until the caller closes it.
		if got := first[0].ev.Server.Info().Name; got != "Music" {
			t.Errorf("removed server Info.Name = %q", got)
		}

		a.Expires = time.Now().Add(time.Minute)
		m.send(a)
		back := w.drain()
		if len(back) != 1 || back[0].ev.Kind != EventAdded {
			t.Fatalf("events %v, want one added", back)
		}
		if back[0].ev.Server == first[0].ev.Server {
			t.Error("the returning server is the old Server value")
		}
	})
}

func TestEventsExpiryClampedByMaxTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFakeBackend(registry.SSDP)
		w := watch(t, []*fakeBackend{m}, WithTTLLimits(0, 10*time.Second))
		a := ann(registry.SSDP, "a", "Cam", "cam.local", "192.168.1.30:2049")
		a.Expires = time.Now().Add(time.Hour)
		m.send(a)
		w.drain()
		time.Sleep(11 * time.Second)
		got := w.drain()
		if len(got) != 1 || got[0].ev.Kind != EventRemoved {
			t.Errorf("events %v, want removed at the MaxTTL", got)
		}
	})
}

func TestEventsBreakLeavesNothingRunning(t *testing.T) {
	tests := []struct {
		name string
		stop func(cancel context.CancelFunc) bool // reports whether the loop breaks
	}{
		{"break", func(context.CancelFunc) bool { return true }},
		{"cancel", func(cancel context.CancelFunc) bool { cancel(); return false }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The bubble fails the test if a goroutine of Events survives.
			synctest.Test(t, func(t *testing.T) {
				m := newFakeBackend(registry.MDNS)
				m.send(ann(registry.MDNS, "a", "Music", "nas.local", "192.168.1.20:2049"))
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				n := 0
				for ev, err := range Events(ctx, withBackends(m)) {
					if err != nil {
						t.Fatal(err)
					}
					n++
					if ev.Kind != EventAdded {
						t.Errorf("kind %v, want added", ev.Kind)
					}
					if tt.stop(cancel) {
						break
					}
				}
				if n != 1 {
					t.Errorf("%d events, want 1", n)
				}
			})
		})
	}
}

func TestEventsAllSourcesFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		boom := errors.New("no interface")
		m := newFakeBackend(registry.MDNS)
		m.err = boom
		w := watch(t, []*fakeBackend{m})
		got := w.drain()
		if len(got) != 1 {
			t.Fatalf("got %d results, want the error only", len(got))
		}
		if !errors.Is(got[0].err, boom) {
			t.Errorf("err = %v, want it to wrap %v", got[0].err, boom)
		}
		if got[0].ev.Server != nil || got[0].ev.Kind != 0 {
			t.Errorf("event = %+v, want the zero Event", got[0].ev)
		}
		<-w.done // the sequence ended
	})
}

// ptrPacket builds an mDNS response with the PTR, SRV, TXT and A records of
// one NFS instance; ptrTTL is the PTR's.
func ptrPacket(t *testing.T, ptrTTL uint32) []byte {
	t.Helper()
	const inst = "Music._nfs._tcp.local."
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true})
	_ = b.StartQuestions()
	_ = b.StartAnswers()
	h := func(name string, typ dnsmessage.Type, ttl uint32) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: ttl}
	}
	_ = b.PTRResource(h("_nfs._tcp.local.", dnsmessage.TypePTR, ptrTTL), dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(inst)})
	_ = b.StartAuthorities()
	_ = b.StartAdditionals()
	_ = b.SRVResource(h(inst, dnsmessage.TypeSRV, 120), dnsmessage.SRVResource{Port: 2049, Target: dnsmessage.MustNewName("nas.local.")})
	_ = b.TXTResource(h(inst, dnsmessage.TypeTXT, 120), dnsmessage.TXTResource{TXT: []string{"path=/export/music"}})
	_ = b.AResource(h("nas.local.", dnsmessage.TypeA, 120), dnsmessage.AResource{A: [4]byte{192, 168, 1, 20}})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestEventsMDNSGoodbye(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in := make(chan mdns.Packet, 4)
		be := mdns.New(mdns.Config{Network: loopNet{in: in}})
		w := watchWith(t, withBackends(be))
		src := netip.MustParseAddrPort("192.168.1.20:5353")
		synctest.Wait()

		in <- mdns.Packet{Data: ptrPacket(t, 120), Src: src, TTL: 255}
		added := w.drain()
		if len(added) != 1 || added[0].ev.Kind != EventAdded || added[0].ev.Info.Kind != "nfs" {
			t.Fatalf("events %+v, want one added nfs server", added)
		}

		// A PTR with TTL 0 is the goodbye. The backend lets the record
		// linger for one second (RFC 6762 section 10.1) before it reports
		// the server gone.
		in <- mdns.Packet{Data: ptrPacket(t, 0), Src: src, TTL: 255}
		if got := w.drain(); len(got) != 0 {
			t.Fatalf("events %+v at the goodbye, want none yet", got)
		}
		time.Sleep(2 * time.Second)
		gone := w.drain()
		if len(gone) != 1 || gone[0].ev.Kind != EventRemoved || gone[0].ev.Server != added[0].ev.Server {
			t.Fatalf("events %+v, want the added server removed", gone)
		}
	})
}
