package discover

import (
	"context"
	"iter"
	"strconv"

	"github.com/BeatGlow/fs"
)

// EventKind says what happened to a server in an [Event].
type EventKind int

// The kinds of event.
const (
	// EventAdded means a server appeared.
	EventAdded EventKind = iota + 1

	// EventUpdated means the content of a known server's [ServerInfo]
	// changed.
	EventUpdated

	// EventRemoved means a server left the neighbourhood.
	EventRemoved
)

// String returns "added", "updated" or "removed", and "EventKind(n)" for any
// other value.
func (k EventKind) String() string {
	switch k {
	case EventAdded:
		return "added"
	case EventUpdated:
		return "updated"
	case EventRemoved:
		return "removed"
	}
	return "EventKind(" + strconv.Itoa(int(k)) + ")"
}

// Event reports a change to one server.
type Event struct {
	// Kind says what happened.
	Kind EventKind

	// Server is the server the event is about. It is the same pointer in
	// every event of one server.
	Server *Server

	// Info is the server's [ServerInfo] as of this event. For a removed
	// server it is the last one Events saw. The caller owns it.
	Info ServerInfo
}

// tracked is a server Events has reported, with the info it last reported.
type tracked struct {
	srv  *Server
	info ServerInfo
}

// Events yields what happens to servers as discovery runs: first an
// [EventAdded] for each server already known, then an event for every later
// arrival ([EventAdded]), change ([EventUpdated]) and departure
// ([EventRemoved]). It runs until ctx is done or the loop breaks. If every
// discovery source fails (for example no usable network interface) the
// sequence yields (Event{}, err) and ends. Options are those of [Servers].
//
// A server is added once. A server that expires and returns is a new Server
// value, so it is removed and then added again; the two events concern
// different pointers. A server is updated when its Info changes in content,
// which is when [ServerInfo.Version] moves: its name, addresses, attributes,
// sources and the like. Events does not sample on a timer, so a burst of
// changes between two looks can arrive as one update, and a server that
// appears and vanishes inside one look is never reported. Within one look
// the events come removed first, then added, then updated, each in the order
// the servers were created.
//
// A server leaves when a source says goodbye or when its time to live runs
// out; see the package documentation for the delay of each source.
//
// The added servers belong to the caller, who closes them with
// [Server.Close]. Events never closes one. A removed server is still a valid
// Server: it keeps the connection it had and stays usable until Close, though
// its host has probably gone, and its Info no longer changes.
func Events(ctx context.Context, opts ...fs.OpenOption) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		b, err := startBrowser(ctx, opts)
		if err != nil {
			yield(Event{}, err)
			return
		}
		defer b.stop()
		var known []tracked
		for {
			servers, infos, changed := b.tbl.snapshotInfo()
			var ok bool
			if known, ok = diff(known, servers, infos, yield); !ok {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-b.failed:
				// No backend is left to change anything, and the loop
				// above reported everything known.
				yield(Event{}, b.err())
				return
			}
		}
	}
}

// diff yields the events that turn the known servers into the current ones
// and returns the new known list. It reports false when yield stopped.
func diff(known []tracked, servers []*Server, infos []ServerInfo, yield func(Event, error) bool) ([]tracked, bool) {
	was := make(map[*Server]ServerInfo, len(known))
	for _, k := range known {
		was[k.srv] = k.info
	}
	now := make(map[*Server]struct{}, len(servers))
	for _, s := range servers {
		now[s] = struct{}{}
	}
	next := make([]tracked, len(servers))
	for i, s := range servers {
		next[i] = tracked{srv: s, info: infos[i]}
	}
	for _, k := range known {
		if _, ok := now[k.srv]; !ok && !yield(Event{Kind: EventRemoved, Server: k.srv, Info: k.info.clone()}, nil) {
			return next, false
		}
	}
	for _, t := range next {
		if _, ok := was[t.srv]; !ok && !yield(Event{Kind: EventAdded, Server: t.srv, Info: t.info.clone()}, nil) {
			return next, false
		}
	}
	for _, t := range next {
		if old, ok := was[t.srv]; ok && old.Version != t.info.Version && !yield(Event{Kind: EventUpdated, Server: t.srv, Info: t.info.clone()}, nil) {
			return next, false
		}
	}
	return next, true
}
