package smbtest

import (
	"slices"
	"testing"
)

// related marks a request as a related operation (2.2.1.2).
func related(m []byte) []byte {
	le16.PutUint32(m[16:], le16.Uint32(m[16:])|flagRelated)
	return m
}

func TestCompoundRelated(t *testing.T) {
	t.Parallel()
	s, k := openSession(t, Options{}, Dialect311)
	create := k.msg(CommandCreate, createReq{name: `dir\file.txt`, access: genRead, disposition: dispOpen}.body())
	// The related requests carry no IDs: they come from the CREATE.
	sid, tid := k.sid, k.tid
	k.sid, k.tid = 0, 0
	query := related(k.msg(CommandQueryInfo, queryInfoBody(1, 5, allFF, 1024)))
	read := related(k.msg(CommandRead, readBody(allFF, 0, 100, 0)))
	closeReq := related(k.msg(CommandClose, closeBody(allFF, 1)))
	k.sid, k.tid = sid, tid

	rs := k.compound(create, query, read, closeReq)
	if len(rs) != 4 {
		t.Fatalf("%d responses, want 4", len(rs))
	}
	for i, r := range rs {
		if r.status != 0 {
			t.Errorf("response %d: status %#x", i, r.status)
		}
		if r.sessionID != sid || r.treeID != tid {
			t.Errorf("response %d: session %#x tree %d, want %#x %d", i, r.sessionID, r.treeID, sid, tid)
		}
		if rel := r.flags&flagRelated != 0; rel != (i > 0) {
			t.Errorf("response %d: RELATED %v", i, rel)
		}
		if r.flags&0x8 != 0 {
			t.Errorf("response %d is signed", i)
		}
	}
	if n := le16.Uint32(rs[2].body[4:]); n != 5 || string(rs[2].body[16:16+n]) != "hello" {
		t.Errorf("READ DataLength %d data %q", n, rs[2].body[16:])
	}
	if le16.Uint64(rs[3].body[48:]) != 5 {
		t.Errorf("CLOSE EndOfFile %d", le16.Uint64(rs[3].body[48:]))
	}
	log := s.Requests()
	tail := log[len(log)-4:]
	for i, r := range tail {
		if r.Related != (i > 0) || r.Frame != tail[0].Frame || r.Conn != 0 {
			t.Errorf("logged request %d: Related %v Frame %d Conn %d", i, r.Related, r.Frame, r.Conn)
		}
	}
	// The open is closed.
	fid := [16]byte(rs[0].body[64:80])
	if r := k.do(CommandRead, readBody(fid, 0, 1, 0)); r.status != StatusFileClosed {
		t.Errorf("READ after the compound CLOSE = %#x", r.status)
	}
}

func TestCompoundRelatedFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		build func(k *client) [][]byte
		want  []uint32
	}{
		{
			name: "CREATE fails",
			build: func(k *client) [][]byte {
				return [][]byte{
					k.msg(CommandCreate, createReq{name: "nope", access: genRead, disposition: dispOpen}.body()),
					related(k.msg(CommandQueryInfo, queryInfoBody(1, 5, allFF, 1024))),
					related(k.msg(CommandClose, closeBody(allFF, 0))),
				}
			},
			// 3.3.5.2.7.2: the CREATE's status carries over.
			want: []uint32{StatusObjectNameNotFound, StatusObjectNameNotFound, StatusObjectNameNotFound},
		},
		{
			name: "no FileId to inherit",
			build: func(k *client) [][]byte {
				return [][]byte{
					k.msg(CommandEcho, []byte{4, 0, 0, 0}),
					related(k.msg(CommandQueryInfo, queryInfoBody(1, 5, allFF, 1024))),
					related(k.msg(CommandEcho, []byte{4, 0, 0, 0})),
				}
			},
			want: []uint32{0, StatusInvalidHandle, StatusInvalidHandle},
		},
		{
			name: "first request related",
			build: func(k *client) [][]byte {
				return [][]byte{
					related(k.msg(CommandEcho, []byte{4, 0, 0, 0})),
					related(k.msg(CommandEcho, []byte{4, 0, 0, 0})),
				}
			},
			want: []uint32{StatusInvalidParameter, StatusInvalidParameter},
		},
		{
			name: "mixed",
			build: func(k *client) [][]byte {
				return [][]byte{
					k.msg(CommandEcho, []byte{4, 0, 0, 0}),
					related(k.msg(CommandEcho, []byte{4, 0, 0, 0})),
					k.msg(CommandEcho, []byte{4, 0, 0, 0}),
				}
			},
			want: []uint32{StatusInvalidParameter, StatusInvalidParameter, StatusInvalidParameter},
		},
		{
			name: "tree connect fails",
			build: func(k *client) [][]byte {
				return [][]byte{
					k.msg(CommandTreeConnect, treeConnectBody(`\\h\none`)),
					related(k.msg(CommandCreate, createReq{name: "dir", access: genRead, disposition: dispOpen}.body())),
				}
			},
			want: []uint32{StatusBadNetworkName, StatusInvalidParameter},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, k := openSession(t, Options{}, Dialect311)
			rs := k.compound(tc.build(k)...)
			var got []uint32
			for _, r := range rs {
				got = append(got, r.status)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("statuses %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestCompoundUnrelated(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect302)
	fid := k.mustOpen("big.bin", 0)
	rs := k.compound(
		k.msg(CommandQueryInfo, queryInfoBody(1, 5, fid, 1024)),
		k.msg(CommandCreate, createReq{name: "nope", access: genRead, disposition: dispOpen}.body()),
		k.msg(CommandRead, readBody(fid, 0, 3, 0)),
	)
	want := []uint32{0, StatusObjectNameNotFound, 0}
	for i, r := range rs {
		if r.status != want[i] || r.flags&flagRelated != 0 {
			t.Errorf("response %d: status %#x flags %#x, want %#x unrelated", i, r.status, r.flags, want[i])
		}
	}
	// CANCEL in a chain gets no response.
	cancel := hdr(CommandCancel, 0, 0)
	rs = k.compound(k.msg(CommandEcho, []byte{4, 0, 0, 0}), cancel)
	if len(rs) != 1 || rs[0].command != CommandEcho {
		t.Errorf("chain with CANCEL: %d responses", len(rs))
	}
}

func TestMessageIDWindow(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		mid  func(k *client) uint64
	}{
		{name: "reused", mid: func(k *client) uint64 { return k.mid - 2 }}, // k.mid - 1 is this request's own
		{name: "beyond the grant", mid: func(k *client) uint64 { return k.mid + 1000 }},
		{name: "NEGOTIATE's", mid: func(*client) uint64 { return 0 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, k := openSession(t, Options{Credits: 4}, Dialect311)
			m := k.msg(CommandEcho, []byte{4, 0, 0, 0})
			le16.PutUint64(m[24:], tc.mid(k))
			if _, err := k.c.Write(frame(m)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			expectClosed(t, k.c)
		})
	}
}

func TestMessageIDOutOfOrder(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{Credits: 4}, Dialect311)
	// Use the IDs of the window out of order.
	base := k.mid
	for _, d := range []uint64{2, 0, 1} {
		m := k.msg(CommandEcho, []byte{4, 0, 0, 0})
		le16.PutUint64(m[24:], base+d)
		if r := decodeResp(t, roundTrip(t, k.c, m)); r.status != 0 || r.messageID != base+d || r.credits == 0 {
			t.Errorf("ECHO mid %d = %#x mid %d credits %d", base+d, r.status, r.messageID, r.credits)
		}
	}
}

func TestCreditCap(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{Credits: 5000}, Dialect311)
	// The client holds at most 8192 credits: the next responses grant less.
	total := uint64(0)
	for range 3 {
		r := k.do(CommandEcho, []byte{4, 0, 0, 0})
		total += uint64(r.credits)
	}
	if total >= 3*5000 {
		t.Errorf("granted %d credits in three responses; the window is capped at 8192", total)
	}
}

func TestFailHook(t *testing.T) {
	t.Parallel()
	opts := Options{Fail: func(r Request) uint32 {
		if r.Command == CommandCreate && r.Name == "big.bin" {
			return StatusAccessDenied
		}
		return 0
	}}
	_, k := openSession(t, opts, Dialect311)
	if r, _ := k.open(createReq{name: "big.bin", access: genRead, disposition: dispOpen}); r.status != StatusAccessDenied {
		t.Errorf("injected status = %#x", r.status)
	}
	if r, _ := k.open(createReq{name: "dir", access: genRead, disposition: dispOpen}); r.status != 0 {
		t.Errorf("other CREATE = %#x", r.status)
	}
}

func TestUnsupportedCommands(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	fid := k.mustOpen("big.bin", 0)
	for _, tc := range []struct {
		cmd  uint16
		want uint32
	}{
		{CommandWrite, StatusAccessDenied},
		{CommandSetInfo, StatusAccessDenied},
		{CommandFlush, StatusNotSupported},
		{CommandLock, StatusNotSupported},
		{CommandChangeNotify, StatusNotSupported},
		{CommandOplockBreak, StatusNotSupported},
	} {
		body := make([]byte, 48)
		copy(body[8:], fid[:])
		if r := k.do(tc.cmd, body); r.status != tc.want {
			t.Errorf("command %#x = %#x, want %#x", tc.cmd, r.status, tc.want)
		}
	}
	// An unknown command and a second NEGOTIATE disconnect.
	for _, cmd := range []uint16{0x13, CommandNegotiate} {
		_, k := openSession(t, Options{}, Dialect311)
		if _, err := k.c.Write(frame(k.msg(cmd, make([]byte, 8)))); err != nil {
			t.Fatalf("Write: %v", err)
		}
		expectClosed(t, k.c)
	}
}

func TestMalformedChain(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{}, Dialect311)
	m := k.msg(CommandEcho, []byte{4, 0, 0, 0})
	le16.PutUint32(m[20:], 68) // NextCommand not 8-aligned
	m = append(m, make([]byte, 64)...)
	if _, err := k.c.Write(frame(m)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	expectClosed(t, k.c)
}

func TestSecondConnection(t *testing.T) {
	t.Parallel()
	s, k := openSession(t, Options{}, Dialect311)
	k2 := dialClient(t, s, Dialect311)
	k2.sid = k.sid // sessions belong to their connection
	if r := k2.do(CommandTreeConnect, treeConnectBody(`\\h\data`)); r.status != StatusUserSessionDeleted {
		t.Errorf("session of another connection = %#x", r.status)
	}
	log := s.Requests()
	if last := log[len(log)-1]; last.Conn != 1 {
		t.Errorf("logged Conn %d, want 1", last.Conn)
	}
}
