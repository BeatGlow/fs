package smbtest

import (
	"bytes"
	"testing"
)

func notifyReqBody(fid [16]byte, outLen uint32) []byte {
	b := make([]byte, 32)
	le16.PutUint16(b[0:], 32)
	le16.PutUint16(b[2:], 1) // SMB2_WATCH_TREE
	le16.PutUint32(b[4:], outLen)
	copy(b[8:], fid[:])
	le16.PutUint32(b[24:], 0x5B)
	return b
}

// startNotify sends a CHANGE_NOTIFY on the directory fid and returns its
// MessageId and AsyncId once the interim response is in.
func startNotify(t *testing.T, k *client, fid [16]byte) (mid, async uint64) {
	t.Helper()
	mid = k.mid
	k.send(k.msg(CommandChangeNotify, notifyReqBody(fid, 4096)))
	return mid, checkInterim(t, k.recv(), CommandChangeNotify, mid)
}

func TestChangeNotifyComplete(t *testing.T) {
	t.Parallel()
	entries := []NotifyEntry{{1, "a.txt"}, {4, `d\old`}, {5, "ünï"}}
	for _, dialect := range []uint16{Dialect202, Dialect311} {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{}, dialect)
			fid := k.mustOpen("dir", 0)
			if s.CompleteNotify(0, nil) {
				t.Fatal("CompleteNotify found a request before any was sent")
			}
			mid, async := startNotify(t, k, fid)
			if n := s.PendingNotifies(); n != 1 {
				t.Fatalf("%d pending requests, want 1", n)
			}
			log := s.Requests()
			if r := log[len(log)-1]; r.Command != CommandChangeNotify || r.NotifyFlags != 1 || r.CompletionFilter != 0x5B || r.Length != 4096 {
				t.Errorf("logged %+v", r)
			}
			// The connection is served meanwhile.
			if r := k.do(CommandEcho, []byte{4, 0, 0, 0}); r.command != CommandEcho || r.status != 0 {
				t.Fatalf("ECHO while pending = %#x %#x", r.command, r.status)
			}
			buf := AppendNotifyInformation(nil, entries...)
			if !s.CompleteNotify(0, buf) {
				t.Fatal("CompleteNotify found no request")
			}
			r := k.recv()
			checkFinal(t, r, CommandChangeNotify, mid, async, 0)
			if le16.Uint16(r.body) != 9 || le16.Uint16(r.body[2:]) != 72 || int(le16.Uint32(r.body[4:])) != len(buf) || !bytes.Equal(r.body[8:], buf) {
				t.Errorf("body % x", r.body)
			}
			if n := s.PendingNotifies(); n != 0 {
				t.Errorf("%d pending requests after completion", n)
			}
		})
	}
}

func TestChangeNotifyStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status uint32
		buf    []byte
		empty  bool // a success response without data
	}{
		{name: "buffer overflow", status: StatusNotifyEnumDir},
		{name: "no data", empty: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, k := openSession(t, Options{}, Dialect311)
			mid, async := startNotify(t, k, k.mustOpen("dir", 0))
			s.CompleteNotify(tt.status, tt.buf)
			r := k.recv()
			checkFinal(t, r, CommandChangeNotify, mid, async, tt.status)
			if tt.empty && (le16.Uint16(r.body) != 9 || le16.Uint32(r.body[4:]) != 0) {
				t.Errorf("body % x", r.body)
			}
		})
	}
}

func TestChangeNotifyCancel(t *testing.T) {
	t.Parallel()
	s, k := openSession(t, Options{}, Dialect311)
	mid, async := startNotify(t, k, k.mustOpen("dir", 0))
	k.send(k.cancelMsg(mid, async))
	checkFinal(t, k.recv(), CommandChangeNotify, mid, async, StatusCancelled)
	if n := s.PendingNotifies(); n != 0 {
		t.Errorf("%d pending requests after CANCEL", n)
	}
	if s.CompleteNotify(0, nil) {
		t.Error("CompleteNotify answered a cancelled request")
	}
}

func TestChangeNotifyClose(t *testing.T) {
	t.Parallel()
	s, k := openSession(t, Options{}, Dialect311)
	fid := k.mustOpen("dir", 0)
	mid, async := startNotify(t, k, fid)
	closeMid := k.mid
	k.send(k.msg(CommandClose, closeBody(fid, 0)))
	checkFinal(t, k.recv(), CommandChangeNotify, mid, async, StatusNotifyCleanup)
	if r := k.recv(); r.command != CommandClose || r.messageID != closeMid || r.status != 0 {
		t.Errorf("CLOSE response %+v", r)
	}
	if n := s.PendingNotifies(); n != 0 {
		t.Errorf("%d pending requests after CLOSE", n)
	}
}

func TestChangeNotifyRefused(t *testing.T) {
	t.Parallel()
	_, k := openSession(t, Options{MaxTransactSize: 1 << 16}, Dialect311)
	dir := k.mustOpen("dir", 0)
	file := k.mustOpen(`dir\file.txt`, 0)
	short := notifyReqBody(dir, 4096)[:24]
	badSize := notifyReqBody(dir, 4096)
	le16.PutUint16(badSize, 31)
	unknown := notifyReqBody([16]byte{9: 7}, 4096)
	tests := []struct {
		name string
		body []byte
		want uint32
	}{
		{"file", notifyReqBody(file, 4096), StatusInvalidParameter},
		{"output buffer over MaxTransactSize", notifyReqBody(dir, 1<<17), StatusInvalidParameter},
		{"short", short, StatusInvalidParameter},
		{"wrong StructureSize", badSize, StatusInvalidParameter},
		{"unknown handle", unknown, StatusFileClosed},
	}
	for _, tt := range tests {
		if r := k.do(CommandChangeNotify, tt.body); r.status != tt.want {
			t.Errorf("%s: status %#x, want %#x", tt.name, r.status, tt.want)
		}
	}
}
