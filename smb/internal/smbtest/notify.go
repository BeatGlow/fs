package smbtest

// CHANGE_NOTIFY ([MS-SMB2] 2.2.35, 2.2.36 and 3.3.5.19). The server accepts a
// request on an open directory and answers it with an interim response.
// The request then waits until a test completes it with
// [Server.CompleteNotify], a CANCEL ends it or the handle is closed (STATUS_NOTIFY_CLEANUP).
// The server watches no files itself.

// StatusNotifyCleanup and StatusNotifyEnumDir are the NTSTATUS values of
// [MS-ERREF] 2.3.1 that complete a CHANGE_NOTIFY request without
// changes.
const (
	StatusNotifyCleanup uint32 = 0x0000010B // STATUS_NOTIFY_CLEANUP
	StatusNotifyEnumDir uint32 = 0x0000010C // STATUS_NOTIFY_ENUM_DIR
)

// notifyWait is a CHANGE_NOTIFY request waiting for a change.
type notifyWait struct {
	c       *conn
	asyncID uint64
	o       *open
}

// changeNotify checks a CHANGE_NOTIFY request (3.3.5.19) and, if it is
// valid, asks serveFrame to make it asynchronous. Only a request that is
// alone in its frame can be; a compound one is refused.
func (c *conn) changeNotify(ctx *reqCtx, sess *session) result {
	body := ctx.body
	if !checkBody(body, 32) {
		return fail(StatusInvalidParameter)
	}
	if !ctx.alone {
		return fail(StatusNotSupported)
	}
	fid, status := ctx.fileID(8)
	if status != 0 {
		return fail(status)
	}
	o, status := lookupOpen(sess, fid)
	if status != 0 {
		return fail(status)
	}
	outLen := le.Uint32(body[4:])
	if !o.isDir || o.pipe != nil || outLen > c.s.opts.MaxTransactSize || !c.checkCharge(ctx.h, uint64(outLen)) {
		return fail(StatusInvalidParameter)
	}
	if o.granted&fileReadData == 0 { // FILE_LIST_DIRECTORY
		return fail(StatusAccessDenied)
	}
	return result{notify: o}
}

// addNotify records a pending CHANGE_NOTIFY request. The caller holds the
// connection's mu.
func (s *Server) addNotify(w *notifyWait) {
	s.notifyMu.Lock()
	s.notifies = append(s.notifies, w)
	s.notifyMu.Unlock()
}

func (s *Server) dropNotify(w *notifyWait) {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	for i, x := range s.notifies {
		if x == w {
			s.notifies = append(s.notifies[:i], s.notifies[i+1:]...)
			return
		}
	}
}

func (s *Server) notifyList() []*notifyWait {
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	return append([]*notifyWait(nil), s.notifies...)
}

// live reports whether w is still waiting. The caller holds c.mu.
func (w *notifyWait) live() bool {
	return !w.c.ended && w.c.pending[w.asyncID] != nil
}

// PendingNotifies returns the number of CHANGE_NOTIFY requests that have
// had their interim response and wait for a change.
func (s *Server) PendingNotifies() int {
	n := 0
	for _, w := range s.notifyList() {
		w.c.mu.Lock()
		if w.live() {
			n++
		} else {
			s.dropNotify(w)
		}
		w.c.mu.Unlock()
	}
	return n
}

// CompleteNotify answers the oldest pending CHANGE_NOTIFY request, on any
// connection, with status. With status 0, buf is the output buffer, which
// [AppendNotifyInformation] builds; with any other status it is ignored and
// the response is an ERROR response, as for [StatusNotifyEnumDir]. It
// reports whether there was a request to answer.
func (s *Server) CompleteNotify(status uint32, buf []byte) bool {
	for _, w := range s.notifyList() {
		w.c.mu.Lock()
		done := w.c.finishNotify(w, status, buf)
		w.c.mu.Unlock()
		if done {
			return true
		}
	}
	return false
}

// finishNotify completes w if it is still waiting. The caller holds c.mu.
func (c *conn) finishNotify(w *notifyWait, status uint32, buf []byte) bool {
	c.s.dropNotify(w)
	if !w.live() {
		return false
	}
	p := c.pending[w.asyncID]
	delete(c.pending, w.asyncID)
	close(p.stop)
	res := fail(status)
	if status == 0 {
		b := make([]byte, 8, 9+len(buf))
		le.PutUint16(b[0:], 9)
		le.PutUint16(b[2:], headerSize+8) // OutputBufferOffset
		le.PutUint32(b[4:], len32(len(buf)))
		b = append(b, buf...)
		if len(buf) == 0 {
			b = append(b, 0) // StructureSize 9 counts one byte of Buffer
		}
		res = ok(b)
	}
	if !c.finish(p, res) {
		_ = c.nc.Close()
	}
	return true
}

// cleanupNotifies completes the CHANGE_NOTIFY requests on o, which was just
// closed, with STATUS_NOTIFY_CLEANUP (3.3.5.10). The caller holds c.mu.
func (c *conn) cleanupNotifies(o *open) {
	for _, w := range c.s.notifyList() {
		if w.c == c && w.o == o {
			c.finishNotify(w, StatusNotifyCleanup, nil)
		}
	}
}

// AppendNotifyInformation appends entries to b as the FILE_NOTIFY_INFORMATION
// list of a CHANGE_NOTIFY response buffer ([MS-FSCC] 2.7.1).
func AppendNotifyInformation(b []byte, entries ...NotifyEntry) []byte {
	for i, e := range entries {
		name := utf16le(e.Name)
		size := 12 + len(name)
		pad := (4 - size%4) % 4
		next := 0
		if i < len(entries)-1 {
			next = size + pad
		}
		b = le.AppendUint32(b, len32(next))
		b = le.AppendUint32(b, e.Action)
		b = le.AppendUint32(b, len32(len(name)))
		b = append(b, name...)
		if next != 0 {
			b = append(b, make([]byte, pad)...)
		}
	}
	return b
}

// NotifyEntry is one FILE_NOTIFY_INFORMATION entry for [AppendNotifyInformation].
type NotifyEntry struct {
	// Action is FILE_ACTION_ADDED (1), REMOVED (2), MODIFIED (3),
	// RENAMED_OLD_NAME (4) or RENAMED_NEW_NAME (5).
	Action uint32

	// Name is the name relative to the watched directory.
	Name string
}
