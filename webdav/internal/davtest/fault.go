package davtest

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// FaultKind selects what a [Fault] does.
type FaultKind int

// The fault kinds.
const (
	// FaultStatus answers with Status (and a Retry-After header when
	// RetryAfter is set) instead of serving the request.
	FaultStatus FaultKind = iota

	// FaultDrop closes the connection without sending a response.
	FaultDrop

	// FaultTruncate sends the headers with the full Content-Length and part
	// of the body (After bytes, default half), then drops the connection.
	FaultTruncate

	// FaultStall behaves like [FaultTruncate] but keeps the connection open
	// and silent until the server closes or the client gives up.
	FaultStall

	// FaultOversize appends Size bytes (default 4 MiB) to the body: padding
	// inside the multistatus, or extra bytes after a file's content.
	FaultOversize

	// FaultBadContentRange shifts the Content-Range header of 206 answers
	// by one byte.
	FaultBadContentRange

	// FaultETagChange makes every ETag the server computes differ from here
	// on, as if the files changed. If-Match then fails with 412.
	FaultETagChange

	// FaultExpireSyncToken answers a sync-collection REPORT with 403 and the
	// valid-sync-token precondition.
	FaultExpireSyncToken

	// FaultStaleNonce invalidates all Digest nonces before the request is
	// authenticated, so the answer is a 401 with stale=true.
	FaultStaleNonce
)

// A Fault describes a misbehaviour for matching requests.
type Fault struct {
	Kind FaultKind

	// Method restricts the fault to one HTTP method. Empty matches all.
	Method string

	// Path restricts the fault to one decoded request path. Empty matches
	// all.
	Path string

	// Skip lets this many matching requests through before the fault starts.
	Skip int

	// Count is the number of matching requests affected after Skip. Zero
	// means one; a negative value means all.
	Count int

	// Status is the code for [FaultStatus].
	Status int

	// RetryAfter is the Retry-After header value for [FaultStatus].
	RetryAfter string

	// After is the number of body bytes sent by [FaultTruncate] and
	// FaultStall. Zero means half the declared length.
	After int

	// Size is the number of extra bytes for [FaultOversize].
	Size int
}

// Faults is the fault injector of a [Server]. It is safe for concurrent use.
type Faults struct {
	mu    sync.Mutex
	rules []*rule
}

type rule struct {
	f    Fault
	seen int
	used int
}

// Add registers f. Rules are checked in the order added; the first matching
// rule that is active wins.
func (fs *Faults) Add(f Fault) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.rules = append(fs.rules, &rule{f: f})
}

// Status makes the next n requests, of any method, fail with code.
func (fs *Faults) Status(code, n int) {
	fs.Add(Fault{Kind: FaultStatus, Status: code, Count: n})
}

// Clear removes all rules.
func (fs *Faults) Clear() {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.rules = nil
}

// match returns the fault applying to r. With stale set only [FaultStaleNonce]
// rules are considered; otherwise all the others are.
func (fs *Faults) match(r *http.Request, stale bool) *Fault {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, ru := range fs.rules {
		f := &ru.f
		if (f.Kind == FaultStaleNonce) != stale {
			continue
		}
		if f.Kind == FaultExpireSyncToken && r.Method != "REPORT" {
			continue
		}
		if (f.Method != "" && f.Method != r.Method) || (f.Path != "" && f.Path != r.URL.Path) {
			continue
		}
		ru.seen++
		if ru.seen <= f.Skip {
			continue
		}
		limit := f.Count
		if limit == 0 {
			limit = 1
		}
		if limit > 0 && ru.used >= limit {
			continue
		}
		ru.used++
		out := *f
		return &out
	}
	return nil
}

// faultWriter applies body faults to a response writer.
type faultWriter struct {
	http.ResponseWriter
	f     *Fault
	s     *Server
	sent  int
	limit int // -1 until the first Write
}

func (w *faultWriter) WriteHeader(code int) {
	if w.f.Kind == FaultBadContentRange && code == http.StatusPartialContent {
		var a, b, n int
		if _, err := fmt.Sscanf(w.Header().Get("Content-Range"), "bytes %d-%d/%d", &a, &b, &n); err == nil {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a+1, b+1, n))
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *faultWriter) Write(p []byte) (int, error) {
	if w.f.Kind != FaultTruncate && w.f.Kind != FaultStall {
		return w.ResponseWriter.Write(p)
	}
	if w.limit < 0 {
		declared, _ := strconv.Atoi(w.Header().Get("Content-Length"))
		w.limit = w.f.After
		if w.limit == 0 {
			w.limit = declared / 2
		}
	}
	room := w.limit - w.sent
	if room > len(p) {
		n, err := w.ResponseWriter.Write(p)
		w.sent += n
		return n, err
	}
	if room > 0 {
		n, _ := w.ResponseWriter.Write(p[:room])
		w.sent += n
	}
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
	if w.f.Kind == FaultStall {
		<-w.s.done
	}
	panic(http.ErrAbortHandler)
}

func (w *faultWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// header values compared case-insensitively.
func hasToken(header, tok string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), tok) {
			return true
		}
	}
	return false
}
