package davtest

import (
	"bytes"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Options configures a [Server]. The zero value serves the tree at "/" with
// strong ETags, no authentication and sync-collection enabled.
type Options struct {
	// Prefix is the URL path the tree is mounted at, for example "/dav".
	// Default "/".
	Prefix string

	// Auth selects the authentication the server demands on every request.
	// Default [AuthNone].
	Auth AuthMode

	// User and Password are the accepted credentials when Auth is not
	// [AuthNone]. Default "user" and "secret".
	User     string
	Password string

	// Realm is the authentication realm. Default "davtest".
	Realm string

	// DigestAlgorithm is "MD5" or "SHA-256" for Digest challenges.
	// Default "MD5".
	DigestAlgorithm string

	// WeakETags prefixes every ETag with W/.
	WeakETags bool

	// NoSync removes sync-collection from supported-report-set and makes
	// REPORT fail with the supported-report precondition.
	NoSync bool

	// SyncLimit truncates a sync-collection reply to this many members and
	// adds the 507 marker response (RFC 6578 §3.6). Default 0: no limit.
	SyncLimit int

	// OC makes the server answer the Nextcloud/ownCloud properties
	// oc:fileid and oc:size.
	OC bool

	// Listener, if set, is what the server serves on instead of a loopback
	// socket. A test that runs inside a [testing/synctest] bubble passes an
	// in-memory listener here.
	Listener net.Listener
}

// Stats records what the server received.
type Stats struct {
	// Requests counts every request, including rejected and faulted ones.
	Requests int

	// Methods counts requests per HTTP method.
	Methods map[string]int

	// Log lists "METHOD path" for each request in arrival order.
	Log []string

	// Unauthorized counts 401 answers.
	Unauthorized int
}

// A Server is a running fake WebDAV server. Its methods are safe for
// concurrent use.
type Server struct {
	root   fs.FS
	opts   Options
	prefix string // no trailing slash; "" for "/"
	ts     *httptest.Server
	done   chan struct{}
	once   sync.Once
	faults *Faults
	auth   *authState

	mu   sync.RWMutex // guards root contents, the log and the salt
	rev  int
	snap map[string]string
	log  []change
	salt int

	smu   sync.Mutex
	stats Stats
}

// NewServer starts a server for root and closes it when t finishes. The
// server reads root while serving requests; change the content only inside
// [Server.Update]. opts may be nil.
func NewServer(t testing.TB, root fs.FS, opts *Options) *Server {
	t.Helper()
	var o Options
	if opts != nil {
		o = *opts
	}
	if o.User == "" {
		o.User = "user"
	}
	if o.Password == "" {
		o.Password = "secret"
	}
	if o.Realm == "" {
		o.Realm = "davtest"
	}
	if o.DigestAlgorithm == "" {
		o.DigestAlgorithm = "MD5"
	}
	s := &Server{
		root:   root,
		opts:   o,
		prefix: strings.TrimSuffix("/"+strings.Trim(o.Prefix, "/"), "/"),
		done:   make(chan struct{}),
		faults: &Faults{},
		auth:   newAuthState(),
		snap:   map[string]string{},
		stats:  Stats{Methods: map[string]int{}},
	}
	s.mu.Lock()
	s.rescan()
	s.mu.Unlock()
	if o.Listener == nil {
		s.ts = httptest.NewServer(http.HandlerFunc(s.serve))
	} else {
		s.ts = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
		_ = s.ts.Listener.Close()
		s.ts.Listener = o.Listener
		s.ts.Start()
	}
	t.Cleanup(s.Close)
	return s
}

// Addr returns the listen address as host:port.
func (s *Server) Addr() string { return s.ts.Listener.Addr().String() }

// URL returns the URL of the served root collection, with a trailing slash.
func (s *Server) URL() string { return s.ts.URL + s.prefix + "/" }

// Close stops the server, releasing stalled requests first. It is safe to
// call more than once.
func (s *Server) Close() {
	s.once.Do(func() {
		close(s.done)
		s.ts.CloseClientConnections()
		s.ts.Close()
	})
}

// Faults returns the fault injector of the server.
func (s *Server) Faults() *Faults { return s.faults }

// Stats returns a copy of the request statistics.
func (s *Server) Stats() Stats {
	s.smu.Lock()
	defer s.smu.Unlock()
	out := s.stats
	out.Methods = make(map[string]int, len(s.stats.Methods))
	for k, v := range s.stats.Methods {
		out.Methods[k] = v
	}
	out.Log = slices.Clone(s.stats.Log)
	return out
}

// Update runs fn, which may change the served tree, and records the
// differences in the sync-collection change log. No request is served while
// fn runs.
func (s *Server) Update(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn()
	s.rescan()
}

func (s *Server) record(r *http.Request) {
	s.smu.Lock()
	defer s.smu.Unlock()
	s.stats.Requests++
	s.stats.Methods[r.Method]++
	s.stats.Log = append(s.stats.Log, r.Method+" "+r.URL.Path)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	if !s.authorize(w, r) {
		s.smu.Lock()
		s.stats.Unauthorized++
		s.smu.Unlock()
		return
	}
	f := s.faults.match(r, false)
	if f != nil {
		switch f.Kind {
		case FaultStatus:
			if f.RetryAfter != "" {
				w.Header().Set("Retry-After", f.RetryAfter)
			}
			http.Error(w, http.StatusText(f.Status), f.Status)
			return
		case FaultDrop:
			panic(http.ErrAbortHandler)
		case FaultETagChange:
			s.mu.Lock()
			s.salt++
			s.mu.Unlock()
		}
	}

	name, ok := s.name(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var rp *reply
	switch r.Method {
	case http.MethodOptions:
		rp = s.options()
	case http.MethodGet, http.MethodHead, "PROPFIND", "REPORT":
		s.mu.RLock()
		rp = s.dispatch(r, name, f)
		s.mu.RUnlock()
	default:
		rp = textReply(http.StatusMethodNotAllowed, "method not allowed")
		rp.header.Set("Allow", allowed)
	}
	s.write(w, r, rp, f)
}

const allowed = "OPTIONS, GET, HEAD, PROPFIND, REPORT"

// dispatch runs with the read lock held.
func (s *Server) dispatch(r *http.Request, name string, f *Fault) *reply {
	info, err := fs.Stat(s.root, name)
	if err != nil {
		return textReply(http.StatusNotFound, "not found")
	}
	if info.IsDir() && !strings.HasSuffix(r.URL.Path, "/") {
		// Apache answers 301 for a collection without its trailing slash.
		loc := (&url.URL{Path: r.URL.Path + "/", RawQuery: r.URL.RawQuery}).String()
		rp := textReply(http.StatusMovedPermanently, "moved")
		rp.header.Set("Location", loc)
		return rp
	}
	switch r.Method {
	case "PROPFIND":
		return s.propfind(r, name, info)
	case "REPORT":
		return s.report(r, name, info, f)
	}
	return s.content(r, name, info)
}

func (s *Server) options() *reply {
	rp := &reply{status: http.StatusOK, header: http.Header{}, body: []byte{}}
	rp.header.Set("DAV", "1, 2")
	rp.header.Set("Allow", allowed)
	rp.header.Set("MS-Author-Via", "DAV")
	return rp
}

// name maps a decoded request path to an fs name.
func (s *Server) name(p string) (string, bool) {
	if p == s.prefix || p == s.prefix+"/" {
		return ".", true
	}
	rest, ok := strings.CutPrefix(p, s.prefix+"/")
	if !ok {
		return "", false
	}
	rest = strings.TrimSuffix(rest, "/")
	return rest, fs.ValidPath(rest)
}

// href returns the escaped href of an fs name.
func (s *Server) href(name string, dir bool) string {
	var b strings.Builder
	b.WriteString(s.prefix)
	b.WriteString("/")
	if name != "." {
		parts := strings.Split(name, "/")
		for i, p := range parts {
			parts[i] = url.PathEscape(p)
		}
		b.WriteString(strings.Join(parts, "/"))
		if dir {
			b.WriteString("/")
		}
	}
	return b.String()
}

// reply is a response computed under the read lock and written without it.
type reply struct {
	status int
	header http.Header
	body   []byte

	// content replies go through [http.ServeContent].
	content bool
	data    []byte
	mod     time.Time
	name    string
}

func textReply(status int, msg string) *reply {
	rp := &reply{status: status, header: http.Header{}, body: []byte(msg + "\n")}
	rp.header.Set("Content-Type", "text/plain; charset=utf-8")
	return rp
}

func xmlReply(status int, body string) *reply {
	rp := &reply{status: status, header: http.Header{}, body: []byte(body)}
	rp.header.Set("Content-Type", "application/xml; charset=utf-8")
	return rp
}

func (s *Server) write(w http.ResponseWriter, r *http.Request, rp *reply, f *Fault) {
	if f != nil && f.Kind == FaultOversize {
		extra := f.Size
		if extra <= 0 {
			extra = 4 << 20
		}
		rp.pad(extra)
	}
	for k, v := range rp.header {
		w.Header()[k] = v
	}
	if f != nil {
		switch f.Kind {
		case FaultTruncate, FaultStall, FaultBadContentRange:
			w = &faultWriter{ResponseWriter: w, f: f, s: s, limit: -1}
		}
	}
	if rp.content {
		http.ServeContent(w, r, rp.name, rp.mod, bytes.NewReader(rp.data))
		return
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(rp.body)))
	w.WriteHeader(rp.status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(rp.body) //nolint:gosec // G705: fake test server echoing its own fixed bodies
	}
}

func (rp *reply) pad(n int) {
	switch {
	case rp.content:
		rp.data = append(rp.data, make([]byte, n)...)
	case bytes.Contains(rp.body, []byte("</D:multistatus>")):
		filler := "<D:responsedescription>" + strings.Repeat("x", n) + "</D:responsedescription>"
		rp.body = bytes.Replace(rp.body, []byte("</D:multistatus>"), []byte(filler+"</D:multistatus>"), 1)
	default:
		rp.body = append(rp.body, bytes.Repeat([]byte(" "), n)...)
	}
}

// contentType returns the media type for name.
func contentType(name string, dir bool) string {
	if dir {
		return "httpd/unix-directory"
	}
	if t := mime.TypeByExtension(path.Ext(name)); t != "" {
		return t
	}
	return "application/octet-stream"
}
