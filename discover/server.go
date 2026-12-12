package discover

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BeatGlow/fs"
)

// ServerInfo describes a discovered server. It is a snapshot; [Server.Info]
// returns a new one each call.
type ServerInfo struct {
	// ID identifies the server within the neighbourhood: kind, host
	// identity and path. It is stable for the server's lifetime.
	ID string

	// Kind is the file system kind: "smb", "nfs", "webdav", "webdavs",
	// "sftp", "ftp" or "upnp".
	Kind string

	// Name is the advertised service name.
	Name string

	// Host is the host name the server announced, or "" if only addresses
	// are known. The URL uses an mDNS ".local" name, so host keys and
	// certificates stay bound to it, and the connection goes to the first
	// observed address through [fs.WithAddress], never through unicast DNS,
	// which a rogue DHCP or DNS server controls. Any other name (NetBIOS,
	// WS-Discovery) is for display only: the URL holds the first observed
	// address.
	Host string

	// Addrs are the known addresses with their ports, most preferred first.
	// They are what the server advertised and are not checked: a record can
	// name an address outside the local network, or one that belongs to
	// another host.
	Addrs []netip.AddrPort

	// Port is the port used in the URL, 0 if unknown.
	Port uint16

	// Path is the path part of the URL: an NFS export, a WebDAV root.
	Path string

	// User is a user name hint from the advertisement, never a password.
	User string

	// Domain is the Windows domain or NetBIOS workgroup, if any. It appears
	// in URL only together with a user name (smb://DOMAIN;user@host/);
	// otherwise it is a hint the application can show or prefill in its
	// login prompt.
	Domain string

	// Model is the device model, if advertised.
	Model string

	// Attrs holds other advertised data (DNS-SD TXT keys, lower-cased).
	Attrs map[string]string

	// Sources lists the backends that saw the server.
	Sources []Source

	// FirstSeen is when the server first appeared.
	FirstSeen time.Time

	// Version changes whenever any other field changes.
	Version uint64
}

func (i ServerInfo) clone() ServerInfo {
	i.Addrs = slices.Clone(i.Addrs)
	i.Sources = slices.Clone(i.Sources)
	if i.Attrs != nil {
		m := make(map[string]string, len(i.Attrs))
		for k, v := range i.Attrs {
			m[k] = v
		}
		i.Attrs = m
	}
	return i
}

// equalContent reports whether a and b agree on everything except Version.
func (i ServerInfo) equalContent(o ServerInfo) bool {
	if len(i.Attrs) != len(o.Attrs) {
		return false
	}
	for k, v := range i.Attrs {
		if ov, ok := o.Attrs[k]; !ok || ov != v {
			return false
		}
	}
	return i.ID == o.ID && i.Kind == o.Kind && i.Name == o.Name && i.Host == o.Host && i.Port == o.Port &&
		i.Path == o.Path && i.User == o.User && i.Domain == o.Domain && i.Model == o.Model &&
		slices.Equal(i.Addrs, o.Addrs) && slices.Equal(i.Sources, o.Sources)
}

// defaultPorts are omitted from URLs.
var defaultPorts = map[string]uint16{
	"smb": 445, "nfs": 2049, "webdav": 80, "webdavs": 443, "sftp": 22, "ftp": 21,
}

// buildURL returns the URL a server opens: kind://[DOMAIN;user@]host[:port]/path.
// host is a name, or "" to use the first address of addrs that has port; the
// default port of the kind is left out, and for smb a domain goes in the user
// part as "DOMAIN;user".
//
// For upnp the advertised path is the device description, which the upnp
// package takes as the desc query parameter; the URL path stays "/", the root
// container.
func buildURL(info ServerInfo) *url.URL {
	u := &url.URL{Scheme: info.Kind, Path: info.Path}
	if info.Kind == "upnp" && info.Path != "" {
		u.Path = "/"
		u.RawQuery = url.Values{"desc": {info.Path}}.Encode()
	}
	if u.Path == "" {
		u.Path = "/"
	}
	host := info.Host
	if host == "" {
		for _, ap := range info.Addrs {
			if info.Port == 0 || ap.Port() == info.Port {
				host = hostOfAddr(ap.Addr())
				break
			}
		}
		if host == "" && len(info.Addrs) > 0 {
			host = hostOfAddr(info.Addrs[0].Addr())
		}
	}
	u.Host = host
	if info.Port != 0 && info.Port != defaultPorts[info.Kind] {
		u.Host += ":" + strconv.Itoa(int(info.Port))
	}
	// The SMB domain goes into the URL only together with a user name
	// (smb://DOMAIN;user@host/). Without one it stays a hint in
	// ServerInfo.Domain: the empty-user form "DOMAIN;@host" is not defined.
	switch {
	case info.User == "":
	case info.Kind == "smb" && info.Domain != "":
		u.User = url.User(info.Domain + ";" + info.User)
	default:
		u.User = url.User(info.User)
	}
	return u
}

// hostOfAddr formats an address for a URL host: IPv6 in brackets, with the
// zone after a percent sign (URL.String escapes it as %25).
func hostOfAddr(a netip.Addr) string {
	if a.Is6() && !a.Is4In6() {
		return "[" + a.String() + "]"
	}
	return a.Unmap().String()
}

// Server is a discovered service. It is a file system of its own kind: its
// methods connect on first use through [fs.Open] with the options discover was
// given (credentials only with [WithDiscoveredCredentials]), and cache the
// connection. A Server of a kind that no package has registered reports
// Supported false and fails every file operation with an error wrapping
// [errors.ErrUnsupported].
//
// A Server whose open fails is not retried without limit: after three failed
// opens within ten minutes, file operations return an error wrapping the
// last one ("retry later") without contacting the server, until the oldest
// failure is ten minutes old. A successful open clears the count. A caller's
// context cancellation does not count as a failure.
//
// A Server stays usable after it disappears from the network, until Close.
// A Server is safe for concurrent use.
type Server struct {
	tbl   *table
	kind  string
	entry string // neighbourhood directory name, fixed at creation

	// info, url and the observations are guarded by tbl.mu.
	info ServerInfo
	url  *url.URL
	obs  map[obsKey]*observation
	pin  *urlPin // URL fields fixed by the first observation

	// origin is the source whose observation created the server and so set
	// its [Server.URL].
	origin Source

	omu     sync.Mutex
	cur     *connection   // the open file system, if any
	opening chan struct{} // non-nil while one caller connects
	closed  bool
	failed  []time.Time // times of recent failed opens, oldest first
	lastErr error       // the error of the latest failed open

	// handedOut is set when the credentials provider returned credentials
	// during the current connect attempt. connect clears it; attempts are
	// serialised by opening, so it belongs to one attempt (a goroutine
	// left over from an earlier attempt can at worst set it early, which
	// makes a failure count that might not have).
	handedOut atomic.Bool
}

const (
	// maxFailedOpens is how many failed opens a [Server] tolerates within
	// failedOpenWindow before it stops calling [fs.Open].
	maxFailedOpens   = 3
	failedOpenWindow = 10 * time.Minute
)

// backoff returns an error once the server has failed maxFailedOpens opens
// within failedOpenWindow, so a hostile machine that refuses every login
// cannot collect one credential response per application operation.
// s.omu must be held.
func (s *Server) backoff(now time.Time) error {
	s.failed = slices.DeleteFunc(s.failed, func(t time.Time) bool { return now.Sub(t) >= failedOpenWindow })
	if len(s.failed) < maxFailedOpens {
		return nil
	}
	return fmt.Errorf("discover: %d failed opens in the last %v, retry later: %w", len(s.failed), failedOpenWindow, s.lastErr)
}

// noteOpenFailure remembers a failed open. A caller's own cancellation and a
// closed Server say nothing about the remote machine and do not count. An
// expired caller deadline does count once the attempt handed credentials
// to the server: a machine that takes them and then stalls until the
// deadline would otherwise collect one response per operation. A cancel
// (the user navigated away) never counts, so it cannot lock out a good
// server.
// s.omu must be held.
func (s *Server) noteOpenFailure(ctx context.Context, err error) {
	if errors.Is(err, fs.ErrClosed) {
		return
	}
	if cerr := ctx.Err(); cerr != nil && errors.Is(err, cerr) {
		if errors.Is(cerr, context.Canceled) || !s.handedOut.Load() {
			return
		}
	}
	s.failed = append(s.failed, time.Now())
	s.lastErr = err
}

var (
	_ fs.FS         = (*Server)(nil)
	_ fs.ReadDirFS  = (*Server)(nil)
	_ fs.ReadFileFS = (*Server)(nil)
	_ fs.StatFS     = (*Server)(nil)
)

// Type returns the file system kind of the server: "nfs", "smb", ...
func (s *Server) Type() string { return s.kind }

// Info returns a snapshot of what is known about the server.
func (s *Server) Info() ServerInfo {
	s.tbl.mu.RLock()
	defer s.tbl.mu.RUnlock()
	return s.info.clone()
}

// URL returns the URL [fs.Open] is given to connect. It never has a password.
// Once a server has a URL, later announcements do not change its host, port,
// path, user name or the address it uses; a conflicting announcement becomes
// a server of its own.
func (s *Server) URL() *url.URL {
	s.tbl.mu.RLock()
	defer s.tbl.mu.RUnlock()
	u := *s.url
	if s.url.User != nil {
		ui := *s.url.User
		u.User = &ui
	}
	return &u
}

// Supported reports whether a file system of the server's kind is registered,
// so file operations can succeed.
func (s *Server) Supported() bool { return slices.Contains(fs.Kinds(), s.kind) }

// Close closes the connection, if one was opened. Later file operations fail
// with an error wrapping [fs.ErrClosed]. Closing twice is not an error.
func (s *Server) Close() error {
	s.omu.Lock()
	if s.closed {
		s.omu.Unlock()
		return nil
	}
	s.closed = true
	c := s.cur
	s.cur = nil
	s.omu.Unlock()
	s.tbl.forgetOpened(s)
	if c != nil {
		return c.close()
	}
	return nil
}

// connection is one opened file system. Server keeps it until it is closed
// or an operation shows it is dead.
type connection struct{ fs.FS }

func (c *connection) close() error {
	if cl, ok := c.FS.(io.Closer); ok {
		return cl.Close()
	}
	return nil
}

// result passes err through after dropping c when it says the file system
// is closed: a closed file system never comes back, so the next operation
// connects again instead of failing for good. Other errors, including the
// ones about a server that changed, leave c alone; the file system itself
// reconnects when it can, and a changed server is for the application to
// decide.
func (s *Server) result(c *connection, err error) error {
	if err == nil || !errors.Is(err, fs.ErrClosed) {
		return err
	}
	s.omu.Lock()
	dropped := s.cur == c
	if dropped {
		s.cur = nil
		s.tbl.forgetOpened(s)
	}
	s.omu.Unlock()
	if dropped {
		_ = c.close()
	}
	return err
}

// fs returns the connected file system, connecting if needed. The first
// caller connects with its ctx; others wait for the result or their own ctx.
// A failed connection is not cached, but after maxFailedOpens failures
// within failedOpenWindow the server returns the last error without opening
// again until the oldest failure ages out.
func (s *Server) fs(ctx context.Context, op, name string) (*connection, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fail := func(err error) (*connection, error) {
		return nil, &fs.PathError{Op: op, Path: name, Err: err}
	}
	if !s.Supported() {
		return fail(errors.ErrUnsupported)
	}
	for {
		s.omu.Lock()
		switch {
		case s.closed:
			s.omu.Unlock()
			return fail(fs.ErrClosed)
		case s.cur != nil:
			c := s.cur
			s.omu.Unlock()
			return c, nil
		case s.opening == nil:
			if err := s.backoff(time.Now()); err != nil {
				s.omu.Unlock()
				return fail(err)
			}
			ch := make(chan struct{})
			s.opening = ch
			s.omu.Unlock()
			f, err := s.connect(ctx)
			var c *connection
			s.omu.Lock()
			s.opening = nil
			if err == nil && s.closed {
				err = fs.ErrClosed
			}
			if err == nil {
				c = &connection{f}
				s.cur = c
				s.failed, s.lastErr = nil, nil
				s.tbl.noteOpened(s)
			} else {
				s.noteOpenFailure(ctx, err)
			}
			s.omu.Unlock()
			close(ch)
			if err != nil {
				if f != nil && errors.Is(err, fs.ErrClosed) {
					_ = (&connection{f}).close()
				}
				return fail(err)
			}
			return c, nil
		default:
			ch := s.opening
			s.omu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return fail(ctx.Err())
			}
		}
	}
}

// pinnedName returns the name a credentials or trust prompt shows: the one the
// server's first observation carried. A later announcement from any machine on
// the network can replace [Server.Info]().Name, and a prompt must not change
// under a user who already decided about this server.
func (s *Server) pinnedName() string {
	s.tbl.mu.RLock()
	defer s.tbl.mu.RUnlock()
	if s.pin != nil && s.pin.name != "" {
		return s.pin.name
	}
	return s.info.Name
}

// pinnedAddr returns the address the server's first observation pinned, with
// its IPv6 zone, or the zero Addr.
func (s *Server) pinnedAddr() netip.Addr {
	s.tbl.mu.RLock()
	defer s.tbl.mu.RUnlock()
	if s.pin == nil || !s.pin.addr.IsValid() {
		return netip.Addr{}
	}
	return s.pin.addr.Addr().Unmap()
}

// provider returns the credentials provider for opening this server. It
// names the server in every request: Name is the advertised name and [Source]
// the mechanism that announced it.
//
// With share set, p also answers logins and keeps its KeyProvider method, if
// it has one. Without it the provider answers every login with
// [fs.ErrNoCredentials]. Either way it is a [fs.TrustProvider]: a file system
// that finds none decides about unknown host keys by itself (SFTP appends
// them to known_hosts), and a discovered server is not one the user chose.
// Trust goes to p if p is a TrustProvider and declines otherwise.
func (s *Server) provider(p fs.CredentialsProvider, share bool) fs.CredentialsProvider {
	name := s.pinnedName()
	source := string(s.origin)
	var h fs.Helper
	if share && p != nil {
		h.Credentials = func(ctx context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
			req.Name, req.Source = name, source
			c, err := p.Credentials(ctx, req)
			if err == nil && c != (fs.Credentials{}) {
				s.handedOut.Store(true)
			}
			return c, err
		}
		if kp, ok := p.(fs.KeyProvider); ok {
			h.Keys = kp.Keys
		}
	}
	tp, _ := p.(fs.TrustProvider)
	h.Trust = func(ctx context.Context, req fs.TrustRequest) (bool, error) {
		if tp == nil {
			return false, nil
		}
		req.Name = name
		return tp.Trust(ctx, req)
	}
	return fs.NewHelper(h)
}

// connect opens the file system for the server's [Server.URL].
func (s *Server) connect(ctx context.Context) (fs.FS, error) {
	s.handedOut.Store(false)
	return fs.Open(ctx, s.URL().String(), s.tbl.openOptions(s)...)
}

// OpenContext opens the named file, connecting first if needed.
func (s *Server) OpenContext(ctx context.Context, name string) (fs.File, error) {
	f, err := s.fs(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	file, err := f.OpenContext(ctx, name)
	return file, s.result(f, err)
}

// Open opens the named file.
func (s *Server) Open(name string) (gofs.File, error) {
	f, err := s.OpenContext(nil, name) //nolint:staticcheck // a nil context is valid in this module
	if err != nil {
		return nil, err
	}
	return f, nil
}

// StatContext returns the FileInfo of the named file, connecting first if needed.
func (s *Server) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	f, err := s.fs(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	info, err := f.StatContext(ctx, name)
	return info, s.result(f, err)
}

// Stat returns the FileInfo of the named file.
func (s *Server) Stat(name string) (fs.FileInfo, error) { return s.StatContext(nil, name) } //nolint:staticcheck // nil context is valid

// ReadDirContext reads the named directory, connecting first if needed.
func (s *Server) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	f, err := s.fs(ctx, "readdir", name)
	if err != nil {
		return nil, err
	}
	entries, err := f.ReadDirContext(ctx, name)
	return entries, s.result(f, err)
}

// ReadDir reads the named directory.
func (s *Server) ReadDir(name string) ([]fs.DirEntry, error) { return s.ReadDirContext(nil, name) } //nolint:staticcheck // nil context is valid

// ReadFileContext reads the named file, connecting first if needed.
func (s *Server) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	f, err := s.fs(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	data, err := f.ReadFileContext(ctx, name)
	return data, s.result(f, err)
}

// ReadFile reads the named file.
func (s *Server) ReadFile(name string) ([]byte, error) { return s.ReadFileContext(nil, name) } //nolint:staticcheck // nil context is valid

// entryName builds the neighbourhood directory name from a display name.
func entryName(name, kind string) string {
	name = strings.Map(func(r rune) rune {
		if r == '/' || r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, strings.TrimSpace(name))
	if name == "" || name == "." || name == ".." {
		name = "server"
	}
	return name + " (" + kind + ")"
}
