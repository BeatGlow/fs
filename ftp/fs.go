package ftp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"log/slog"
	"math"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/ftp/internal/ctrl"
	"github.com/BeatGlow/fs/ftp/internal/data"
	"github.com/BeatGlow/fs/ftp/internal/list"
	"github.com/BeatGlow/fs/ftp/internal/pool"
	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/internal/logx"
	"github.com/BeatGlow/fs/internal/statex"
)

const (
	// maxRetries bounds the runs of one operation on fresh connections.
	maxRetries = 3

	// maxLoginAttempts bounds the passwords asked for at [Dial].
	maxLoginAttempts = 3

	// quitTimeout bounds the QUIT sent when a connection is closed.
	quitTimeout = 2 * time.Second

	// readFilePrealloc caps the buffer allocated up front for a transfer,
	// since the size it is based on comes from the server.
	readFilePrealloc = 16 << 20

	// readCappedStart is the first buffer of a transfer of unknown size.
	readCappedStart = 32 << 10
)

// mlstFacts are the facts selected with OPTS MLST.
var mlstFacts = []string{"type", "size", "modify", "unique", "perm", "unix.mode", "unix.owner", "unix.group"}

// conn is a pooled control connection with what it learned about the
// server's data commands.
type conn struct {
	*ctrl.Conn
	st data.State
}

// Close sends QUIT and closes the connection.
func (c *conn) Close() error { return c.Quit(quitTimeout) }

// core is the state shared by an FS, its views and its files.
type core struct {
	opts     Options
	log      logx.Logger
	addr     string // host:port of the URL: the identity, for credential requests
	dialAddr string // host:port to connect to: addr, or the pinned fs.WithAddress
	host     string
	user     string // login name; "anonymous" for anonymous logins
	anon     bool
	tls      *tls.Config
	data     data.Config
	pool     *pool.Pool[*conn]
	state    *statex.Reporter // nil when the application passed no fs.WithStateFunc
	slots    chan struct{}    // one token per open regular File (MaxOpenFiles)

	ctx    context.Context //nolint:containedctx // cancelled by Close to stop calls in flight
	cancel context.CancelFunc
	closed atomic.Bool
	once   sync.Once

	// What the server refused with 500, 502 or 504. Commands are tried
	// whether or not FEAT lists them, and a refusal is remembered for all
	// connections, so each costs at most one round trip per FS.
	noREST atomic.Bool
	noEPSV atomic.Bool
	noMLST atomic.Bool
	noMLSD atomic.Bool
	noSIZE atomic.Bool
	noMDTM atomic.Bool
	noUTF8 atomic.Bool

	// tlsState is what the file system knows about TLS in the default
	// mode. It leaves tlsUnknown once, by compare-and-swap, so that two
	// transfers racing on an anonymous login can't set both outcomes.
	tlsState atomic.Int32

	credMu   sync.Mutex
	pass     string
	passOK   bool
	warnOnce sync.Once

	// anonWarnOnce guards the warning that an anonymous login in the
	// default TLS mode went on in plain text.
	anonWarnOnce sync.Once

	filesMu sync.Mutex
	files   map[*File]struct{} // open files with a stream, closed by shutdown

	dirMu sync.Mutex
	dirs  map[string]*cachedDir // LIST results, for Stat without MLST
}

// The values of core.tlsState.
const (
	// tlsUnknown: nothing decided yet.
	tlsUnknown int32 = iota

	// tlsPlain: TLS failed on an anonymous login; later logins skip it.
	tlsPlain

	// tlsProven: TLS has worked in full: a password login that was
	// encrypted with protected data connections, or, for an anonymous
	// login, a protected transfer that started. From then on a connection
	// that can't be encrypted is an error and not a fallback, which stops
	// an on-path attacker from stripping AUTH TLS from a later login.
	tlsProven
)

// cachedDir is a recent LIST result.
type cachedDir struct {
	ents  []list.Entry
	bytes int // dirBytes of ents
	at    time.Time

	// byName maps a name to the index of its first entry. It is built by
	// the first lookup in a large listing, under dirMu.
	byName map[string]int
}

// dirIndexMin is the listing size from which lookups use a map instead of
// a scan.
const dirIndexMin = 64

const (
	// dirCacheTTL is how long a LIST result answers Stat calls.
	dirCacheTTL = 5 * time.Second

	// dirCacheMax bounds the cached listings.
	dirCacheMax = 64

	// dirCacheBudget bounds the entries held by all cached listings
	// together, since a listing may have up to MaxDirEntries entries and
	// the cache is only a shortcut for Stat. One listing may use all of
	// it, pushing the others out; a longer one is not cached.
	dirCacheBudget = 20000

	// dirCacheBytes bounds the approximate memory of all cached listings,
	// since names and the strings of an entry have no length limit of
	// their own beyond the line length of the parsers.
	dirCacheBytes = 16 << 20

	// entryOverhead is what an entry costs besides its strings, rounded
	// up, in the estimate dirBytes makes.
	entryOverhead = 256
)

// dirBytes estimates the memory of a listing: the strings of every entry
// and a fixed cost for the entry itself.
func dirBytes(ents []list.Entry) int {
	n := len(ents) * entryOverhead
	for i := range ents {
		e := &ents[i]
		n += len(e.Name) + len(e.ModRaw) + len(e.Unique) + len(e.Perm) + len(e.Target) +
			len(e.Owner) + len(e.Group) + len(e.RawFacts)
	}
	return n
}

// cacheDir stores a copy of a LIST result. Expired listings are dropped on
// every call, and the oldest ones until the cache holds at most
// dirCacheBudget entries and dirCacheBytes bytes in at most dirCacheMax
// listings. A listing over either budget is not cached.
func (c *core) cacheDir(dir string, ents []list.Entry) {
	c.dirMu.Lock()
	defer c.dirMu.Unlock()
	delete(c.dirs, dir)
	now := time.Now()
	total, totalBytes := 0, 0
	for k, v := range c.dirs {
		if now.Sub(v.at) > dirCacheTTL {
			delete(c.dirs, k)
			continue
		}
		total += len(v.ents)
		totalBytes += v.bytes
	}
	size := dirBytes(ents)
	if len(ents) > dirCacheBudget || size > dirCacheBytes {
		return
	}
	if c.dirs == nil {
		c.dirs = map[string]*cachedDir{}
	}
	for len(c.dirs) > 0 && (total+len(ents) > dirCacheBudget || totalBytes+size > dirCacheBytes || len(c.dirs) >= dirCacheMax) {
		oldest, oldestAt := "", now.Add(time.Hour)
		for k, v := range c.dirs {
			if v.at.Before(oldestAt) {
				oldest, oldestAt = k, v.at
			}
		}
		total -= len(c.dirs[oldest].ents)
		totalBytes -= c.dirs[oldest].bytes
		delete(c.dirs, oldest)
	}
	// A copy of exact length: the caller goes on to change the entries it
	// got, and the parser's slice may have room to spare.
	kept := make([]list.Entry, len(ents))
	copy(kept, ents)
	c.dirs[dir] = &cachedDir{ents: kept, bytes: size, at: now}
}

// cachedEntry looks name up in a recent listing of dir.
func (c *core) cachedEntry(dir, name string) (list.Entry, bool, bool) {
	c.dirMu.Lock()
	defer c.dirMu.Unlock()
	d, ok := c.dirs[dir]
	if !ok || time.Since(d.at) > dirCacheTTL {
		return list.Entry{}, false, false
	}
	if len(d.ents) >= dirIndexMin {
		if d.byName == nil {
			d.byName = make(map[string]int, len(d.ents))
			for i := range d.ents {
				if _, dup := d.byName[d.ents[i].Name]; !dup {
					d.byName[d.ents[i].Name] = i
				}
			}
		}
		if i, found := d.byName[name]; found {
			return d.ents[i], true, true
		}
		return list.Entry{}, false, true
	}
	for i := range d.ents {
		if d.ents[i].Name == name {
			return d.ents[i], true, true
		}
	}
	return list.Entry{}, false, true
}

// FS is a read-only view of a directory on an FTP or FTPS server. It
// implements [io/fs.FS], [io/fs.ReadFileFS], [io/fs.ReadDirFS],
// [io/fs.StatFS] and [io/fs.SubFS], and the [github.com/BeatGlow/fs]
// interfaces on top of them. All methods are safe for concurrent use.
// Create one with [Dial] or fs.Open.
type FS struct {
	c    *core
	root string // absolute path on the server
	sub  bool   // a Sub view: Close does nothing
}

var (
	_ fs.FS           = (*FS)(nil)
	_ fs.TypedStatFS  = (*FS)(nil)
	_ fs.File         = (*File)(nil)
	_ gofs.ReadFileFS = (*FS)(nil)
	_ gofs.ReadDirFS  = (*FS)(nil)
	_ gofs.StatFS     = (*FS)(nil)
	_ gofs.SubFS      = (*FS)(nil)
	_ fs.Pinger       = (*FS)(nil)
)

// failState returns the state that a failed dial or redial with err leaves
// the FS in. An error that fits no class, and one that only shows the server
// answered, still means the FS is not usable, so both give
// [fs.StateUnreachable].
func failState(err error) fs.State {
	if s, ok := statex.StateOf(err); ok && s != fs.StateConnected {
		return s
	}
	return fs.StateUnreachable
}

// dialOptions is [Dial] with the options collected. It reports the state to
// opts.state: connecting, then connected, or the state the failure implies
// followed by closed.
func dialOptions(ctx context.Context, opts Options, addr, dialAddr, host, rootPath string, rootCAs tlsRoots) (*FS, error) {
	r := opts.state
	r.Set(fs.StateConnecting, nil)
	f, err := dialFS(ctx, opts, addr, dialAddr, host, rootPath, rootCAs)
	if err != nil {
		r.Set(failState(err), err)
		r.Close()
		return nil, err
	}
	r.Set(fs.StateConnected, nil)
	return f, nil
}

func dialFS(ctx context.Context, opts Options, addr, dialAddr, host, rootPath string, rootCAs tlsRoots) (*FS, error) {
	o, err := opts.resolved()
	if err != nil {
		return nil, err
	}
	bg, cancel := context.WithCancel(context.Background())
	c := &core{
		opts: o, log: o.log, addr: addr, dialAddr: dialAddr, host: host, user: o.User,
		ctx: bg, cancel: cancel, files: map[*File]struct{}{},
		slots: make(chan struct{}, o.MaxOpenFiles),
	}
	if c.user == "" || strings.EqualFold(c.user, "anonymous") || strings.EqualFold(c.user, "ftp") {
		c.anon = true
		if c.user == "" {
			c.user = "anonymous"
		}
	}
	if o.TLS != TLSNone {
		c.tls = rootCAs.config(o, host)
		if o.TLSConfig != nil && o.TLSConfig.InsecureSkipVerify {
			// The caller's own setting turns off verification, the
			// fingerprints and the trust provider alike.
			scheme := "ftp"
			if o.implicit {
				scheme = "ftps"
			}
			httpx.WarnInsecureTLS(ctx, c.log, &url.URL{Scheme: scheme, Host: addr})
		}
	}
	c.data = data.Config{
		Dialer:       o.Dialer,
		Timeout:      o.DataTimeout,
		DisableEPSV:  o.DisableEPSV,
		Policy:       data.PassivePolicy(o.PassiveAddress),
		AllowForeign: o.AllowForeignPassive,
		Active:       o.Active,
		Ports:        o.Ports,
		ActiveAddr:   o.activeAddr,
		Log:          o.log,
	}
	c.pool = pool.New(pool.Config[*conn]{
		Dial:      c.dial,
		Check:     func(ctx context.Context, cn *conn) error { return noop(ctx, cn, o.CallTimeout) },
		IsLimit:   isLimit,
		Max:       o.MaxConns,
		KeepAlive: max(o.KeepAlive, 0),
		MaxIdle:   o.MaxIdle,
	})

	// The first login may ask the credentials provider again after a
	// refused password.
	cn, err := c.firstLogin(ctx)
	if err != nil {
		c.shutdown()
		return nil, err
	}
	c.pool.Adopt(cn)
	root, err := c.resolveRoot(ctx, cn, rootPath)
	c.pool.Put(cn)
	if err != nil {
		c.shutdown()
		return nil, err
	}
	// Set only now: a failed dial shuts the core down without closing the
	// reporter, which dialOptions still needs for the failure state.
	c.state = o.state
	c.log.Debug(ctx, "ftp ready", slog.String(logx.KeyPath, root))
	return &FS{c: c, root: root}, nil
}

// firstLogin makes the first connection, asking for the password again
// when the server refuses it.
func (c *core) firstLogin(ctx context.Context) (*conn, error) {
	for attempt := 1; ; attempt++ {
		cn, err := c.login(ctx, attempt)
		if err == nil {
			return cn, nil
		}
		if !c.retryLogin(err, attempt) {
			return nil, err
		}
		c.credMu.Lock()
		c.passOK = false
		c.credMu.Unlock()
	}
}

// retryLogin reports whether a failed first login asks the credentials
// provider again. Only a refusal by the server of a password the provider
// gave qualifies: a provider error (no credentials included), the missing
// ACCT support and a connection limit end the login, since another
// password would not help and would only burn the user's attempts.
func (c *core) retryLogin(err error, attempt int) bool {
	var re *ctrl.ReplyError
	return !c.anon && c.opts.creds != nil && attempt < maxLoginAttempts &&
		errors.Is(err, ErrAuth) && errors.As(err, &re) && !isLimit(err)
}

// dial makes a new logged-in connection for the pool.
func (c *core) dial(ctx context.Context) (*conn, error) { return c.login(ctx, 0) }

// login connects and logs in. attempt is the credentials request number,
// or 0 to use the cached password.
func (c *core) login(ctx context.Context, attempt int) (*conn, error) {
	if c.closed.Load() {
		return nil, gofs.ErrClosed
	}
	o := &c.opts
	mode := ctrl.TLSPrefer
	switch o.TLS {
	case TLSNone:
		mode = ctrl.TLSNone
	case TLSPrefer:
		switch c.tlsState.Load() {
		case tlsProven:
			mode = ctrl.TLSExplicit
		case tlsPlain:
			mode = ctrl.TLSNone
		}
	case TLSExplicit, TLSRequired:
		mode = ctrl.TLSExplicit
	case TLSImplicit:
		mode = ctrl.TLSImplicit
	}
	dctx, cancel := context.WithTimeout(ctx, o.DialTimeout)
	defer cancel()
	cc, err := ctrl.Dial(dctx, ctrl.Config{
		Addr:        c.dialAddr,
		Host:        c.host,
		Dialer:      o.Dialer,
		DialTimeout: o.DialTimeout,
		CallTimeout: o.CallTimeout,
		Mode:        mode,
		TLS:         c.tls,
		MaxLines:    o.MaxReplyLines,
		Log:         c.log,
	})
	if err != nil {
		if mode == ctrl.TLSPrefer && c.fallBack(ctx, err) {
			return c.login(ctx, attempt)
		}
		return nil, err
	}
	cn := &conn{Conn: cc}
	fail := func(err error) (*conn, error) {
		_ = cc.Close()
		return nil, err
	}
	switch {
	case !cc.Secure() && o.RequireTLS:
		return fail(fmt.Errorf("%w: requiretls is set", ErrPlainLogin))
	case !cc.Secure() && !c.anon && o.TLS != TLSNone:
		// The server offered no TLS, refused it, or an attacker removed
		// it. Decided before USER and the credentials provider, so that
		// neither the user name nor the password leaves the client.
		return fail(fmt.Errorf("%w: set tls=none to allow a plain-text password", ErrPlainLogin))
	case !cc.Secure() && !c.anon:
		c.warnOnce.Do(func() {
			c.log.Warn(ctx, "ftp password login over plain text")
		})
	case !cc.Secure() && o.TLS == TLSPrefer:
		// The server offered no TLS, refused it, or an attacker removed
		// it; the default mode accepts that for public data. Said once
		// per file system, since a later login would only repeat it.
		c.anonWarnOnce.Do(func() {
			c.log.Warn(ctx, "ftp anonymous login without TLS")
		})
	}
	// The password is produced when the server asks for it (331), so the
	// credentials provider is not asked of a server that logs in on USER,
	// and never for an anonymous login.
	asked := false
	var answered *fs.CredentialRequest // set when the provider gave this login's password
	passFn := func(context.Context) (string, error) { return o.AnonymousPassword, nil }
	if !c.anon {
		passFn = func(ctx context.Context) (string, error) {
			asked = true
			pw, req, err := c.password(ctx, attempt)
			answered = req
			return pw, err
		}
	}
	if err := cc.LoginFunc(dctx, c.user, passFn); err != nil {
		if answered != nil && refusedLogin(err) {
			c.credentialResult(ctx, *answered, false)
		}
		return fail(err)
	}
	if answered != nil {
		c.credentialResult(ctx, *answered, true)
	}
	if asked {
		c.credMu.Lock()
		c.passOK = true
		c.credMu.Unlock()
	}
	setup := ctrl.SetupOptions{UTF8: !o.DisableUTF8 && !c.noUTF8.Load()}
	if !o.DisableMLSD {
		setup.Facts = mlstFacts
	}
	if err := cc.Setup(dctx, setup); err != nil {
		return fail(err)
	}
	if !c.anon && cc.Secure() && cc.Protected() {
		// Protected is set by Setup (PBSZ, PROT P), so this is the place
		// to see that TLS worked in full.
		c.tlsState.CompareAndSwap(tlsUnknown, tlsProven)
	}
	if setup.UTF8 && !cc.UTF8() {
		c.refused(dctx, &c.noUTF8, "OPTS UTF8")
	}
	cn.st.NoEPSV = c.noEPSV.Load()
	return cn, nil
}

// refusedLogin reports whether err is the server turning down the password
// it was sent: a 530 that is not a connection limit. The missing ACCT
// support, a lost connection and a 421 say nothing about the password.
func refusedLogin(err error) bool {
	var re *ctrl.ReplyError
	return errors.Is(err, ErrAuth) && errors.As(err, &re) && !isLimit(err)
}

// credentialResult tells the credentials provider, if it is a
// [fs.CredentialObserver], whether the server accepted its answer to req.
func (c *core) credentialResult(ctx context.Context, req fs.CredentialRequest, accepted bool) {
	if obs, ok := c.opts.creds.(fs.CredentialObserver); ok {
		obs.CredentialResult(ctx, req, accepted)
	}
}

// password returns the password for the login, asking the credentials
// provider once and caching the answer for the life of the FS. The request
// is non-nil only when the provider just answered it: a cached password, a
// static one from the URL and a declined request give nil, since the
// observer hears about each provider answer once.
func (c *core) password(ctx context.Context, attempt int) (string, *fs.CredentialRequest, error) {
	c.credMu.Lock()
	defer c.credMu.Unlock()
	if c.passOK || (attempt == 0 && c.pass != "") {
		return c.pass, nil, nil
	}
	if c.opts.creds == nil {
		c.pass = c.opts.password
		return c.pass, nil, nil
	}
	if attempt == 0 {
		attempt = 1
	}
	scheme := "ftp"
	if c.opts.implicit {
		scheme = "ftps"
	}
	u := &url.URL{Scheme: scheme, Host: c.addr, User: url.User(c.user)}
	req := fs.CredentialRequest{URL: fs.RequestURL(u), Attempt: attempt}
	cr, err := c.opts.creds.Credentials(ctx, req)
	switch {
	case errors.Is(err, fs.ErrNoCredentials) && attempt == 1 && c.opts.password != "":
		c.pass = c.opts.password
		return c.pass, nil, nil
	case err != nil:
		return "", nil, fmt.Errorf("%w: %w", ErrAuth, err)
	}
	c.pass = cr.Password
	return c.pass, &req, nil
}

// noop tests an idle connection.
func noop(ctx context.Context, cn *conn, d time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	r, err := cn.Cmd(ctx, "NOOP")
	if err != nil {
		return err
	}
	if r.Class() != 2 {
		cn.MarkBroken()
		return &ctrl.ReplyError{Cmd: "NOOP", Code: r.Code, Msg: r.Msg()}
	}
	return nil
}

// resolveRoot turns the URL path into an absolute server path and checks
// that it is a directory. "" and "/~" are the login directory and "/~/x"
// is x inside it.
func (c *core) resolveRoot(ctx context.Context, cn *conn, p string) (string, error) {
	var rel string
	switch {
	case p == "" || p == "/~":
	case strings.HasPrefix(p, "/~/"):
		rel = strings.Trim(p[3:], "/")
	default:
		root := path.Clean("/" + p)
		if err := ctrl.ValidArg(root); err != nil {
			return "", fmt.Errorf("ftp: root %q: %w", p, errBadName)
		}
		return root, c.checkDir(ctx, cn, root, p)
	}
	r, err := cn.Cmd(ctx, "PWD")
	if err != nil {
		return "", err
	}
	home, ok := parsePWD(r)
	if !ok {
		return "", fmt.Errorf("ftp: PWD: unexpected reply %q", r.String())
	}
	root := path.Clean(home + "/" + rel)
	if err := ctrl.ValidArg(root); err != nil {
		return "", fmt.Errorf("ftp: root %q: %w", p, errBadName)
	}
	return root, c.checkDir(ctx, cn, root, p)
}

func (c *core) checkDir(ctx context.Context, cn *conn, root, p string) error {
	e, err := c.statPath(ctx, cn, root)
	if err == nil && e.Type != list.TypeDir {
		err = errNotDir
	}
	if err != nil {
		err = c.pathError("stat", p, err)
		var pe *gofs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return fmt.Errorf("ftp: root %q: %w", p, err)
	}
	return nil
}

// parsePWD reads the directory from a 257 reply: the first quoted string,
// with "" standing for one quote (RFC 959 Appendix II).
func parsePWD(r ctrl.Reply) (string, bool) {
	if r.Code != 257 {
		return "", false
	}
	s := r.Msg()
	i := strings.IndexByte(s, '"')
	if i < 0 {
		return "", false
	}
	var b strings.Builder
	for j := i + 1; j < len(s); j++ {
		if s[j] != '"' {
			b.WriteByte(s[j])
			continue
		}
		if j+1 < len(s) && s[j+1] == '"' {
			b.WriteByte('"')
			j++
			continue
		}
		d := b.String()
		if !strings.HasPrefix(d, "/") {
			return "", false
		}
		return d, true
	}
	return "", false
}

func (c *core) shutdown() {
	c.once.Do(func() {
		c.closed.Store(true)
		c.cancel()
		c.filesMu.Lock()
		files := make([]*File, 0, len(c.files))
		for f := range c.files {
			files = append(files, f)
		}
		c.filesMu.Unlock()
		for _, f := range files {
			f.dropStream(true)
		}
		c.pool.Close()
		c.state.Close()
	})
}

// Ping sends one NOOP on a control connection and waits for the reply. A
// NOOP shows that the control connection and the server's command loop
// answer, and moves no data. It goes through the same path as any other
// call: a connection from the pool, or a new login when none is free, and a
// lost connection is replaced first (see [Options.RetryTimeout]). The result
// updates the state reported to [github.com/BeatGlow/fs.WithStateFunc]. The
// whole call, reconnecting included, takes no longer than
// [Options.CallTimeout] (the timeout parameter, default 30s) or ctx,
// whichever ends first. A nil ctx means no cancellation beyond the timeout.
// On a closed FS the error matches [io/fs.ErrClosed]. Other errors are a
// [*io/fs.PathError] with operation "ping" and path ".".
func (f *FS) Ping(ctx context.Context) error {
	c := f.c
	ctx, done, err := c.begin(ctx, "ping", ".")
	if err != nil {
		return err
	}
	defer done()
	callCtx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
	defer cancel()
	err = c.call(callCtx, func(ctx context.Context, cn *conn) error {
		return noop(ctx, cn, c.opts.CallTimeout)
	})
	// The caller's ctx, not callCtx: running out of CallTimeout says the
	// server did not answer, and Observe must see that.
	c.state.Observe(ctx, err)
	return c.pathError("ping", ".", err)
}

// Type returns "ftp".
func (f *FS) Type() string { return "ftp" }

// Close closes the connections, sending QUIT on idle ones and cutting
// transfers in progress. It is safe to call more than once; later calls on
// the FS, its views and its files fail with [io/fs.ErrClosed]. Closing a
// view made by [FS.Sub] does nothing.
func (f *FS) Close() error {
	if !f.sub {
		f.c.shutdown()
	}
	return nil
}

// begin prepares one operation. The returned context ends when ctx ends or
// the file system is closed; a nil ctx means no cancellation of its own.
func (c *core) begin(ctx context.Context, op, name string) (context.Context, context.CancelFunc, error) {
	if c.closed.Load() {
		return nil, nil, &gofs.PathError{Op: op, Path: name, Err: gofs.ErrClosed}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, &gofs.PathError{Op: op, Path: name, Err: err}
	}
	if ctx == context.Background() {
		// Nothing to merge: c.ctx is cancelled by Close, as the derived
		// context would be.
		return c.ctx, noCancel, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.ctx, cancel)
	return ctx, func() { stop(); cancel() }, nil
}

// noCancel is the cancel function of a context that needs none.
func noCancel() {}

// get takes a connection from the pool, waiting at most CallTimeout for a
// free one beyond the dial time.
func (c *core) get(ctx context.Context) (*conn, error) {
	wait := addDuration(c.opts.CallTimeout, c.opts.DialTimeout)
	gctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	cn, err := c.pool.Get(gctx)
	// Connections logged in over TLS before the switch to plain text are
	// discarded. The pool holds at most MaxConns of them, so a bounded
	// number of rounds ends the loop even if every login comes back
	// protected.
	for discarded := 0; err == nil && c.tlsState.Load() == tlsPlain && cn.Protected(); discarded++ {
		c.pool.Discard(cn)
		if discarded > c.opts.MaxConns {
			return nil, errors.New("ftp: connections keep coming back protected after the switch to plain text")
		}
		cn, err = c.pool.Get(gctx)
	}
	if err != nil {
		if errors.Is(err, pool.ErrClosed) || c.closed.Load() {
			return nil, gofs.ErrClosed
		}
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil, fmt.Errorf("ftp: no connection free within %v: %w", wait, err)
		}
		return nil, err
	}
	return cn, nil
}

// addDuration returns a+b, or the largest duration if the sum overflows.
// Both are assumed not negative.
func addDuration(a, b time.Duration) time.Duration {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// call runs fn on a pooled connection. When fn fails in a way that may
// pass (a lost connection, a transient reply), call runs it again on
// another connection, up to maxRetries times and RetryTimeout in all, so fn
// must be safe to repeat.
//
// A control connection that was lost (see [ctrl.ErrBroken]) is the one
// event call reports to the state function: reconnecting when the next
// attempt starts, connected again once it holds a working connection, and
// the state the failure implies when the attempts end without one. A call
// that ends because ctx is done or the FS closed says nothing, and neither
// does an extra connection that the pool opens for concurrency.
func (c *core) call(ctx context.Context, fn func(ctx context.Context, cn *conn) error) error {
	start := time.Now()
	reconnecting := false
	for attempt := 1; ; attempt++ {
		cn, err := c.get(ctx)
		if err == nil {
			if reconnecting {
				c.state.Set(fs.StateConnected, nil)
				reconnecting = false
			}
			err = fn(ctx, cn)
			c.pool.Put(cn)
			if err == nil {
				return nil
			}
		}
		if !c.retry(ctx, err, attempt, start) {
			if (reconnecting || errors.Is(err, ctrl.ErrBroken)) && ctx.Err() == nil && !c.closed.Load() {
				c.state.Set(failState(err), err)
			}
			return err
		}
		if !reconnecting && errors.Is(err, ctrl.ErrBroken) {
			reconnecting = true
			c.state.Set(fs.StateReconnecting, err)
		}
	}
}

// fallBack reports whether err, a TLS failure in the default mode, lets
// the file system go on in plain text: only for anonymous logins, whose
// data is public and which send no password. Later logins skip TLS. Once
// TLS has worked on this file system (tlsProven) a failure is an error,
// since a server that encrypted before has no reason to stop. The state
// changes by compare-and-swap only, so of two failures racing with a
// success exactly one outcome holds.
func (c *core) fallBack(ctx context.Context, err error) bool {
	if !c.anon || c.opts.TLS != TLSPrefer || c.opts.RequireTLS ||
		!errors.Is(err, ctrl.ErrHandshake) && !errors.Is(err, data.ErrDial) && !errors.Is(err, data.ErrReuse) {
		return false
	}
	if c.tlsState.CompareAndSwap(tlsUnknown, tlsPlain) {
		c.log.Warn(ctx, "ftp TLS failed; going on in plain text for this anonymous login", slog.Any(logx.KeyErr, err))
		return true
	}
	return c.tlsState.Load() == tlsPlain
}

// open starts a transfer on cn. A TLS data connection that fails in the
// default mode on an anonymous login switches the file system to plain
// text; the error is retryable, and the retry logs in again without TLS.
func (c *core) open(ctx context.Context, cn *conn, r data.Request) (*data.Transfer, error) {
	tr, err := data.Open(ctx, cn.Conn, &c.data, &cn.st, r)
	if cn.st.EPSVRefused && !c.noEPSV.Load() {
		c.refused(ctx, &c.noEPSV, "EPSV")
	}
	if err != nil && cn.Protected() && c.fallBack(ctx, err) {
		cn.MarkBroken()
	}
	if err == nil && c.anon && cn.Protected() {
		c.tlsState.CompareAndSwap(tlsUnknown, tlsProven)
	}
	return tr, err
}

// retry decides whether to run an operation again after err, and waits a
// little before it does.
func (c *core) retry(ctx context.Context, err error, attempt int, start time.Time) bool {
	if ctx.Err() != nil || c.closed.Load() || c.opts.RetryTimeout <= 0 || attempt >= maxRetries ||
		time.Since(start) >= c.opts.RetryTimeout || !retryable(err) {
		return false
	}
	c.log.Debug(ctx, "ftp retry", slog.Int(logx.KeyAttempt, attempt), slog.Any(logx.KeyErr, err))
	t := time.NewTimer(time.Duration(attempt) * 100 * time.Millisecond)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// join returns the server path of name, a valid [io/fs] path below the root.
func (f *FS) join(name string) string {
	if name == "." {
		return f.root
	}
	if f.root == "/" {
		return "/" + name
	}
	return f.root + "/" + name
}

func baseName(name string) string {
	if name == "." {
		return "."
	}
	return path.Base(name)
}

func check(op, name string) error {
	if !gofs.ValidPath(name) {
		return &gofs.PathError{Op: op, Path: name, Err: gofs.ErrInvalid}
	}
	if ctrl.ValidArg(name) != nil {
		return &gofs.PathError{Op: op, Path: name, Err: errBadName}
	}
	return nil
}

// statPath describes the server path p. With MLST it is one command;
// without it a directory is found with CWD and a file with SIZE and MDTM,
// and as a last resort the parent is listed. Each command is bounded by
// CallTimeout, and the listing by ListTimeout.
func (c *core) statPath(ctx context.Context, cn *conn, p string) (list.Entry, error) {
	if p == "/" {
		return list.Entry{Name: "/", Type: list.TypeDir}, nil
	}
	if !c.opts.DisableMLSD && !c.noMLST.Load() {
		r, err := cn.Cmd(ctx, "MLST", p)
		if err != nil {
			return list.Entry{}, err
		}
		switch {
		case r.Code == 250:
			e, err := list.ParseMLST(r.Lines)
			if err == nil && e.Type == list.TypeLink {
				// Stat follows links, as io/fs expects: ask what the target
				// is. MLST already told that the path exists, so the parent
				// is not listed.
				pe, perr := c.probe(ctx, cn, p, true)
				if perr != nil {
					return list.Entry{}, perr
				}
				pe.Name = e.Name
				return pe, nil
			}
			if err == nil && e.Type != list.TypeUnknown {
				return e, nil
			}
		case isUnsupportedCode(r.Code):
			c.refused(ctx, &c.noMLST, "MLST")
		case r.Class() == 5 && !cn.Features().Has("MLST"):
			// MLST is not listed, so any 5yz may mean the command is
			// unknown: the fallbacks below find out what p is.
		default:
			return list.Entry{}, &ctrl.ReplyError{Cmd: "MLST", Code: r.Code, Msg: r.Msg()}
		}
	}
	e, err := c.statFromParent(ctx, cn, p, false)
	if err == nil && e.Type == list.TypeLink {
		// Stat follows links, as io/fs expects: ask what the target is.
		pe, perr := c.probe(ctx, cn, p, true)
		if perr != nil {
			return list.Entry{}, perr
		}
		pe.Name = e.Name
		return pe, nil
	}
	if err == nil || cn.Broken() || retryable(err) {
		return e, err
	}
	// Not in the listing (hidden names, an unreadable parent): ask
	// directly.
	return c.probe(ctx, cn, p, false)
}

func isUnsupportedCode(code int) bool { return code == 500 || code == 502 || code == 504 }

// probe finds out what p is without MLST. When the server can't give the
// size of a file, probe looks p up in its parent's listing, unless
// known is set: the caller has seen p in a listing or in an MLST reply, so
// p is a file of unknown size and no listing is made.
func (c *core) probe(ctx context.Context, cn *conn, p string, known bool) (list.Entry, error) {
	r, err := cn.Cmd(ctx, "CWD", p)
	if err != nil {
		return list.Entry{}, err
	}
	if r.Class() == 2 {
		return list.Entry{Name: path.Base(p), Type: list.TypeDir}, nil
	}
	cwd := r
	e := list.Entry{Name: path.Base(p), Type: list.TypeFile}
	if c.noSIZE.Load() {
		return c.noSize(ctx, cn, p, known)
	}
	r, err = cn.Cmd(ctx, "SIZE", p)
	if err != nil {
		return list.Entry{}, err
	}
	switch {
	case r.Code == 213:
		n, perr := strconv.ParseInt(strings.TrimSpace(r.Msg()), 10, 64)
		if perr != nil || n < 0 {
			return list.Entry{}, fmt.Errorf("ftp: SIZE: unexpected reply %q", r.String())
		}
		e.Size, e.HasSize, e.SizeExact = n, true, true
	case isUnsupportedCode(r.Code):
		c.refused(ctx, &c.noSIZE, "SIZE")
		return c.noSize(ctx, cn, p, known)
	case r.Class() == 5 && cwd.Class() == 5:
		// Neither a directory nor a file. CWD's reply says more for a
		// path that should be a directory (a link the server won't
		// follow), and is as good for a missing file.
		return list.Entry{}, &ctrl.ReplyError{Cmd: "CWD", Code: cwd.Code, Msg: cwd.Msg()}
	default:
		return list.Entry{}, &ctrl.ReplyError{Cmd: "SIZE", Code: r.Code, Msg: r.Msg()}
	}
	if c.noMDTM.Load() {
		return e, nil
	}
	r, err = cn.Cmd(ctx, "MDTM", p)
	if err != nil {
		return list.Entry{}, err
	}
	if isUnsupportedCode(r.Code) {
		c.refused(ctx, &c.noMDTM, "MDTM")
	}
	if r.Code == 213 {
		raw := strings.TrimSpace(r.Msg())
		if t, err := list.ParseTime(raw); err == nil {
			e.ModTime, e.ModRaw = t, raw
		}
	}
	return e, nil
}

// noSize describes p when the server has no SIZE: a name in its parent's
// listing, even a bare NLST name, is a file of unknown size. With known set
// p is already known to exist and the listing is skipped.
func (c *core) noSize(ctx context.Context, cn *conn, p string, known bool) (list.Entry, error) {
	if known {
		return list.Entry{Name: path.Base(p), Type: list.TypeFile}, nil
	}
	pe, err := c.statFromParent(ctx, cn, p, true)
	if err == nil && pe.Type == list.TypeUnknown {
		pe.Type = list.TypeFile
	}
	return pe, err
}

// refused records that the server does not implement cmd, so that no
// connection asks again.
func (c *core) refused(ctx context.Context, flag *atomic.Bool, cmd string) {
	if !flag.Swap(true) {
		c.log.Debug(ctx, "ftp server does not implement "+cmd+"; not asking again")
	}
}

// statFromParent picks p's entry from a listing of its parent, so that
// Stat agrees with ReadDir on servers without MLST. A listing made in the
// last few seconds is used again.
// With anyType set, an entry of unknown type (an NLST name) counts.
func (c *core) statFromParent(ctx context.Context, cn *conn, p string, anyType bool) (list.Entry, error) {
	dir, base := path.Dir(p), path.Base(p)
	notFound := &ctrl.ReplyError{Cmd: "LIST", Code: 550, Msg: "not in the parent's listing"}
	if e, found, ok := c.cachedEntry(dir, base); ok {
		if !found {
			return list.Entry{}, notFound
		}
		return e, nil
	}
	// The listing of a big directory takes longer than a command, and has
	// the time of a directory read.
	lctx, cancel := context.WithTimeout(ctx, c.opts.ListTimeout)
	defer cancel()
	ents, err := c.listDir(lctx, cn, dir)
	if err != nil {
		return list.Entry{}, err
	}
	for i := range ents {
		if ents[i].Name == base && (anyType || ents[i].Type != list.TypeUnknown) {
			return ents[i], nil
		}
	}
	return list.Entry{}, notFound
}

// listDir lists the server directory dir. With MLSD the facts come with
// the names. With LIST it changes into dir first, so that names starting
// with "-" are not taken for options, and falls back to NLST names when no
// line could be parsed.
func (c *core) listDir(ctx context.Context, cn *conn, dir string) ([]list.Entry, error) {
	if !c.opts.DisableMLSD && !c.noMLSD.Load() {
		b, err := c.fetch(ctx, cn, data.Request{Cmd: "MLSD", Arg: dir})
		if err == nil {
			ents, skipped, err := list.ParseMLSD(b, c.opts.MaxDirEntries)
			if skipped > 0 {
				c.log.Debug(ctx, "ftp MLSD lines skipped", slog.Int("count", skipped))
			}
			return ents, err
		}
		switch {
		case unsupported(err):
			c.refused(ctx, &c.noMLSD, "MLSD")
		case cn.Features().Has("MLST") || cn.Broken() || replyCode(err)/100 != 5:
			return nil, err
		}
		// Unlisted, any 5yz may mean MLSD is unknown: LIST says more.
	}
	r, err := cn.Cmd(ctx, "CWD", dir)
	if err != nil {
		return nil, err
	}
	if r.Class() != 2 {
		return nil, &ctrl.ReplyError{Cmd: "CWD", Code: r.Code, Msg: r.Msg()}
	}
	b, err := c.fetch(ctx, cn, data.Request{Cmd: "LIST"})
	if err != nil {
		return nil, err
	}
	ents, skipped, err := list.ParseList(b, time.Now(), c.opts.MaxDirEntries)
	if err != nil || len(ents) > 0 || skipped == 0 {
		if err == nil {
			c.cacheDir(dir, ents)
		}
		return ents, err
	}
	c.log.Debug(ctx, "ftp LIST format not understood, using NLST", slog.Int("lines", skipped))
	b, err = c.fetch(ctx, cn, data.Request{Cmd: "NLST"})
	if err != nil {
		return nil, err
	}
	return list.ParseNames(b, c.opts.MaxDirEntries)
}

// fetch runs a transfer and returns its data, at most MaxListBytes.
func (c *core) fetch(ctx context.Context, cn *conn, r data.Request) ([]byte, error) {
	tr, err := c.open(ctx, cn, r)
	if err != nil {
		return nil, err
	}
	b, err := readCapped(ctx, tr, c.opts.MaxListBytes, 0, nil)
	if !tr.Close() {
		cn.MarkBroken()
	}
	if errors.Is(err, errOverLimit) {
		return nil, list.ErrTooMany
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}

// errOverLimit means a transfer held more data than the limit given to
// readCapped.
var errOverLimit = errors.New("ftp: data over the limit")

// chunkReader is the part of a [data.Transfer] that readCapped uses.
type chunkReader interface {
	Read(ctx context.Context, p []byte) (int, error)
}

// readCapped reads r to its end, failing with errOverLimit as soon as more
// than limit bytes have arrived. hint is the expected length, or 0 when it
// is not known. The buffer never grows beyond limit bytes. It is reallocated
// by doubling, the last step going straight to limit, so that a server
// sending without end costs at most about limit+limit/2 bytes at a time.
// Once the buffer holds limit bytes, a one-byte read shows whether the
// data goes on. With fl set, a transfer that falls below
// the throughput floor fails with a deadline error, whatever the size of
// each read.
func readCapped(ctx context.Context, r chunkReader, limit, hint int64, fl *floor) ([]byte, error) {
	// A slice cannot be longer than MaxInt: on 32-bit builds a limit of
	// 2 GiB or more would otherwise panic in make instead of failing.
	ceiling := min(limit, int64(math.MaxInt))
	first := int64(readCappedStart)
	if hint > 0 {
		// hint+1 would overflow for a hint of MaxInt64.
		first = ceiling
		if hint < ceiling {
			first = hint + 1
		}
	}
	buf := make([]byte, 0, min(first, readFilePrealloc, ceiling))
	for {
		if len(buf) == cap(buf) {
			if int64(cap(buf)) >= ceiling {
				// The buffer holds all that is allowed. One more byte
				// decides: end of data is fine, anything else is over.
				return probeEnd(ctx, r, buf, fl)
			}
			// Doubling past half the limit would leave two big buffers
			// live at the next step too, so go straight to the limit.
			c := min(2*int64(cap(buf)), ceiling)
			if c > ceiling/2 {
				c = ceiling
			}
			next := make([]byte, len(buf), c)
			copy(next, buf)
			buf = next
		}
		n, err := r.Read(ctx, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
		if fl.exceeded(int64(len(buf))) {
			return nil, fl.err()
		}
	}
}

// probeEnd finishes readCapped for a full buffer: it reads into a one-byte
// scratch slice until the transfer ends or a byte shows up.
func probeEnd(ctx context.Context, r chunkReader, buf []byte, fl *floor) ([]byte, error) {
	var one [1]byte
	for {
		n, err := r.Read(ctx, one[:])
		if n > 0 {
			return nil, errOverLimit
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
		if fl.exceeded(int64(len(buf))) {
			return nil, fl.err()
		}
	}
}

// Stat returns the file info of name.
func (f *FS) Stat(name string) (gofs.FileInfo, error) {
	return f.StatContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatContext is like [FS.Stat] and honours ctx.
func (f *FS) StatContext(ctx context.Context, name string) (fs.FileInfo, error) {
	fi, err := f.stat(ctx, "stat", name)
	if err != nil {
		return nil, err // not fi: a nil *fileInfo in an interface is not nil
	}
	return fi, nil
}

func (f *FS) stat(ctx context.Context, op, name string) (*fileInfo, error) {
	if err := check(op, name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, op, name)
	if err != nil {
		return nil, err
	}
	defer done()
	var e list.Entry
	err = f.c.call(ctx, func(ctx context.Context, cn *conn) error {
		e, err = f.c.statPath(ctx, cn, f.join(name))
		return err
	})
	if err != nil {
		return nil, f.c.pathError(op, name, err)
	}
	return newInfo(baseName(name), e), nil
}

// StatTyped is like [FS.Stat] but also reports the file system type, "ftp".
func (f *FS) StatTyped(name string) (fs.TypedFileInfo, error) {
	return f.StatTypedContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// StatTypedContext is like [FS.StatTyped] and honours ctx.
func (f *FS) StatTypedContext(ctx context.Context, name string) (fs.TypedFileInfo, error) {
	fi, err := f.stat(ctx, "stat", name)
	if err != nil {
		return nil, err
	}
	return fi, nil
}

// ReadDir lists the directory name, sorted by file name.
func (f *FS) ReadDir(name string) ([]gofs.DirEntry, error) {
	return f.ReadDirContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadDirContext is like [FS.ReadDir] and honours ctx. It uses MLSD when the
// server offers it and LIST otherwise; see the package documentation for
// what LIST can't tell. Names that are not valid UTF-8, or that hold a
// slash, are left out.
func (f *FS) ReadDirContext(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := check("readdir", name); err != nil {
		return nil, err
	}
	ctx, done, err := f.c.begin(ctx, "readdir", name)
	if err != nil {
		return nil, err
	}
	defer done()
	out, err := f.c.readDir(ctx, f.join(name))
	if err != nil {
		return nil, f.c.pathError("readdir", name, err)
	}
	return out, nil
}

// readDir lists the server directory dir as sorted entries. A failed
// listing is told apart from a file with a stat.
func (c *core) readDir(parent context.Context, dir string) ([]fs.DirEntry, error) {
	ctx, stop := context.WithTimeout(parent, c.opts.ListTimeout)
	defer stop()
	var ents []list.Entry
	err := c.call(ctx, func(ctx context.Context, cn *conn) error {
		var err error
		ents, err = c.listDir(ctx, cn, dir)
		if err != nil && !cn.Broken() && !retryable(err) {
			e, serr := c.statPath(ctx, cn, dir)
			if serr == nil && e.Type != list.TypeDir {
				return errNotDir
			}
		}
		if err == nil {
			ents, err = c.resolveUnknown(ctx, cn, dir, ents)
			if probesTimedOut(parent, ctx, err) {
				// The listing is complete; only the probes ran out of
				// time. The entries left are shown as plain files.
				c.log.Debug(ctx, "ftp ListTimeout ended the probes", slog.String(logx.KeyPath, dir))
				err = nil
			}
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, 0, len(ents))
	infos := make([]fileInfo, len(ents)) // one allocation for all entries
	for i := range ents {
		e := &ents[i]
		if !utf8.ValidString(e.Name) || strings.ContainsAny(e.Name, "/\x00") || e.Name == "." || e.Name == ".." {
			c.log.Debug(ctx, "ftp entry with unusable name skipped", slog.String(logx.KeyPath, dir))
			continue
		}
		infos[i] = fileInfo{name: e.Name, mode: modeOf(*e), e: *e}
		out = append(out, dirEntry{info: &infos[i]})
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	out = slices.CompactFunc(out, func(a, b fs.DirEntry) bool { return a.Name() == b.Name() })
	return out, nil
}

// probesTimedOut reports whether err, from the probes after a complete
// listing, is only the ListTimeout (ctx) running out, and not the caller's
// own deadline or cancellation (parent), which is an error however late
// its timer fires.
func probesTimedOut(parent, ctx context.Context, err error) bool {
	return err != nil && !expired(parent) && expired(ctx)
}

// expired reports whether the deadline of ctx has passed or ctx is done.
// The timer behind ctx may fire a moment after the socket deadline set
// from it, so an error caused by the deadline can come first.
func expired(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	d, ok := ctx.Deadline()
	return ok && !time.Now().Before(d)
}

// maxProbes bounds the entries of one listing that resolveUnknown asks the
// server about, three commands each at most. A hostile or sloppy server
// can leave every entry without a type; the rest stay unknown, are shown
// as plain files and are resolved by Stat or Open.
const maxProbes = 1024

// resolveUnknown stats the entries whose type the listing did not say
// (NLST names, and links, which the server follows on RETR), at most
// maxProbes of them. It does not list again: an entry that is not a
// directory and has no SIZE is a file of unknown size.
func (c *core) resolveUnknown(ctx context.Context, cn *conn, dir string, ents []list.Entry) ([]list.Entry, error) {
	probes := 0
	for i, e := range ents {
		if e.Type != list.TypeUnknown {
			continue
		}
		if ctrl.ValidArg(e.Name) != nil {
			continue
		}
		if probes++; probes > maxProbes {
			c.log.Debug(ctx, "ftp entries left unresolved", slog.String(logx.KeyPath, dir), slog.Int("max", maxProbes))
			break
		}
		sctx, cancel := context.WithTimeout(ctx, c.opts.CallTimeout)
		se, err := c.probe(sctx, cn, strings.TrimSuffix(dir, "/")+"/"+e.Name, true)
		cancel()
		if err != nil {
			if cn.Broken() || expired(ctx) {
				return ents, err
			}
			continue
		}
		se.Name = e.Name
		ents[i] = se
	}
	return ents, nil
}

// minThroughput is the slowest rate, in bytes per second, at which a read
// of a whole file, or of a ReadAt buffer, is still wanted. A server sending
// more slowly than this ends the read, however often it resets the
// per-read DataTimeout.
const minThroughput = 4 << 10

// maxWholeFileTimeout caps wholeFileTimeout and the time the throughput
// floor adds for the bytes received, so that a huge limit does not make a
// read last for days.
const maxWholeFileTimeout = 24 * time.Hour

// floor holds the reading of data to minThroughput. A read that began at
// start may take the grace period, which covers the commands before the
// data, and 1/minThroughput seconds for every byte received so far, so a
// transfer that goes on at the floor rate is never cut. A nil *floor allows
// everything.
//
// A floor with a burst limit (see [newStreamFloor]) also caps the credit that
// fast data banks: the time allowed beyond the time spent never exceeds
// burst, so a stream that stalls is cut about burst plus one DataTimeout after
// it slows down, however much it sent before. Without a burst limit the
// credit is unbounded, which is right for a call that has its own outer
// bound.
type floor struct {
	start time.Time
	grace time.Duration
	burst time.Duration // 0: no cap on banked credit
}

// newFloor starts a floor now with the given grace period.
func newFloor(grace time.Duration) *floor { return &floor{start: time.Now(), grace: grace} }

// newStreamFloor is like newFloor for a stream that stays open across many
// reads and has no outer bound. Its banked credit is capped at the grace
// period, CallTimeout, and at least a second: that is the slack a new stream
// starts with, so a stream never has more at a later point than at the
// start.
func newStreamFloor(grace time.Duration) *floor {
	fl := newFloor(grace)
	fl.burst = max(grace, time.Second)
	return fl
}

// allowed returns how long a transfer of n bytes so far may have taken.
func (fl *floor) allowed(n int64) time.Duration {
	secs := n / minThroughput
	if secs >= int64(maxWholeFileTimeout/time.Second) {
		return addDuration(fl.grace, maxWholeFileTimeout)
	}
	frac := time.Duration(n%minThroughput) * time.Second / minThroughput
	return addDuration(fl.grace, time.Duration(secs)*time.Second+frac)
}

// exceeded reports whether n bytes took longer than the floor allows.
func (fl *floor) exceeded(n int64) bool {
	if fl == nil {
		return false
	}
	elapsed := time.Since(fl.start)
	allowed := fl.allowed(n)
	if fl.burst > 0 && allowed-elapsed > fl.burst {
		// Forfeit the surplus above the cap: move start back so that the
		// credit left is exactly burst.
		fl.start = fl.start.Add(-(allowed - elapsed - fl.burst))
		elapsed = time.Since(fl.start)
	}
	return elapsed > allowed
}

// err is the error of a transfer below the floor. It matches
// [context.DeadlineExceeded].
func (fl *floor) err() error {
	return fmt.Errorf("ftp: transfer slower than %d bytes/s: %w", minThroughput, context.DeadlineExceeded)
}

// wholeFileTimeout returns the absolute bound on a read of the whole file:
// a command's time, plus the time n bytes need at minThroughput, at most
// maxWholeFileTimeout. n is the size the server reported; when it did not
// (known is false), n is MaxReadFile. The floor ends a slow read sooner;
// this bound also covers the commands that open the transfer.
func (c *core) wholeFileTimeout(n int64, known bool) time.Duration {
	if !known {
		n = c.opts.MaxReadFile
	}
	secs := min(n/minThroughput, int64(maxWholeFileTimeout/time.Second))
	return addDuration(c.opts.CallTimeout, time.Duration(secs)*time.Second)
}

// ReadFile returns the contents of the file name, read in one transfer. A
// file larger than [Options.MaxReadFile] fails with an error that matches
// [github.com/BeatGlow/fs.ErrFileTooLarge] (and so [io/fs.ErrInvalid]).
func (f *FS) ReadFile(name string) ([]byte, error) {
	return f.ReadFileContext(nil, name) //nolint:staticcheck // nil means no cancellation
}

// ReadFileContext is like [FS.ReadFile] and honours ctx.
func (f *FS) ReadFileContext(ctx context.Context, name string) ([]byte, error) {
	fi, err := f.stat(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	limit := f.c.opts.MaxReadFile
	if fi.Size() > limit {
		return nil, &gofs.PathError{Op: "readfile", Path: name, Err: errTooBig}
	}
	ctx, done, err := f.c.begin(ctx, "readfile", name)
	if err != nil {
		return nil, err
	}
	defer done()
	var out []byte
	err = f.c.call(ctx, func(ctx context.Context, cn *conn) error {
		// Only an exact size may shorten the deadline: a size fact can be
		// low, and the throughput floor bounds the read either way.
		size, exact := fi.exactSize()
		ctx, cancel := context.WithTimeout(ctx, f.c.wholeFileTimeout(min(max(size, 0), limit), exact))
		defer cancel()
		tr, err := f.c.open(ctx, cn, data.Request{Cmd: "RETR", Arg: f.join(name)})
		if err != nil {
			return err
		}
		defer func() {
			if !tr.Close() {
				cn.MarkBroken()
			}
		}()
		lim := limit
		if exact {
			lim = min(lim, size)
		}
		b, err := readCapped(ctx, tr, lim, fi.Size(), newFloor(f.c.opts.CallTimeout))
		switch {
		case errors.Is(err, errOverLimit) && exact:
			return fmt.Errorf("ftp: %w", fs.ErrChanged)
		case errors.Is(err, errOverLimit):
			return errTooBig
		case err != nil:
			return err
		}
		if err := f.c.checkEnd(ctx, cn, fi, f.join(name), int64(len(b))); err != nil {
			return err
		}
		out = b
		return nil
	})
	if err != nil {
		return nil, f.c.pathError("readfile", name, err)
	}
	return out, nil
}

// Sub returns a view of the directory dir. It shares the connections with
// f. Closing the view does nothing.
func (f *FS) Sub(dir string) (gofs.FS, error) {
	fi, err := f.stat(nil, "sub", dir) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, &gofs.PathError{Op: "sub", Path: dir, Err: errNotDir}
	}
	return &FS{c: f.c, root: f.join(dir), sub: true}, nil
}

// Open opens the named file or directory.
func (f *FS) Open(name string) (gofs.File, error) {
	file, err := f.OpenContext(nil, name) //nolint:staticcheck // nil means no cancellation
	if err != nil {
		return nil, err
	}
	return file, nil
}

// OpenContext is like [FS.Open] and honours ctx. Opening sends one stat; a
// regular file holds an open slot (see [Options.MaxOpenFiles]) until it is
// closed, and no connection until it is read.
func (f *FS) OpenContext(ctx context.Context, name string) (fs.File, error) {
	fi, err := f.stat(ctx, "open", name)
	if err != nil {
		return nil, err
	}
	file := &File{c: f.c, name: name, real: f.join(name), info: fi, dir: fi.IsDir(), mu: newLock(), small: newLock()}
	if !file.dir {
		if err := f.c.acquireSlot(ctx, name); err != nil {
			return nil, err
		}
		file.slot = true
	}
	return file, nil
}

// acquireSlot waits for a free open-file slot until ctx ends or the file
// system is closed.
func (c *core) acquireSlot(ctx context.Context, name string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case c.slots <- struct{}{}:
		return nil
	default:
	}
	select {
	case c.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return &gofs.PathError{Op: "open", Path: name, Err: ctx.Err()}
	case <-c.ctx.Done():
		return &gofs.PathError{Op: "open", Path: name, Err: gofs.ErrClosed}
	}
}
