package httpx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/BeatGlow/fs"
)

// Limits on what a server can make the client ask the user for.
const (
	// maxCredentialAttempts is how often the credentials provider is called
	// for one origin and realm, since the last success, before the client
	// gives up.
	maxCredentialAttempts = 3

	// maxProviderCallsPerOrigin is how often the provider is called for one
	// origin in the lifetime of the client, all realms together.
	maxProviderCallsPerOrigin = 16

	// maxRealmsPerOrigin is how many realms the client answers for one
	// origin. A server that invents a new realm per request would
	// otherwise get a fresh set of attempts for each.
	maxRealmsPerOrigin = 8
)

// authError is a sentinel authentication failure. It always matches
// [fs.ErrPermission], and also [fs.ErrAuth] when login failed, or
// [errors.ErrUnsupported] when the client has no way to log in.
type authError struct {
	msg         string
	login       bool // matches fs.ErrAuth
	unsupported bool // matches errors.ErrUnsupported
}

func (e *authError) Error() string { return e.msg }

// Is reports whether target is [fs.ErrPermission], and for the matching kind
// of error [fs.ErrAuth] or [errors.ErrUnsupported].
func (e *authError) Is(target error) bool {
	switch target {
	case fs.ErrPermission:
		return true
	case fs.ErrAuth:
		return e.login
	case errors.ErrUnsupported:
		return e.unsupported
	}
	return false
}

var (
	// ErrAuthUnsupported is returned when the server offers only schemes
	// the client can't use, or only Basic or Bearer over plain http without
	// AllowInsecureAuth. The error text lists the offered schemes. It matches
	// [fs.ErrPermission] and [errors.ErrUnsupported] but not [fs.ErrAuth]:
	// no credentials could have helped, so a caller that prompts for a
	// password on [fs.ErrAuth] must not prompt here. [fs.Classify] reports it
	// as [fs.ClassUnsupported].
	ErrAuthUnsupported error = &authError{msg: "httpx: no supported authentication scheme", unsupported: true}

	// ErrAuthFailed is returned when the credentials provider gave up, no
	// credentials were available, or the server rejected the credentials. It
	// matches [fs.ErrAuth] and [fs.ErrPermission].
	ErrAuthFailed error = &authError{msg: "httpx: authentication failed", login: true}
)

// Auth handles 401 challenges (RFC 9110 §11): Bearer through a hook, Digest
// (RFC 7616: MD5, SHA-256, SHA-512/256, -sess, qop=auth) and Basic
// (RFC 7617). Basic and Bearer travel over TLS only unless AllowInsecureAuth.
// The order of preference is Bearer, Digest, Basic. Credentials are cached per origin and realm.
type Auth struct {
	// URL is the URL the file system was opened with, passed to Credentials
	// as fs.CredentialRequest.URL after its password is removed (the user
	// name is replaced by the one found in the request URL, if any). Nil:
	// the request URL is used.
	URL *url.URL

	// Name is the advertised server name, passed on as
	// fs.CredentialRequest.Name. Empty unless opened through discovery.
	Name string

	// Credentials supplies the user name and password for Basic and Digest.
	// It is called when the server asks, with Attempt counting from 1 for
	// each origin and realm. The client stops after [fs.ErrNoCredentials] or
	// 3 attempts. Nil: Basic and Digest are not available.
	Credentials fs.CredentialsProvider

	// Bearer returns the token for "Authorization: Bearer". It is called
	// again after a 401 on a request that used a cached token, so callers
	// can refresh. Nil: Bearer is not available.
	Bearer func(ctx context.Context) (string, error)

	// AllowInsecureAuth permits Basic and Bearer over plain http. Default
	// false. Digest is always allowed.
	AllowInsecureAuth bool
}

// session is the authentication state for one origin and realm. Fields other
// than confirmed and nc are immutable; replacing credentials creates a new
// session so a request can tell whether the state moved since it was sent.
type session struct {
	scheme    string // "basic", "digest" or "bearer"
	realm     string
	creds     fs.Credentials
	token     string
	dig       digestChallenge
	nc        uint32 // guarded by authState.mu
	confirmed bool   // guarded by authState.mu: a request using it succeeded

	// req and pending track a provider answer that the credentials
	// observer has not been told about yet. req is immutable; pending is
	// guarded by authState.mu and cleared by claim, so each answer is
	// reported once however many requests race on it.
	req     fs.CredentialRequest
	pending bool
}

type originAuth struct {
	sessions map[string]*session // by realm
	last     *session            // preemptive choice: last confirmed
	attempts map[string]int      // provider calls by realm since the last success
	calls    int                 // provider calls, never reset

	// gates serialise provider and hook calls per realm. A gate is a
	// channel with room for one token, so waiting for it can honour ctx.
	gates map[string]chan struct{}
}

// authState holds the sessions. mu guards the fields of authState, originAuth
// and session and is never held while a user callback (the credentials
// provider or the Bearer hook) runs, or while waiting for a gate.
type authState struct {
	cfg     Auth
	mu      sync.Mutex
	origins map[string]*originAuth
}

func newAuthState(a *Auth) *authState {
	return &authState{cfg: *a, origins: map[string]*originAuth{}}
}

func (a *authState) origin(key string) *originAuth {
	oa := a.origins[key]
	if oa == nil {
		oa = &originAuth{sessions: map[string]*session{}, attempts: map[string]int{}, gates: map[string]chan struct{}{}}
		a.origins[key] = oa
	}
	return oa
}

// apply sets the Authorization header from the last confirmed session of the
// origin, if any, and returns the session used.
func (a *authState) apply(origin string, r *http.Request) *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	oa := a.origins[origin]
	if oa == nil || oa.last == nil {
		return nil
	}
	return a.useLocked(oa.last, r)
}

// use sets the Authorization header from s.
func (a *authState) use(s *session, r *http.Request) *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.useLocked(s, r)
}

func (a *authState) useLocked(s *session, r *http.Request) *session {
	switch s.scheme {
	case "bearer":
		r.Header.Set("Authorization", "Bearer "+s.token)
	case "basic":
		cred := base64.StdEncoding.EncodeToString([]byte(s.creds.Username + ":" + s.creds.Password))
		r.Header.Set("Authorization", "Basic "+cred)
	case "digest":
		cnonce, err := newCnonce()
		if err != nil {
			return nil // no header: the server answers 401 and respond reports the failure
		}
		s.nc++
		r.Header.Set("Authorization", digestHeader(s.dig, s.creds.Username, s.creds.Password, r.Method, r.URL.RequestURI(), cnonce, s.nc))
	}
	return s
}

// confirm records that a request using s was not rejected, so later requests
// to the origin send it preemptively. Only a success (2xx) resets the attempt
// count of the realm: a redirect, a 403 or a 5xx says nothing about the
// credentials and must not give a hostile server fresh attempts.
func (a *authState) confirm(origin string, s *session, success bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	oa := a.origin(origin)
	if success {
		oa.attempts[s.realm] = 0
	}
	if s.confirmed {
		return
	}
	s.confirmed = true
	oa.last = s
}

// plan is the scheme respond picked for a challenge.
type plan struct {
	scheme string // "bearer", "digest" or "basic"
	realm  string
	digest *digestChallenge
}

// choose picks the scheme to answer, preferring Bearer, Digest, Basic. Basic
// and Bearer are skipped over plain http unless AllowInsecureAuth is set.
func (a *authState) choose(r *http.Request, chs []challenge) (plan, error) {
	insecure := r.URL.Scheme != "https" && !a.cfg.AllowInsecureAuth
	refused := false
	if a.cfg.Bearer != nil {
		for _, c := range chs {
			if c.scheme != "bearer" {
				continue
			}
			if insecure {
				refused = true // a token never goes over plain http; try Digest
				break
			}
			return plan{scheme: "bearer", realm: c.params["realm"]}, nil
		}
	}
	var digest *digestChallenge
	var basic *challenge
	for _, c := range chs {
		switch c.scheme {
		case "digest":
			if d, ok := digestFromChallenge(c); ok && (digest == nil || d.rank < digest.rank) {
				digest = &d
			}
		case "basic":
			if basic == nil {
				c := c
				basic = &c
			}
		}
	}
	refused = refused || (basic != nil && insecure)
	switch {
	case digest != nil:
		return plan{scheme: "digest", realm: digest.realm, digest: digest}, nil
	case basic != nil && !insecure:
		return plan{scheme: "basic", realm: basic.params["realm"]}, nil
	case refused:
		return plan{}, fmt.Errorf("%w: Basic and Bearer over plain http need AllowInsecureAuth (server offers %s)", ErrAuthUnsupported, offered(chs))
	}
	return plan{}, fmt.Errorf("%w: server offers %s", ErrAuthUnsupported, offered(chs))
}

// respond handles a 401 for request r, which carried session used (nil when
// it carried none), and returns the session the retry must use. userHint is
// the user name from the request URL.
//
// Calls to the credentials provider and the Bearer hook for one origin and
// realm run one at a time. A request that has to wait gives up when ctx ends,
// and one that waited re-checks whether the request ahead of it already
// renewed the session.
func (a *authState) respond(ctx context.Context, origin string, r *http.Request, userHint string, h http.Header, used *session) (*session, error) {
	chs := parseChallenges(h.Values("Www-Authenticate"))
	if len(chs) == 0 {
		return nil, fmt.Errorf("%w: 401 without a challenge", ErrAuthUnsupported)
	}
	pl, err := a.choose(r, chs)
	if err != nil {
		return nil, err
	}
	gate, err := a.gate(origin, pl.realm)
	if err != nil {
		return nil, err
	}
	select {
	case gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-gate }()
	if pl.scheme == "bearer" {
		return a.respondBearer(ctx, origin, pl.realm, used)
	}
	return a.respondPassword(ctx, origin, r, userHint, pl, used)
}

// gate returns the gate of the realm, failing when the origin would have more
// than maxRealmsPerOrigin realms.
func (a *authState) gate(origin, realm string) (chan struct{}, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	oa := a.origin(origin)
	g := oa.gates[realm]
	if g == nil {
		if len(oa.gates) >= maxRealmsPerOrigin {
			return nil, fmt.Errorf("%w: server uses more than %d realms", ErrAuthFailed, maxRealmsPerOrigin)
		}
		g = make(chan struct{}, 1)
		oa.gates[realm] = g
	}
	return g, nil
}

func offered(chs []challenge) string {
	var names []string
	for _, c := range chs {
		if !slices.Contains(names, c.scheme) {
			names = append(names, c.scheme)
		}
	}
	return strings.Join(names, ", ")
}

// respondBearer runs with the realm's gate held and mu free.
func (a *authState) respondBearer(ctx context.Context, origin, realm string, used *session) (*session, error) {
	a.mu.Lock()
	oa := a.origin(origin)
	cur := oa.sessions[realm]
	var reject bool
	if cur != nil && cur != used && cur.scheme == "bearer" {
		a.mu.Unlock()
		return cur, nil // renewed while this request was in flight
	}
	reject = used != nil && used.scheme == "bearer" && !used.confirmed
	a.mu.Unlock()
	if reject {
		return nil, fmt.Errorf("%w: bearer token rejected", ErrAuthFailed)
	}
	tok, err := a.cfg.Bearer(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: bearer token: %w", ErrAuthFailed, err)
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: empty bearer token", ErrAuthFailed)
	}
	s := &session{scheme: "bearer", realm: realm, token: tok}
	a.mu.Lock()
	oa.sessions[realm] = s
	a.mu.Unlock()
	return s, nil
}

// requestURL returns the URL for a credentials request: the opened URL (or
// the request's) without a password, carrying userHint as user name.
func (a *authState) requestURL(wire *url.URL, userHint string) *url.URL {
	base := a.cfg.URL
	if base == nil {
		base = wire
	}
	u := fs.RequestURL(base)
	if userHint != "" {
		u.User = url.User(userHint)
	}
	return u
}

// respondPassword runs with the realm's gate held and mu free.
func (a *authState) respondPassword(ctx context.Context, origin string, r *http.Request, userHint string, pl plan, used *session) (*session, error) {
	realm := pl.realm
	a.mu.Lock()
	oa := a.origin(origin)
	cur := oa.sessions[realm]
	if cur != nil && cur != used && cur.scheme == pl.scheme {
		a.mu.Unlock()
		return cur, nil // renewed while this request was in flight
	}
	if d := pl.digest; d != nil && d.stale && used != nil && used == cur && used.scheme == "digest" {
		s := &session{scheme: "digest", realm: realm, creds: used.creds, dig: *d, confirmed: used.confirmed, req: used.req, pending: used.pending}
		oa.sessions[realm] = s
		if s.confirmed {
			oa.last = s
		}
		a.mu.Unlock()
		return s, nil
	}
	if a.cfg.Credentials == nil {
		a.mu.Unlock()
		return nil, fmt.Errorf("%w: no credentials configured: %w", ErrAuthFailed, fs.ErrNoCredentials)
	}
	if oa.attempts[realm] >= maxCredentialAttempts {
		a.mu.Unlock()
		return nil, fmt.Errorf("%w: credentials rejected after %d attempts", ErrAuthFailed, maxCredentialAttempts)
	}
	if oa.calls >= maxProviderCallsPerOrigin {
		a.mu.Unlock()
		return nil, fmt.Errorf("%w: credentials requested %d times for this server", ErrAuthFailed, maxProviderCallsPerOrigin)
	}
	oa.attempts[realm]++
	oa.calls++
	attempt := oa.attempts[realm]
	a.mu.Unlock()

	req := fs.CredentialRequest{
		URL:     a.requestURL(r.URL, userHint),
		Name:    a.cfg.Name,
		Realm:   realm,
		Attempt: attempt,
	}
	creds, err := a.cfg.Credentials.Credentials(ctx, req)
	if err != nil {
		if errors.Is(err, fs.ErrNoCredentials) {
			return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
		}
		return nil, fmt.Errorf("%w: credentials: %w", ErrAuthFailed, err)
	}
	s := &session{scheme: pl.scheme, realm: realm, creds: creds}
	if _, ok := a.cfg.Credentials.(fs.CredentialObserver); ok {
		s.req, s.pending = req, true
	}
	if pl.digest != nil {
		s.dig = *pl.digest
	}
	a.mu.Lock()
	oa.sessions[realm] = s
	if oa.last != nil && oa.last.realm == realm {
		oa.last = nil // the old confirmed session is stale
	}
	a.mu.Unlock()
	return s, nil
}

// claim returns the credential request of s if the answer it holds has not
// been reported yet, and marks it reported. It is the only place that clears
// pending, so a result is delivered once even when requests race.
func (a *authState) claim(s *session) (fs.CredentialRequest, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !s.pending {
		return fs.CredentialRequest{}, false
	}
	s.pending = false
	return s.req, true
}

// report tells the credentials observer, if there is one, the outcome for
// the answer s holds, unless it was reported already. It must run with mu
// free: the observer is a user callback.
func (a *authState) report(ctx context.Context, s *session, accepted bool) {
	req, ok := a.claim(s)
	if !ok {
		return
	}
	if obs, ok := a.cfg.Credentials.(fs.CredentialObserver); ok {
		obs.CredentialResult(ctx, req, accepted)
	}
}

// rejected reports a 401 on a request that carried s. It is a rejection of
// the answer only when the challenge is for the realm of s and is not a
// stale digest nonce, which asks for a new nonce, not new credentials; the
// answer stays pending otherwise.
func (a *authState) rejected(ctx context.Context, s *session, h http.Header) {
	for _, c := range parseChallenges(h.Values("Www-Authenticate")) {
		if c.params["realm"] != s.realm {
			continue
		}
		if c.scheme == "digest" {
			if d, ok := digestFromChallenge(c); ok && d.stale {
				return
			}
		}
		a.report(ctx, s, false)
		return
	}
}
