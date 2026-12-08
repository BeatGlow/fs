package httpx

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"personal/fs"
)

// maxCredentialAttempts is how often the credentials provider is called for
// one origin and realm before the client gives up.
const maxCredentialAttempts = 3

// authError is a sentinel authentication failure. It also matches
// fs.ErrPermission.
type authError struct{ msg string }

func (e *authError) Error() string { return e.msg }

// Is reports whether target is fs.ErrPermission.
func (e *authError) Is(target error) bool { return target == fs.ErrPermission }

var (
	// ErrAuthUnsupported is returned when the server offers only schemes
	// the client can't use. The error text lists the offered schemes.
	ErrAuthUnsupported error = &authError{"httpx: no supported authentication scheme"}

	// ErrAuthFailed is returned when the credentials provider gave up or
	// the server rejected the credentials.
	ErrAuthFailed error = &authError{"httpx: authentication failed"}
)

// Auth handles 401 challenges (RFC 9110 §11): Bearer through a hook, Digest
// (RFC 7616: MD5, SHA-256, SHA-512/256, -sess, qop=auth) and Basic
// (RFC 7617). Basic and Bearer travel over TLS only unless AllowInsecureAuth.
// The order of preference is Bearer, Digest, Basic. Credentials are cached per origin and realm.
type Auth struct {
	// Kind is the file system kind, passed to Credentials as
	// fs.CredentialRequest.Kind.
	Kind string

	// Credentials supplies the user name and password for Basic and Digest.
	// It is called when the server asks, with Attempt counting from 1 for
	// each origin and realm. The client stops after fs.ErrNoCredentials or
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
}

type originAuth struct {
	sessions map[string]*session // by realm
	last     *session            // preemptive choice: last confirmed
	attempts map[string]int      // provider calls by realm
}

type authState struct {
	cfg     Auth
	mu      sync.Mutex // also serialises provider and hook calls
	origins map[string]*originAuth
}

func newAuthState(a *Auth) *authState {
	return &authState{cfg: *a, origins: map[string]*originAuth{}}
}

func (a *authState) origin(key string) *originAuth {
	oa := a.origins[key]
	if oa == nil {
		oa = &originAuth{sessions: map[string]*session{}, attempts: map[string]int{}}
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

// confirm records that a request using s was not rejected.
func (a *authState) confirm(origin string, s *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.confirmed {
		return
	}
	s.confirmed = true
	oa := a.origin(origin)
	oa.last = s
	oa.attempts[s.realm] = 0
}

// respond handles a 401 for request r, which carried session used (nil when
// it carried none), and returns the session the retry must use. userHint is
// the user name from the request URL.
func (a *authState) respond(ctx context.Context, origin string, r *http.Request, userHint string, h http.Header, used *session) (*session, error) {
	chs := parseChallenges(h.Values("Www-Authenticate"))
	if len(chs) == 0 {
		return nil, fmt.Errorf("%w: 401 without a challenge", ErrAuthUnsupported)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	oa := a.origin(origin)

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
			return a.respondBearer(ctx, oa, c.params["realm"], used)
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
		return a.respondPassword(ctx, oa, r, userHint, "digest", digest.realm, digest, used)
	case basic != nil && !insecure:
		return a.respondPassword(ctx, oa, r, userHint, "basic", basic.params["realm"], nil, used)
	case refused:
		return nil, fmt.Errorf("%w: Basic and Bearer over plain http need AllowInsecureAuth (server offers %s)", ErrAuthUnsupported, offered(chs))
	}
	return nil, fmt.Errorf("%w: server offers %s", ErrAuthUnsupported, offered(chs))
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

func (a *authState) respondBearer(ctx context.Context, oa *originAuth, realm string, used *session) (*session, error) {
	cur := oa.sessions[realm]
	if cur != nil && cur != used && cur.scheme == "bearer" {
		return cur, nil // renewed while this request was in flight
	}
	if used != nil && used.scheme == "bearer" && !used.confirmed {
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
	oa.sessions[realm] = s
	return s, nil
}

func (a *authState) respondPassword(ctx context.Context, oa *originAuth, r *http.Request, userHint, scheme, realm string, d *digestChallenge, used *session) (*session, error) {
	cur := oa.sessions[realm]
	if cur != nil && cur != used && cur.scheme == scheme {
		return cur, nil // renewed while this request was in flight
	}
	if d != nil && d.stale && used != nil && used == cur && used.scheme == "digest" {
		s := &session{scheme: "digest", realm: realm, creds: used.creds, dig: *d, confirmed: used.confirmed}
		oa.sessions[realm] = s
		if s.confirmed {
			oa.last = s
		}
		return s, nil
	}
	if a.cfg.Credentials == nil {
		return nil, fmt.Errorf("%w: no credentials configured: %w", ErrAuthFailed, fs.ErrNoCredentials)
	}
	if oa.attempts[realm] >= maxCredentialAttempts {
		return nil, fmt.Errorf("%w: credentials rejected after %d attempts", ErrAuthFailed, maxCredentialAttempts)
	}
	oa.attempts[realm]++
	creds, err := a.cfg.Credentials.Credentials(ctx, fs.CredentialRequest{
		Kind:     a.cfg.Kind,
		Host:     r.URL.Host,
		Realm:    realm,
		Username: userHint,
		Attempt:  oa.attempts[realm],
	})
	if err != nil {
		if errors.Is(err, fs.ErrNoCredentials) {
			return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
		}
		return nil, fmt.Errorf("%w: credentials: %w", ErrAuthFailed, err)
	}
	s := &session{scheme: scheme, realm: realm, creds: creds}
	if d != nil {
		s.dig = *d
	}
	oa.sessions[realm] = s
	if oa.last != nil && oa.last.realm == realm {
		oa.last = nil // the old confirmed session is stale
	}
	return s, nil
}
