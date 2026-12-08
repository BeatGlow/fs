package davtest

import (
	"crypto/md5" //nolint:gosec // Digest authentication (RFC 7616) mandates MD5 for interoperability tests
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"hash"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// AuthMode selects the authentication a [Server] demands.
type AuthMode int

// The authentication modes.
const (
	// AuthNone accepts every request.
	AuthNone AuthMode = iota

	// AuthBasic demands HTTP Basic credentials (RFC 7617).
	AuthBasic

	// AuthDigest demands HTTP Digest credentials with qop=auth (RFC 7616).
	AuthDigest
)

type authState struct {
	mu     sync.Mutex
	nonces map[string]uint64 // nonce -> last nonce count
}

func newAuthState() *authState { return &authState{nonces: map[string]uint64{}} }

// authorize checks the credentials and writes the 401 challenge when they
// are missing or wrong.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) bool {
	switch s.opts.Auth {
	case AuthBasic:
		u, p, ok := r.BasicAuth()
		if ok && eq(u, s.opts.User) && eq(p, s.opts.Password) {
			return true
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q, charset="UTF-8"`, s.opts.Realm))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	case AuthDigest:
		if s.faults.match(r, true) != nil {
			s.auth.mu.Lock()
			clear(s.auth.nonces)
			s.auth.mu.Unlock()
		}
		ok, stale := s.checkDigest(r)
		if ok {
			return true
		}
		w.Header().Set("WWW-Authenticate", s.challenge(stale))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) newHash() hash.Hash {
	if s.opts.DigestAlgorithm == "SHA-256" {
		return sha256.New()
	}
	return md5.New() //nolint:gosec // see import
}

func (s *Server) h(parts ...string) string {
	h := s.newHash()
	h.Write([]byte(strings.Join(parts, ":")))
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) challenge(stale bool) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	nonce := hex.EncodeToString(b[:])
	s.auth.mu.Lock()
	s.auth.nonces[nonce] = 0
	s.auth.mu.Unlock()
	c := fmt.Sprintf(`Digest realm=%q, nonce=%q, opaque="davtest", qop="auth", algorithm=%s`,
		s.opts.Realm, nonce, s.opts.DigestAlgorithm)
	if stale {
		c += ", stale=true"
	}
	return c
}

// checkDigest verifies an Authorization: Digest header. stale is true when
// the credentials were right but the nonce is unknown or replayed.
func (s *Server) checkDigest(r *http.Request) (ok, stale bool) {
	rest, found := strings.CutPrefix(r.Header.Get("Authorization"), "Digest ")
	if !found {
		return false, false
	}
	p := authParams(rest)
	if p["username"] != s.opts.User || p["realm"] != s.opts.Realm || p["qop"] != "auth" ||
		p["uri"] != r.RequestURI || !strings.EqualFold(p["algorithm"], s.opts.DigestAlgorithm) {
		return false, false
	}
	ha1 := s.h(s.opts.User, s.opts.Realm, s.opts.Password)
	ha2 := s.h(r.Method, p["uri"])
	want := s.h(ha1, p["nonce"], p["nc"], p["cnonce"], p["qop"], ha2)
	if !eq(want, p["response"]) {
		return false, false
	}
	nc, err := strconv.ParseUint(p["nc"], 16, 64)
	if err != nil {
		return false, false
	}
	s.auth.mu.Lock()
	defer s.auth.mu.Unlock()
	last, known := s.auth.nonces[p["nonce"]]
	if !known || nc <= last {
		return false, true
	}
	s.auth.nonces[p["nonce"]] = nc
	return true, false
}

// authParams parses comma-separated key=value pairs with optional quoting.
func authParams(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		s = strings.TrimLeft(s, ", ")
		k, rest, ok := strings.Cut(s, "=")
		if !ok {
			break
		}
		k = strings.ToLower(strings.TrimSpace(k))
		var v string
		if strings.HasPrefix(rest, `"`) {
			end := 1
			for end < len(rest) && rest[end] != '"' {
				if rest[end] == '\\' {
					end++
				}
				end++
			}
			if end > len(rest) {
				end = len(rest)
			}
			v = strings.ReplaceAll(rest[1:min(end, len(rest))], `\"`, `"`)
			s = rest[min(end+1, len(rest)):]
		} else {
			v, s, _ = strings.Cut(rest, ",")
			v = strings.TrimSpace(v)
		}
		out[k] = v
	}
	return out
}
