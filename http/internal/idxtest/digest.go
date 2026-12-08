package idxtest

import (
	"crypto/md5" //nolint:gosec // RFC 7616 still defines MD5; this is a test server
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
)

// Digest is a user the fake server accepts under Digest authentication.
type Digest struct {
	// User and Password are the accepted credentials.
	User, Password string

	// Realm is the protection space. Default "idxtest".
	Realm string
}

const digestNonce = "5e1c0ffee5e1c0ffee"

func (d *Digest) realm() string {
	if d.Realm == "" {
		return "idxtest"
	}
	return d.Realm
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // see import
	return hex.EncodeToString(sum[:])
}

// check answers 401 with a challenge unless r carries a valid response. It
// reports whether the request may proceed.
func (d *Digest) check(w http.ResponseWriter, r *http.Request) bool {
	p := parseDigest(r.Header.Get("Authorization"))
	if p != nil && p["username"] == d.User && p["realm"] == d.realm() && p["nonce"] == digestNonce && p["qop"] == "auth" {
		ha1 := md5hex(d.User + ":" + d.realm() + ":" + d.Password)
		ha2 := md5hex(r.Method + ":" + p["uri"])
		want := md5hex(strings.Join([]string{ha1, p["nonce"], p["nc"], p["cnonce"], p["qop"], ha2}, ":"))
		if subtle.ConstantTimeCompare([]byte(want), []byte(p["response"])) == 1 {
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", `Digest realm="`+d.realm()+`", qop="auth", nonce="`+digestNonce+`", algorithm=MD5`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
	return false
}

// parseDigest reads the parameters of an "Authorization: Digest ..." value.
func parseDigest(h string) map[string]string {
	rest, ok := strings.CutPrefix(h, "Digest ")
	if !ok {
		return nil
	}
	out := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		key, after, ok := strings.Cut(rest, "=")
		if !ok {
			return nil
		}
		key = strings.ToLower(strings.TrimSpace(key))
		var val string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				return nil
			}
			val, after = after[1:1+end], after[end+2:]
		} else {
			val, after, _ = strings.Cut(after, ",")
			after = "," + after
		}
		out[key] = strings.TrimSpace(val)
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(after), ","))
	}
	return out
}
