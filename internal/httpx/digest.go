package httpx

import (
	"crypto/fips140"
	"crypto/md5" //nolint:gosec // RFC 7616 requires MD5 for interoperability with existing servers.
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
)

// digestAlg is a Digest hash algorithm (RFC 7616 §3.3).
type digestAlg struct {
	name string // as sent in the algorithm field
	hash func() hash.Hash
	sess bool
	md5  bool // not available when FIPS 140 is enforced
}

// digestAlgs lists the supported algorithms, most preferred first.
var digestAlgs = []digestAlg{
	{"SHA-512-256-sess", sha512.New512_256, true, false},
	{"SHA-512-256", sha512.New512_256, false, false},
	{"SHA-256-sess", sha256.New, true, false},
	{"SHA-256", sha256.New, false, false},
	{"MD5-sess", newMD5, true, true},
	{"MD5", newMD5, false, true},
}

// newMD5 is the only MD5 use in the module.
func newMD5() hash.Hash {
	return md5.New() //nolint:gosec // RFC 7616 requires MD5 for interoperability with existing servers.
}

// digestChallenge is the part of a Digest challenge the client acts on.
type digestChallenge struct {
	realm  string
	nonce  string
	opaque string
	alg    digestAlg
	qop    bool // qop=auth offered; false means the RFC 2069 form
	stale  bool
	rank   int // index in digestAlgs, lower is better
}

// digestFromChallenge returns the usable Digest parameters of c, or false
// when the algorithm or qop is not supported. MD5 is not supported when FIPS
// 140 is enforced (GODEBUG=fips140=only), where using it panics.
func digestFromChallenge(c challenge) (digestChallenge, bool) {
	d := digestChallenge{
		realm:  c.params["realm"],
		nonce:  c.params["nonce"],
		opaque: c.params["opaque"],
		stale:  strings.EqualFold(c.params["stale"], "true"),
	}
	if d.nonce == "" {
		return d, false
	}
	algName := c.params["algorithm"]
	if algName == "" {
		algName = "MD5"
	}
	found := false
	for i, a := range digestAlgs {
		if strings.EqualFold(a.name, algName) {
			d.alg, d.rank, found = a, i, true
			break
		}
	}
	if !found || d.alg.md5 && fips140.Enforced() {
		return d, false
	}
	if q, ok := c.params["qop"]; ok {
		for _, v := range strings.Split(q, ",") {
			if strings.EqualFold(strings.TrimSpace(v), "auth") {
				d.qop = true
			}
		}
		if !d.qop {
			return d, false // auth-int only
		}
	} else if d.alg.sess {
		return d, false // -sess needs a cnonce, which needs qop
	}
	return d, true
}

func hexHash(h func() hash.Hash, parts ...string) string {
	w := h()
	w.Write([]byte(strings.Join(parts, ":")))
	return hex.EncodeToString(w.Sum(nil))
}

// digestResponse computes the response value (RFC 7616 §3.4.1).
func digestResponse(d digestChallenge, user, pass, method, uri, cnonce string, nc uint32) string {
	h := d.alg.hash
	ha1 := hexHash(h, user, d.realm, pass)
	if d.alg.sess {
		ha1 = hexHash(h, ha1, d.nonce, cnonce)
	}
	ha2 := hexHash(h, method, uri)
	if !d.qop {
		return hexHash(h, ha1, d.nonce, ha2)
	}
	return hexHash(h, ha1, d.nonce, fmt.Sprintf("%08x", nc), cnonce, "auth", ha2)
}

// digestHeader builds the Authorization header value.
func digestHeader(d digestChallenge, user, pass, method, uri, cnonce string, nc uint32) string {
	var b strings.Builder
	b.WriteString("Digest username=" + quoteValue(user))
	b.WriteString(", realm=" + quoteValue(d.realm))
	b.WriteString(", uri=" + quoteValue(uri))
	b.WriteString(", algorithm=" + d.alg.name)
	b.WriteString(", nonce=" + quoteValue(d.nonce))
	if d.qop {
		fmt.Fprintf(&b, ", nc=%08x, cnonce=%s, qop=auth", nc, quoteValue(cnonce))
	}
	b.WriteString(", response=" + quoteValue(digestResponse(d, user, pass, method, uri, cnonce, nc)))
	if d.opaque != "" {
		b.WriteString(", opaque=" + quoteValue(d.opaque))
	}
	return b.String()
}

func quoteValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// newCnonce returns 16 random bytes in hex.
func newCnonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("httpx: cnonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
