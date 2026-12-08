package httpx

import "strings"

// challenge is one authentication challenge from a WWW-Authenticate header
// (RFC 9110 §11.6.1).
type challenge struct {
	scheme  string            // lower case
	token68 string            // the token68 form, if used
	params  map[string]string // keys lower case, values unquoted
}

const (
	maxChallenges = 32
	maxParams     = 32
)

// parseChallenges parses every challenge in the header values. A header
// value can hold several challenges separated by commas, and a response can
// carry several headers. Malformed input yields the challenges found before
// the problem; it never fails.
func parseChallenges(values []string) []challenge {
	var out []challenge
	for _, v := range values {
		out = parseChallengeList(v, out)
		if len(out) >= maxChallenges {
			return out[:maxChallenges]
		}
	}
	return out
}

func parseChallengeList(s string, out []challenge) []challenge {
	cur := -1          // index in out of the challenge being filled
	afterComma := true // a bare word now starts a challenge
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
			continue
		case c == ',':
			afterComma = true
			i++
			continue
		case !isToken68Char(c):
			i++ // junk
			continue
		}
		start := i
		for i < len(s) && isToken68Char(s[i]) {
			i++
		}
		word := s[start:i]
		j := skipBlanks(s, i)
		if j < len(s) && s[j] == '=' {
			k := j
			for k < len(s) && s[k] == '=' {
				k++
			}
			m := skipBlanks(s, k)
			if k-j == 1 && m < len(s) && s[m] != ',' {
				var v string
				v, i = readParamValue(s, m)
				if cur >= 0 && len(out[cur].params) < maxParams {
					key := strings.ToLower(word)
					if _, dup := out[cur].params[key]; !dup {
						out[cur].params[key] = v
					}
				}
				afterComma = false
				continue
			}
			i = k
			if cur >= 0 && !afterComma && len(out[cur].params) == 0 && out[cur].token68 == "" {
				out[cur].token68 = word + s[j:k]
			} else if cur >= 0 && len(out[cur].params) < maxParams {
				out[cur].params[strings.ToLower(word)] = ""
			}
			afterComma = false
			continue
		}
		if cur >= 0 && !afterComma && len(out[cur].params) == 0 && out[cur].token68 == "" {
			out[cur].token68 = word
			afterComma = false
			continue
		}
		if len(out) >= maxChallenges {
			return out
		}
		out = append(out, challenge{scheme: strings.ToLower(word), params: map[string]string{}})
		cur = len(out) - 1
		afterComma = false
	}
	return out
}

func skipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// readParamValue reads a token or quoted-string starting at s[i] and returns
// the value and the index after it.
func readParamValue(s string, i int) (string, int) {
	if s[i] != '"' {
		start := i
		for i < len(s) && s[i] != ',' && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		return s[start:i], i
	}
	var b strings.Builder
	i++
	for i < len(s) {
		switch c := s[i]; c {
		case '"':
			return b.String(), i + 1
		case '\\':
			i++
			if i < len(s) {
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(c)
		}
		i++
	}
	return b.String(), i // unterminated: take the rest
}

// isToken68Char reports whether c can appear in a token or a token68.
func isToken68Char(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~/", c) >= 0
}
