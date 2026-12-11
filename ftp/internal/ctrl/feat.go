package ctrl

import (
	"strings"
)

// maxFeatures bounds the features kept from one FEAT reply.
const maxFeatures = 128

// maxFeatureParams bounds the parameters kept for one feature, merged
// over all its lines. A server that repeats a name many times would
// otherwise make the merge quadratic.
const maxFeatureParams = 1024

// Features is the parsed FEAT reply: upper-case feature names mapped to
// their parameters as sent. A nil Features means the server did not
// answer FEAT.
type Features map[string]string

// ParseFeatures parses a FEAT reply (RFC 2389 §3.2). Only a 211 reply
// lists features; the lines between the first and the last name one
// feature each, normally after a space. Names are matched
// case-insensitively, so they are stored in upper case. A reply of another
// code gives nil.
func ParseFeatures(r Reply) Features {
	if r.Code != 211 {
		return nil
	}
	f := Features{}
	if len(r.Lines) < 3 {
		return f
	}
	for _, line := range r.Lines[1 : len(r.Lines)-1] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(f) >= maxFeatures {
			break
		}
		name, params, _ := strings.Cut(line, " ")
		name = strings.ToUpper(name)
		params = strings.TrimSpace(params)
		if old, ok := f[name]; ok && old != "" {
			// AUTH may be listed once per mechanism. Lines past the
			// bound are still counted by the reply's line limit but
			// add nothing.
			if len(old) >= maxFeatureParams {
				continue
			}
			params = old + ";" + params
		}
		if len(params) > maxFeatureParams {
			params = params[:maxFeatureParams]
		}
		f[name] = params
	}
	return f
}

// Has reports whether the feature name (upper case) is listed.
func (f Features) Has(name string) bool {
	_, ok := f[name]
	return ok
}

// RestStream reports whether REST STREAM is listed (RFC 3659 §5).
func (f Features) RestStream() bool {
	p, ok := f["REST"]
	return ok && containsFold(p, "STREAM")
}

// AuthTLS reports whether AUTH lists TLS or TLS-C (RFC 4217 §6).
func (f Features) AuthTLS() bool {
	p, ok := f["AUTH"]
	if !ok {
		return false
	}
	for m := range strings.FieldsFuncSeq(p, func(r rune) bool { return r == ';' || r == ' ' || r == ',' }) {
		if strings.EqualFold(m, "TLS") || strings.EqualFold(m, "TLS-C") {
			return true
		}
	}
	return false
}

// MLSTFacts returns the facts named after MLST, without the "*" that
// marks the selected ones, in lower case.
func (f Features) MLSTFacts() []string {
	p, ok := f["MLST"]
	if !ok {
		return nil
	}
	var out []string
	for fact := range strings.SplitSeq(p, ";") {
		fact = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fact), "*"))
		if fact != "" {
			out = append(out, fact)
		}
	}
	return out
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToUpper(s), sub)
}
