package ssdp

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Limits on one SSDP datagram's text.
const (
	maxHeaderLines = 48
	maxHeaderValue = 512
	maxLine        = 1024
	maxAgeFloor    = time.Second
	maxAgeCeil     = 24 * time.Hour
	defaultMaxAge  = 30 * time.Minute
)

type msgKind uint8

const (
	kindResponse msgKind = iota + 1 // HTTP/1.1 200 OK to our search
	kindNotify                      // NOTIFY * HTTP/1.1
	kindSearch                      // M-SEARCH from another control point
)

// message holds the header fields of one datagram that the backend uses.
type message struct {
	kind     msgKind
	st       string
	nt       string
	nts      string
	usn      string
	location string
	maxAge   time.Duration // zero: no max-age directive
}

var errMalformed = errors.New("ssdp: malformed message")

// parseMessage parses one datagram. It is strict about limits and lenient
// about everything else: unknown headers are skipped, a missing final blank
// line is fine, the first occurrence of a header wins.
func parseMessage(p []byte) (message, error) {
	var m message
	s := string(p)
	line, rest, _ := strings.Cut(s, "\n")
	start := strings.TrimSpace(line)
	switch {
	case len(start) > maxLine:
		return m, errMalformed
	case strings.HasPrefix(start, "NOTIFY "):
		m.kind = kindNotify
	case strings.HasPrefix(start, "M-SEARCH "):
		m.kind = kindSearch
	case strings.HasPrefix(start, "HTTP/1."):
		f := strings.Fields(start)
		if len(f) < 2 || f[1] != "200" {
			return m, errMalformed
		}
		m.kind = kindResponse
	default:
		return m, errMalformed
	}
	var seen [6]bool
	for n := 0; rest != ""; n++ {
		if n >= maxHeaderLines {
			return m, errMalformed
		}
		line, rest, _ = strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			break
		}
		// A CR anywhere else is a bare CR, which HTTP does not allow in a
		// header line (RFC 9112 section 2.2).
		if len(line) > maxLine || strings.Contains(line, "\r") {
			return m, errMalformed
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) > maxHeaderValue {
			return m, errMalformed
		}
		var dst *string
		var idx int
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "st":
			dst, idx = &m.st, 0
		case "nt":
			dst, idx = &m.nt, 1
		case "nts":
			dst, idx = &m.nts, 2
		case "usn":
			dst, idx = &m.usn, 3
		case "location":
			dst, idx = &m.location, 4
		case "cache-control":
			if !seen[5] {
				seen[5] = true
				m.maxAge = parseMaxAge(val)
			}
			continue
		default:
			continue
		}
		if !seen[idx] {
			seen[idx] = true
			*dst = val
		}
	}
	return m, nil
}

// parseMaxAge returns the max-age directive of a Cache-Control value, or 0.
func parseMaxAge(v string) time.Duration {
	for part := range strings.SplitSeq(v, ",") {
		k, val, ok := strings.Cut(part, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "max-age") {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"`)
		if val == "" || len(val) > 9 {
			return 0
		}
		secs, err := strconv.ParseUint(val, 10, 32)
		if err != nil {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	return 0
}

// ttl turns a parsed max-age into the lifetime used for an entry.
func ttl(maxAge time.Duration) time.Duration {
	if maxAge == 0 {
		return defaultMaxAge
	}
	return min(max(maxAge, maxAgeFloor), maxAgeCeil)
}

// udnFromUSN returns the device UDN ("uuid:...") of a USN header value.
func udnFromUSN(usn string) (string, bool) {
	udn, _, _ := strings.Cut(usn, "::")
	if len(udn) <= len("uuid:") || len(udn) > 200 || !strings.EqualFold(udn[:5], "uuid:") {
		return "", false
	}
	return udn, true
}

// location is a LOCATION that passed the same-host rule.
type location struct {
	scheme string // "http" or "https"
	port   uint16
	uri    string // path and query, always starts with "/"
}

var errLocation = errors.New("ssdp: location refused")

// checkLocation applies the SSRF rule: the URL must be http or https
// without userinfo, its host must be an IP literal equal to src (zones
// ignored) and its port must be valid. Host names are refused, not
// resolved.
func checkLocation(raw string, src netip.Addr) (location, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" {
		return location{}, errLocation
	}
	scheme, def := strings.ToLower(u.Scheme), "80"
	switch scheme {
	case "http":
	case "https":
		def = "443"
	default:
		return location{}, errLocation
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || host.WithZone("") != src.WithZone("") {
		return location{}, errLocation
	}
	ps := u.Port()
	if ps == "" {
		ps = def
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || port == 0 {
		return location{}, errLocation
	}
	uri := u.RequestURI()
	if !strings.HasPrefix(uri, "/") {
		uri = "/"
	}
	return location{scheme: scheme, port: uint16(port), uri: uri}, nil
}

// searchRequest builds an M-SEARCH for target, to the group at dest.
func searchRequest(dest netip.AddrPort, target string, mx int) []byte {
	host := netip.AddrPortFrom(dest.Addr().WithZone(""), dest.Port()).String()
	var b strings.Builder
	b.WriteString("M-SEARCH * HTTP/1.1\r\nHOST: " + host + "\r\n")
	b.WriteString("MAN: \"ssdp:discover\"\r\nMX: " + strconv.Itoa(mx) + "\r\n")
	b.WriteString("ST: " + target + "\r\nUSER-AGENT: github.com/BeatGlow/fs discover\r\n\r\n")
	return []byte(b.String())
}
