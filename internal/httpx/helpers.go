package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/beatglow/fs/internal/logx"
)

// ParseHTTPDate parses an HTTP date in any of the three formats RFC 9110
// §5.6.7 requires a recipient to accept: IMF-fixdate, RFC 850 and asctime.
// The result is in UTC.
func ParseHTTPDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, ok := parseIMFFixdate(s); ok {
		return t, nil
	}
	t, err := http.ParseTime(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("httpx: bad HTTP date %q: %w", s, err)
	}
	return t.UTC(), nil
}

var (
	imfDays   = [...]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	imfMonths = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
)

// parseIMFFixdate reads the canonical form "Mon, 02 Jan 2006 15:04:05 GMT"
// that servers send, without time.Parse. It reports ok=false for anything
// else, including valid dates in other spellings, which the caller parses the
// slow way.
func parseIMFFixdate(s string) (time.Time, bool) {
	if len(s) != 29 || s[3] != ',' || s[4] != ' ' || s[7] != ' ' || s[11] != ' ' || s[16] != ' ' ||
		s[19] != ':' || s[22] != ':' || s[25] != ' ' || s[26:] != "GMT" {
		return time.Time{}, false
	}
	day, ok1 := atoi2(s[5], s[6])
	year1, ok2 := atoi2(s[12], s[13])
	year2, ok3 := atoi2(s[14], s[15])
	hour, ok4 := atoi2(s[17], s[18])
	minute, ok5 := atoi2(s[20], s[21])
	sec, ok6 := atoi2(s[23], s[24])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return time.Time{}, false
	}
	month := 0
	for i, m := range imfMonths {
		if s[8:11] == m {
			month = i + 1
			break
		}
	}
	dayName := false
	for _, d := range imfDays {
		if s[:3] == d {
			dayName = true
			break
		}
	}
	year := year1*100 + year2
	if month == 0 || !dayName || hour > 23 || minute > 59 || sec > 59 || day < 1 || day > daysIn(month, year) {
		return time.Time{}, false
	}
	return time.Date(year, time.Month(month), day, hour, minute, sec, 0, time.UTC), true
}

func atoi2(a, b byte) (int, bool) {
	if a < '0' || a > '9' || b < '0' || b > '9' {
		return 0, false
	}
	return int(a-'0')*10 + int(b-'0'), true
}

func daysIn(month, year int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

// ParseETag parses an entity-tag (RFC 9110 §8.8.3). tag is the quoted
// opaque-tag without the weak prefix, for example `"abc"`, so it can be sent
// back in If-Range or If-Match unchanged. ok is false when s is not a valid
// entity-tag.
func ParseETag(s string) (tag string, weak bool, ok bool) {
	s = strings.TrimSpace(s)
	if rest, found := strings.CutPrefix(s, "W/"); found {
		weak = true
		s = rest
	}
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false, false
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		// etagc = %x21 / %x23-7E / obs-text
		if c == 0x21 || (c >= 0x23 && c <= 0x7e) || c >= 0x80 {
			continue
		}
		return "", false, false
	}
	return s, weak, true
}

// ParseContentRange parses a Content-Range header value for the bytes unit
// (RFC 9110 §14.4). first and last are the inclusive byte positions and size
// is the complete length, or -1 when the server doesn't know it ("bytes
// 0-9/*"). The unsatisfied form "bytes */100" gives first = last = -1.
func ParseContentRange(s string) (first, last, size int64, err error) {
	bad := func() (int64, int64, int64, error) {
		return 0, 0, 0, fmt.Errorf("httpx: bad Content-Range %q", s)
	}
	unit, rest, ok := strings.Cut(strings.TrimSpace(s), " ")
	if !ok || !strings.EqualFold(unit, "bytes") {
		return bad()
	}
	rng, sz, ok := strings.Cut(strings.TrimSpace(rest), "/")
	if !ok {
		return bad()
	}
	size = -1
	if sz != "*" {
		if size, err = parseNonNegative(sz); err != nil {
			return bad()
		}
	}
	if rng == "*" {
		if size < 0 {
			return bad()
		}
		return -1, -1, size, nil
	}
	a, b, ok := strings.Cut(rng, "-")
	if !ok {
		return bad()
	}
	if first, err = parseNonNegative(a); err != nil {
		return bad()
	}
	if last, err = parseNonNegative(b); err != nil {
		return bad()
	}
	if last < first || (size >= 0 && last >= size) {
		return bad()
	}
	return first, last, size, nil
}

// parseNonNegative parses a string of decimal digits.
func parseNonNegative(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("not a number")
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

// LimitBody returns a reader that reads at most n bytes from r and fails
// with ErrTooLarge when r holds more. A negative n is treated as zero.
func LimitBody(r io.Reader, n int64) io.Reader {
	return &limitedBody{r: r, n: max(n, 0)}
}

type limitedBody struct {
	r   io.Reader
	n   int64 // bytes still allowed
	err error // sticky
}

func (l *limitedBody) Read(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if l.n == 0 {
		// Probe for one more byte to tell a body of exactly n bytes from a
		// longer one.
		var b [1]byte
		for {
			k, err := l.r.Read(b[:])
			if k > 0 {
				l.err = ErrTooLarge
				return 0, l.err
			}
			if err != nil {
				l.err = err
				return 0, err
			}
		}
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	k, err := l.r.Read(p)
	l.n -= int64(k)
	if err != nil {
		l.err = err
	}
	return k, err
}

// InsecureTLSMessage is the text of the warning WarnInsecureTLS logs.
const InsecureTLSMessage = "TLS certificate verification is disabled"

// InsecureAuthMessage is the text of the warning WarnInsecureAuth logs.
const InsecureAuthMessage = "Basic and Bearer authentication are allowed over plain http"

// WarnInsecureAuth logs the warning that a file system may send a password or
// token without TLS. Callers log it once per file system. The nil Logger logs
// nothing.
func WarnInsecureAuth(ctx context.Context, log logx.Logger) {
	log.Warn(ctx, InsecureAuthMessage)
}

// WarnInsecureTLS logs the warning that a file system skips verification of
// the server's TLS certificate. The callers (the http and webdav packages)
// log it once per file system, so both packages word it the same. u is the
// server URL; the log gets it without userinfo, query and fragment. A nil
// Logger logs nothing.
func WarnInsecureTLS(ctx context.Context, log logx.Logger, u *url.URL) {
	if !log.Enabled(ctx, slog.LevelWarn) {
		return
	}
	c := *u
	c.User, c.RawQuery, c.Fragment = nil, "", ""
	log.Warn(ctx, InsecureTLSMessage, slog.String(logx.KeyURL, c.Redacted()))
}
