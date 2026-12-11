package dav

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// NSDAV is the namespace of the WebDAV core elements (RFC 4918 §14).
const NSDAV = "DAV:"

// PropName is a qualified XML name: a namespace URI and a local name.
type PropName struct {
	Space string
	Local string
}

// String returns the name in {namespace}local form.
func (n PropName) String() string { return "{" + n.Space + "}" + n.Local }

// Names of the DAV: properties and elements this package knows.
var (
	PropResourceType       = PropName{NSDAV, "resourcetype"}
	PropContentLength      = PropName{NSDAV, "getcontentlength"}
	PropLastModified       = PropName{NSDAV, "getlastmodified"}
	PropETag               = PropName{NSDAV, "getetag"}
	PropContentType        = PropName{NSDAV, "getcontenttype"}
	PropDisplayName        = PropName{NSDAV, "displayname"}
	PropCreationDate       = PropName{NSDAV, "creationdate"}
	PropSupportedReportSet = PropName{NSDAV, "supported-report-set"}
	PropSyncToken          = PropName{NSDAV, "sync-token"}

	// ReportSyncCollection is the RFC 6578 report name.
	ReportSyncCollection = PropName{NSDAV, "sync-collection"}
)

// Preconditions and error conditions a server reports in a DAV:error body.
var (
	// ErrCondFiniteDepth is the propfind-finite-depth precondition
	// (RFC 4918 §9.1).
	ErrCondFiniteDepth = PropName{NSDAV, "propfind-finite-depth"}

	// ErrCondValidSyncToken means the sync token is unknown or expired
	// (RFC 6578 §3.2, HTTP 403).
	ErrCondValidSyncToken = PropName{NSDAV, "valid-sync-token"}

	// ErrCondNumberOfMatches accompanies a 507 truncated sync report
	// (RFC 6578 §3.6).
	ErrCondNumberOfMatches = PropName{NSDAV, "number-of-matches-within-limits"}
)

// ErrBadValue marks a property value that could not be parsed. It is reported
// per entry through [Props.Err], never as a decoder failure.
var ErrBadValue = errors.New("dav: invalid property value")

// Props holds the parsed properties of one propstat. Fields whose Has flag is
// false were absent. Unknown properties are skipped, except those listed in
// [Config.Extra], whose trimmed text is kept in Extra.
type Props struct {
	// IsCollection is true when resourcetype contains DAV:collection.
	IsCollection bool

	// HasResourceType is true when a resourcetype element was present.
	HasResourceType bool

	// Size is getcontentlength, valid when HasSize.
	Size    int64
	HasSize bool

	// ModTime is getlastmodified in UTC. It is zero, with HasModTime false,
	// when the value is absent or does not parse.
	ModTime    time.Time
	HasModTime bool

	// Created is creationdate in UTC, zero when absent or unparsable.
	Created time.Time

	// ETag is getetag verbatim, including quotes and any W/ prefix.
	ETag    string
	HasETag bool

	// ContentType is getcontenttype.
	ContentType    string
	HasContentType bool

	// DisplayName is displayname. Take entry names from the href instead.
	DisplayName    string
	HasDisplayName bool

	// Reports lists the report names found in supported-report-set.
	Reports []PropName

	// SyncToken is the DAV:sync-token property of a collection.
	SyncToken string

	// Extra holds the text of requested extra properties.
	Extra map[PropName]string

	// Err is the first value error found (for example a negative
	// getcontentlength). It wraps [ErrBadValue].
	Err error
}

// merge copies the fields set in o into p.
func (p *Props) merge(o *Props) {
	if o.HasResourceType {
		p.HasResourceType, p.IsCollection = true, o.IsCollection
	}
	if o.HasSize {
		p.HasSize, p.Size = true, o.Size
	}
	if o.HasModTime {
		p.HasModTime, p.ModTime = true, o.ModTime
	}
	if !o.Created.IsZero() {
		p.Created = o.Created
	}
	if o.HasETag {
		p.HasETag, p.ETag = true, o.ETag
	}
	if o.HasContentType {
		p.HasContentType, p.ContentType = true, o.ContentType
	}
	if o.HasDisplayName {
		p.HasDisplayName, p.DisplayName = true, o.DisplayName
	}
	if len(o.Reports) > 0 {
		p.Reports = append(p.Reports, o.Reports...)
	}
	if o.SyncToken != "" {
		p.SyncToken = o.SyncToken
	}
	for k, v := range o.Extra {
		if p.Extra == nil {
			p.Extra = make(map[PropName]string)
		}
		p.Extra[k] = v
	}
	if p.Err == nil {
		p.Err = o.Err
	}
}

// SupportsReport reports whether name is among the parsed supported reports.
func (p *Props) SupportsReport(name PropName) bool {
	for _, r := range p.Reports {
		if r == name {
			return true
		}
	}
	return false
}

// Date layouts accepted for getlastmodified (RFC 9110 §5.6.7: IMF-fixdate and
// the obsolete RFC 850 and asctime forms) plus the variants servers produce.
var dateLayouts = [...]string{
	"Mon, 02 Jan 2006 15:04:05 GMT",
	time.RFC1123,
	time.RFC1123Z,
	time.RFC850,
	time.ANSIC,
	time.RFC3339,
}

// ParseDate parses an HTTP date (RFC 1123, RFC 850, asctime) or an RFC 3339
// timestamp. The result is in UTC.
func ParseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, ok := parseIMFFixdate(s); ok {
		return t, nil
	}
	return parseDateLayouts(s)
}

// parseDateLayouts tries every layout in turn.
func parseDateLayouts(s string) (time.Time, error) {
	layouts := dateLayouts[:]
	if s != "" && s[0] >= '0' && s[0] <= '9' {
		// Every other layout starts with a day name, so only RFC 3339 can match.
		layouts = layouts[len(layouts)-1:]
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%w: date %q", ErrBadValue, clip(s))
}

var (
	shortDays   = [...]string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
	shortMonths = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}
)

// parseIMFFixdate parses the preferred HTTP date form, "Sun, 06 Nov 1994
// 08:49:37 GMT", without time.Parse (about 4 times faster, no allocation).
// ok is false for anything else, including a well-formed date the layout
// parser would also reject (February 30); the caller then falls back to
// that parser, so the accepted set and the results are the same.
func parseIMFFixdate(s string) (t time.Time, ok bool) {
	const n = len("Sun, 06 Nov 1994 08:49:37 GMT")
	if len(s) != n || s[3] != ',' || s[4] != ' ' || s[7] != ' ' || s[11] != ' ' ||
		s[16] != ' ' || s[19] != ':' || s[22] != ':' || s[25] != ' ' || s[26:] != "GMT" {
		return time.Time{}, false
	}
	if !slices.Contains(shortDays[:], s[:3]) {
		return time.Time{}, false
	}
	mon := slices.Index(shortMonths[:], s[8:11])
	day, ok1 := digits(s[5:7])
	year, ok2 := digits(s[12:16])
	hour, ok3 := digits(s[17:19])
	minute, ok4 := digits(s[20:22])
	sec, ok5 := digits(s[23:25])
	if mon < 0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || day < 1 || hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}, false
	}
	t = time.Date(year, time.Month(mon+1), day, hour, minute, sec, 0, time.UTC)
	if t.Day() != day { // the day does not exist in that month: Date rolled it over
		return time.Time{}, false
	}
	return t, true
}

// digits parses a string of ASCII digits.
func digits(s string) (n int, ok bool) {
	for i := range len(s) {
		c := s[i] - '0'
		if c > 9 {
			return 0, false
		}
		n = n*10 + int(c)
	}
	return n, true
}

// ParseETag splits an entity tag (RFC 9110 §8.8.3) into its opaque value
// without quotes and its weakness. ok is false when s is not a quoted tag.
func ParseETag(s string) (opaque string, weak, ok bool) {
	s = strings.TrimSpace(s)
	if rest, found := strings.CutPrefix(s, "W/"); found {
		weak, s = true, rest
	}
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false, false
	}
	return s[1 : len(s)-1], weak, true
}

// StrongETag reports whether s is a well-formed strong entity tag, the only
// kind usable with If-Match.
func StrongETag(s string) bool {
	_, weak, ok := ParseETag(s)
	return ok && !weak
}

// ParseStatus returns the code of an HTTP status line such as
// "HTTP/1.1 200 OK" (RFC 4918 §14.28).
func ParseStatus(s string) (int, error) {
	// The first two whitespace-separated fields, like strings.Fields but
	// without allocating the slice.
	version, rest := nextField(s)
	code, _ := nextField(rest)
	if code == "" || !strings.HasPrefix(version, "HTTP/") || len(code) != 3 {
		return 0, fmt.Errorf("%w: status line %q", ErrBadValue, clip(s))
	}
	n, err := strconv.Atoi(code)
	if err != nil || n < 100 || n > 599 {
		return 0, fmt.Errorf("%w: status line %q", ErrBadValue, clip(s))
	}
	return n, nil
}

// nextField returns the first run of non-space characters of s and the text
// after it. Space is what [unicode.IsSpace] says, as for [strings.Fields].
func nextField(s string) (field, rest string) {
	start := -1
	for i, r := range s {
		switch {
		case unicode.IsSpace(r):
			if start >= 0 {
				return s[start:i], s[i:]
			}
		case start < 0:
			start = i
		}
	}
	if start < 0 {
		return "", ""
	}
	return s[start:], ""
}

// clip shortens s for use in error messages.
func clip(s string) string {
	const limit = 80
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}
