package dav

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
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

	// DisplayName is displayname. Entry names come from the href, not from
	// this value.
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
	for _, layout := range dateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%w: date %q", ErrBadValue, clip(s))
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
	f := strings.Fields(s)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") || len(f[1]) != 3 {
		return 0, fmt.Errorf("%w: status line %q", ErrBadValue, clip(s))
	}
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 100 || code > 599 {
		return 0, fmt.Errorf("%w: status line %q", ErrBadValue, clip(s))
	}
	return code, nil
}

// clip shortens s for use in error messages.
func clip(s string) string {
	const limit = 80
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}
