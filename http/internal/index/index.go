// Package index parses the directory listings that web servers produce.
//
// No standard defines a listing, so the parsers are best-effort. ParseJSON
// reads nginx "autoindex_format json" (and lenient lighttpd "?json"),
// ParseXML reads nginx "autoindex_format xml", and ParseHTML reads Apache
// mod_autoindex, nginx HTML, lighttpd mod_dirlisting and, as a fallback, any
// page whose links point at children of the directory.
//
// All parsers read tokens, never unmarshal into structs, and stop at the
// limits in [Limits]. Names that are unsafe as a single path element are
// dropped, as are duplicates.
package index

import (
	"errors"
	"io"
	"mime"
	"strings"
	"time"
	"unicode/utf8"
)

// Entry is one child of a listed directory.
type Entry struct {
	// Name is the single path element, not escaped, without a trailing slash.
	Name string

	// Dir reports whether the entry is a directory.
	Dir bool

	// Other reports a non-regular entry (nginx type "other"). Callers
	// normally hide these.
	Other bool

	// Size is the size in bytes. It is zero for directories and when the
	// listing shows no size.
	Size int64

	// SizeExact is true when Size is the exact byte count. It is false for
	// sizes the listing rounds ("1.2K") or omits.
	SizeExact bool

	// ModTime is the modification time, valid only if ModTimeKnown.
	ModTime time.Time

	// ModTimeKnown reports whether the listing carried a modification time.
	ModTimeKnown bool
}

// Limits bound one parse. Zero fields select the defaults.
type Limits struct {
	// MaxBytes caps the bytes read from the listing. Default 16 MiB.
	MaxBytes int64

	// MaxEntries caps the entries kept. Default 100000.
	MaxEntries int

	// MaxNameLen caps the length of a name in bytes. Longer names are
	// dropped. Default 1024.
	MaxNameLen int

	// MaxTokenBytes caps the bytes of one XML token, such as a start tag
	// with its attributes. Only ParseXML uses it. Default 1 MiB.
	MaxTokenBytes int64
}

// Default limits.
const (
	DefaultMaxBytes   = 16 << 20
	DefaultMaxEntries = 100000
	DefaultMaxNameLen = 1024

	DefaultMaxTokenBytes = 1 << 20
)

func (l Limits) resolved() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultMaxBytes
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = DefaultMaxEntries
	}
	if l.MaxNameLen <= 0 {
		l.MaxNameLen = DefaultMaxNameLen
	}
	if l.MaxTokenBytes <= 0 {
		l.MaxTokenBytes = DefaultMaxTokenBytes
	}
	return l
}

// Errors returned by the parsers. Use errors.Is.
var (
	// ErrTooLarge reports a listing larger than Limits.MaxBytes.
	ErrTooLarge = errors.New("index: listing too large")

	// ErrTooManyEntries reports more than Limits.MaxEntries entries.
	ErrTooManyEntries = errors.New("index: too many entries")

	// ErrMalformed reports a listing that does not follow its format.
	ErrMalformed = errors.New("index: malformed listing")

	// ErrNotListing reports a page that does not look like a directory
	// listing, such as an application shell served for every path.
	ErrNotListing = errors.New("index: not a directory listing")
)

// Kind is a listing syntax.
type Kind int

// Listing syntaxes.
const (
	KindUnknown Kind = iota
	KindJSON
	KindXML
	KindHTML
)

func (k Kind) String() string {
	switch k {
	case KindJSON:
		return "json"
	case KindXML:
		return "xml"
	case KindHTML:
		return "html"
	}
	return "unknown"
}

// Detect chooses a syntax from the response Content-Type, falling back to the
// first bytes of the body (head) when the type is missing or generic, for
// example text/plain.
func Detect(contentType string, head []byte) Kind {
	if mt, _, err := mime.ParseMediaType(contentType); err == nil {
		switch {
		case mt == "application/json", mt == "text/json", strings.HasSuffix(mt, "+json"):
			return KindJSON
		case mt == "text/xml", mt == "application/xml", strings.HasSuffix(mt, "+xml") && mt != "application/xhtml+xml":
			return KindXML
		case mt == "text/html", mt == "application/xhtml+xml":
			return KindHTML
		}
	}
	h := strings.TrimLeft(strings.TrimPrefix(string(head), "\xef\xbb\xbf"), " \t\r\n")
	switch {
	case strings.HasPrefix(h, "[") || strings.HasPrefix(h, "{"):
		return KindJSON
	case strings.HasPrefix(h, "<?xml") || strings.HasPrefix(h, "<list"):
		return KindXML
	case strings.HasPrefix(h, "<"):
		return KindHTML
	}
	return KindUnknown
}

// errTokenTooLarge is limitReader's error for an oversized XML token. It is
// reported as ErrTooLarge.
var errTokenTooLarge = errors.New("index: xml token too large")

// limitReader returns ErrTooLarge once more than n bytes were read. When
// maxTok is positive it also fails with errTokenTooLarge once more than
// maxTok bytes were read past mark, the decoder's input offset after its last
// token; the decoder reads at most one buffer ahead of that offset.
type limitReader struct {
	r      io.Reader
	n      int64 // bytes still allowed
	read   int64
	mark   int64
	maxTok int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n < 0 {
		return 0, ErrTooLarge
	}
	if l.maxTok > 0 {
		room := l.maxTok - (l.read - l.mark)
		if room < 0 {
			return 0, errTokenTooLarge
		}
		if int64(len(p)) > room+1 {
			p = p[:room+1]
		}
	}
	// Allow one byte beyond the limit so that overrun is detectable.
	if int64(len(p)) > l.n+1 {
		p = p[:l.n+1]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	l.n -= int64(n)
	if l.n < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// validName reports whether name is usable as one path element.
func validName(name string, maxLen int) bool {
	if name == "" || name == "." || name == ".." || len(name) > maxLen {
		return false
	}
	if !utf8.ValidString(name) {
		return false
	}
	return !strings.ContainsAny(name, "/\x00")
}

// collector accumulates entries under the limits and drops duplicates.
type collector struct {
	lim  Limits
	seen map[string]struct{}
	out  []Entry
}

// newCollector returns a collector expecting about hint entries. A hint over
// the entry limit is cut to it, so a hostile count cannot size the tables.
func newCollector(lim Limits, hint int) *collector {
	hint = min(max(hint, 0), lim.MaxEntries, 1<<16)
	return &collector{lim: lim, seen: make(map[string]struct{}, hint), out: make([]Entry, 0, hint)}
}

// add keeps e unless its name is invalid or a duplicate. It fails with
// ErrTooManyEntries beyond the limit.
func (c *collector) add(e Entry) error {
	if !validName(e.Name, c.lim.MaxNameLen) {
		return nil
	}
	if _, dup := c.seen[e.Name]; dup {
		return nil
	}
	if len(c.out) >= c.lim.MaxEntries {
		return ErrTooManyEntries
	}
	c.seen[e.Name] = struct{}{}
	c.out = append(c.out, e)
	return nil
}
