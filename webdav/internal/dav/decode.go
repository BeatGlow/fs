package dav

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Decoder errors. Limit violations wrap one of the Err*Too* values.
var (
	// ErrTooLarge means the body exceeded [Config.MaxBytes].
	ErrTooLarge = errors.New("dav: response body too large")

	// ErrTokenTooLarge means one XML token (typically a start tag with huge
	// attribute lists) exceeded [Config.MaxToken]. It matches [ErrTooLarge].
	ErrTokenTooLarge = fmt.Errorf("%w: one XML token", ErrTooLarge)

	// ErrTooManyResponses means the multistatus held more than
	// [Config.MaxResponses] response elements.
	ErrTooManyResponses = errors.New("dav: too many response elements")

	// ErrTooDeep means the XML nested deeper than [Config.MaxDepth].
	ErrTooDeep = errors.New("dav: XML nesting too deep")

	// ErrFieldTooLong means a text value exceeded [Config.MaxField].
	ErrFieldTooLong = errors.New("dav: XML text field too long")

	// ErrMalformed means the body is not well-formed XML or violates the
	// multistatus structure. Truncated bodies wrap it too.
	ErrMalformed = errors.New("dav: malformed multistatus")

	// ErrNotMultistatus means the root element is not DAV:multistatus.
	ErrNotMultistatus = errors.New("dav: not a multistatus document")
)

// Default limits, applied for zero [Config] fields.
const (
	DefaultMaxBytes     = 32 << 20
	DefaultMaxResponses = 200000
	DefaultMaxDepth     = 32
	DefaultMaxField     = 16 << 10
	DefaultMaxToken     = 1 << 20
)

// Config sets decoder limits. A zero field means its default.
type Config struct {
	// MaxBytes caps the bytes read from the body. Default 32 MiB.
	MaxBytes int64

	// MaxResponses caps DAV:response elements. Default 200000.
	MaxResponses int

	// MaxDepth caps element nesting, counting the root. Default 32.
	MaxDepth int

	// MaxField caps the length in bytes of any text value (href, status,
	// property text). Default 16 KiB.
	MaxField int

	// MaxToken caps the bytes of one XML token: a start tag with its
	// attributes, a text run, a comment. Without it a single tag with
	// millions of attributes makes the standard decoder allocate many times
	// the input size. Default 1 MiB.
	MaxToken int64

	// Extra lists non-core properties whose text is captured in
	// [Props.Extra]. Nested elements inside them are skipped.
	Extra []PropName
}

func (c Config) resolved() Config {
	if c.MaxBytes <= 0 {
		c.MaxBytes = DefaultMaxBytes
	}
	if c.MaxResponses <= 0 {
		c.MaxResponses = DefaultMaxResponses
	}
	if c.MaxDepth <= 0 {
		c.MaxDepth = DefaultMaxDepth
	}
	if c.MaxField <= 0 {
		c.MaxField = DefaultMaxField
	}
	if c.MaxToken <= 0 {
		c.MaxToken = DefaultMaxToken
	}
	return c
}

// Propstat is one DAV:propstat: a status and the properties it applies to.
type Propstat struct {
	// Status is the HTTP status code of the propstat, 0 when missing.
	Status int

	Props Props

	// Conditions lists the children of a DAV:error inside the propstat.
	Conditions []PropName
}

// Response is one DAV:response element.
type Response struct {
	// Href is the first href. Hrefs holds all of them (RFC 4918 allows
	// several for a status-only response).
	Href  string
	Hrefs []string

	hrefBuf [1]string // backing array of Hrefs: one href is the norm

	// Status is the response-level status code, 0 when the response carries
	// propstats instead. A removed member in a sync report has 404.
	Status int

	Propstats []Propstat

	// Conditions lists the children of a response-level DAV:error.
	Conditions []PropName
}

// Props merges the properties of all propstats with a 2xx status. Properties
// under other statuses (404 "not present" included) are ignored. The error is
// the first value error of the merged properties.
func (r *Response) Props() (Props, error) {
	var out Props
	for i := range r.Propstats {
		ps := &r.Propstats[i]
		if ps.Status < 200 || ps.Status > 299 {
			continue
		}
		out.merge(&ps.Props)
	}
	return out, out.Err
}

// Removed reports whether the response is a sync-collection removal: status
// 404 and no propstat (RFC 6578 §3.5).
func (r *Response) Removed() bool { return r.Status == 404 && len(r.Propstats) == 0 }

// Truncated reports whether the response is the 507 marker of a truncated
// sync report (RFC 6578 §3.6). The report's sync token is still usable.
func (r *Response) Truncated() bool { return r.Status == 507 }

// Decoder reads a multistatus body one response at a time, so memory use
// follows the largest single response. A Decoder is not safe for concurrent
// use.
type Decoder struct {
	xd        *xml.Decoder
	lr        *limitReader
	cfg       Config
	extra     map[PropName]bool
	depth     int
	started   bool
	responses int
	syncToken string
	err       error
	ns        nsScope
	scratch   []byte // text collects into it; reused, so a text value costs one allocation
}

// NewDecoder returns a [Decoder] reading a multistatus from r. The caller
// closes r.
func NewDecoder(r io.Reader, cfg Config) *Decoder {
	cfg = cfg.resolved()
	d := &Decoder{cfg: cfg, extra: make(map[PropName]bool, len(cfg.Extra))}
	for _, n := range cfg.Extra {
		d.extra[n] = true
	}
	d.lr = &limitReader{r: r, left: cfg.MaxBytes, maxTok: cfg.MaxToken}
	d.xd = xml.NewDecoder(d.lr)
	d.xd.CharsetReader = func(label string, _ io.Reader) (io.Reader, error) {
		return nil, fmt.Errorf("%w: unsupported encoding %q", ErrMalformed, clip(label))
	}
	return d
}

// SyncToken returns the DAV:sync-token of the multistatus. It is complete only
// after [Decoder.Next] has returned [io.EOF], because the token follows the
// responses (RFC 6578 §3.5).
func (d *Decoder) SyncToken() string { return d.syncToken }

// Next returns the next response, or [io.EOF] after the last one. Errors are
// sticky.
func (d *Decoder) Next() (*Response, error) {
	if d.err != nil {
		return nil, d.err
	}
	r, err := d.next()
	if err != nil {
		d.err = err
		return nil, err
	}
	return r, nil
}

func (d *Decoder) next() (*Response, error) {
	if !d.started {
		if err := d.root(NameMultistatus, ErrNotMultistatus); err != nil {
			return nil, err
		}
		d.started = true
	}
	for {
		t, err := d.token()
		if err != nil {
			return nil, err
		}
		switch t.kind {
		case tokStart:
			switch t.name {
			case NameResponse:
				if d.responses >= d.cfg.MaxResponses {
					return nil, fmt.Errorf("%w (limit %d)", ErrTooManyResponses, d.cfg.MaxResponses)
				}
				d.responses++
				return d.response()
			case PropSyncToken:
				s, err := d.text()
				if err != nil {
					return nil, err
				}
				d.syncToken = strings.TrimSpace(s)
			default:
				if err := d.skip(); err != nil {
					return nil, err
				}
			}
		case tokEnd:
			return nil, io.EOF // the multistatus root closed
		}
	}
}

// Element names of the multistatus structure.
var (
	NameMultistatus = PropName{NSDAV, "multistatus"}
	NameResponse    = PropName{NSDAV, "response"}
	nameHref        = PropName{NSDAV, "href"}
	nameStatus      = PropName{NSDAV, "status"}
	namePropstat    = PropName{NSDAV, "propstat"}
	nameProp        = PropName{NSDAV, "prop"}
	nameError       = PropName{NSDAV, "error"}
	nameCollection  = PropName{NSDAV, "collection"}
)

// root consumes the prolog and the root start element and checks its name.
func (d *Decoder) root(want PropName, mismatch error) error {
	for {
		t, err := d.token()
		if err != nil {
			return err
		}
		switch t.kind {
		case tokStart:
			if t.name != want {
				return fmt.Errorf("%w: root is %s", mismatch, t.name)
			}
			return nil
		case tokText:
			if len(bytes.TrimSpace(t.text)) > 0 {
				return fmt.Errorf("%w: text before root element", ErrMalformed)
			}
		case tokEnd:
			return fmt.Errorf("%w: unexpected end element", ErrMalformed)
		}
	}
}

// tokKind is the kind of a [tok].
type tokKind uint8

const (
	tokStart tokKind = iota + 1
	tokEnd
	tokText
)

// tok is one structural token. It is a plain struct, not an [xml.Token], so
// returning it does not box the value into an interface (one allocation per
// token in the profile of a 1500-entry reply). text is valid until the next
// call to token.
type tok struct {
	kind tokKind
	name PropName // tokStart only
	text []byte   // tokText only
}

// token returns the next structural token, enforcing depth and rejecting
// directives (DOCTYPE). Comments and processing instructions are skipped.
func (d *Decoder) token() (tok, error) {
	for {
		t, err := d.xd.RawToken()
		if err != nil {
			return tok{}, d.wrap(err)
		}
		d.lr.mark = d.xd.InputOffset()
		switch t := t.(type) {
		case xml.StartElement:
			name := d.ns.start(t)
			d.depth++
			if d.depth > d.cfg.MaxDepth {
				return tok{}, fmt.Errorf("%w (limit %d)", ErrTooDeep, d.cfg.MaxDepth)
			}
			return tok{kind: tokStart, name: name}, nil
		case xml.EndElement:
			if err := d.ns.end(t, d.line()); err != nil {
				return tok{}, d.wrap(err)
			}
			d.depth--
			return tok{kind: tokEnd}, nil
		case xml.CharData:
			return tok{kind: tokText, text: t}, nil
		case xml.Directive:
			return tok{}, fmt.Errorf("%w: DTD directive not allowed", ErrMalformed)
		}
	}
}

// line is the decoder's current input line, for syntax errors.
func (d *Decoder) line() int {
	line, _ := d.xd.InputPos()
	return line
}

func (d *Decoder) wrap(err error) error {
	var se *xml.SyntaxError
	switch {
	case errors.Is(err, ErrTokenTooLarge):
		return fmt.Errorf("%w (limit %d bytes)", ErrTokenTooLarge, d.cfg.MaxToken)
	case errors.Is(err, ErrTooLarge):
		return fmt.Errorf("%w (limit %d bytes)", ErrTooLarge, d.cfg.MaxBytes)
	case errors.Is(err, io.EOF):
		return fmt.Errorf("%w: %w", ErrMalformed, io.ErrUnexpectedEOF)
	case errors.As(err, &se):
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return fmt.Errorf("dav: read multistatus: %w", err)
}

// text collects the character data of the current element, skipping child
// elements, and consumes its end tag.
func (d *Decoder) text() (string, error) {
	buf := d.scratch[:0]
	for {
		t, err := d.token()
		if err != nil {
			return "", err
		}
		switch t.kind {
		case tokText:
			if len(buf)+len(t.text) > d.cfg.MaxField {
				return "", fmt.Errorf("%w (limit %d bytes)", ErrFieldTooLong, d.cfg.MaxField)
			}
			buf = append(buf, t.text...)
		case tokStart:
			if err := d.skip(); err != nil {
				return "", err
			}
		case tokEnd:
			d.scratch = buf // keep the grown array for the next value
			return string(buf), nil
		}
	}
}

// skip consumes the rest of the current element, including its end tag.
func (d *Decoder) skip() error {
	target := d.depth - 1
	for d.depth > target {
		if _, err := d.token(); err != nil {
			return err
		}
	}
	return nil
}

func (d *Decoder) response() (*Response, error) {
	r := &Response{}
	r.Hrefs = r.hrefBuf[:0]
	for {
		t, err := d.token()
		if err != nil {
			return nil, err
		}
		switch t.kind {
		case tokStart:
			if err := d.responseChild(r, t.name); err != nil {
				return nil, err
			}
		case tokEnd:
			if len(r.Hrefs) == 0 {
				return nil, fmt.Errorf("%w: response without href", ErrMalformed)
			}
			r.Href = r.Hrefs[0]
			return r, nil
		}
	}
}

func (d *Decoder) responseChild(r *Response, n PropName) error {
	switch n {
	case nameHref:
		s, err := d.text()
		if err != nil {
			return err
		}
		r.Hrefs = append(r.Hrefs, strings.TrimSpace(s))
	case nameStatus:
		code, err := d.status()
		if err != nil {
			return err
		}
		r.Status = code
	case namePropstat:
		ps, err := d.propstat()
		if err != nil {
			return err
		}
		r.Propstats = append(r.Propstats, ps)
	case nameError:
		c, err := d.conditions()
		if err != nil {
			return err
		}
		r.Conditions = c
	default:
		return d.skip() // responsedescription, location, unknown
	}
	return nil
}

func (d *Decoder) status() (int, error) {
	s, err := d.text()
	if err != nil {
		return 0, err
	}
	code, err := ParseStatus(s)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return code, nil
}

func (d *Decoder) propstat() (Propstat, error) {
	var ps Propstat
	for {
		t, err := d.token()
		if err != nil {
			return ps, err
		}
		switch t.kind {
		case tokStart:
			switch t.name {
			case nameProp:
				ps.Props, err = d.prop()
			case nameStatus:
				ps.Status, err = d.status()
			case nameError:
				ps.Conditions, err = d.conditions()
			default:
				err = d.skip()
			}
			if err != nil {
				return ps, err
			}
		case tokEnd:
			return ps, nil
		}
	}
}

// conditions returns the child element names of the current DAV:error.
func (d *Decoder) conditions() ([]PropName, error) {
	var out []PropName
	for {
		t, err := d.token()
		if err != nil {
			return nil, err
		}
		switch t.kind {
		case tokStart:
			if len(out) < maxConditions {
				out = append(out, t.name)
			}
			if err := d.skip(); err != nil {
				return nil, err
			}
		case tokEnd:
			return out, nil
		}
	}
}

const (
	maxConditions = 16
	maxReports    = 64
)

func (d *Decoder) prop() (Props, error) {
	var p Props
	for {
		t, err := d.token()
		if err != nil {
			return p, err
		}
		switch t.kind {
		case tokStart:
			if err := d.propElement(&p, t.name); err != nil {
				return p, err
			}
		case tokEnd:
			return p, nil
		}
	}
}

func (p *Props) fail(prop string, val string) {
	if p.Err == nil {
		p.Err = fmt.Errorf("%w: %s %q", ErrBadValue, prop, clip(val))
	}
}

func (d *Decoder) propElement(p *Props, n PropName) error {
	switch n {
	case PropResourceType:
		return d.resourceType(p)
	case PropSupportedReportSet:
		return d.reportSet(p)
	case PropContentLength, PropLastModified, PropCreationDate, PropETag,
		PropContentType, PropDisplayName, PropSyncToken:
		s, err := d.text()
		if err != nil {
			return err
		}
		d.setText(p, n, s)
		return nil
	}
	if d.extra[n] {
		s, err := d.text()
		if err != nil {
			return err
		}
		if p.Extra == nil {
			p.Extra = make(map[PropName]string)
		}
		p.Extra[n] = strings.TrimSpace(s)
		return nil
	}
	return d.skip()
}

func (d *Decoder) setText(p *Props, n PropName, s string) {
	trimmed := strings.TrimSpace(s)
	switch n {
	case PropContentLength:
		if trimmed == "" {
			return // some servers send an empty length for collections
		}
		v, err := strconv.ParseInt(trimmed, 10, 64)
		if err != nil || v < 0 {
			p.fail("getcontentlength", trimmed)
			return
		}
		p.Size, p.HasSize = v, true
	case PropLastModified:
		if t, err := ParseDate(trimmed); err == nil {
			p.ModTime, p.HasModTime = t, true
		}
	case PropCreationDate:
		if t, err := ParseDate(trimmed); err == nil {
			p.Created = t
		}
	case PropETag:
		if trimmed != "" {
			p.ETag, p.HasETag = trimmed, true
		}
	case PropContentType:
		p.ContentType, p.HasContentType = trimmed, true
	case PropDisplayName:
		p.DisplayName, p.HasDisplayName = s, true
	case PropSyncToken:
		p.SyncToken = trimmed
	}
}

func (d *Decoder) resourceType(p *Props) error {
	p.HasResourceType = true
	for {
		t, err := d.token()
		if err != nil {
			return err
		}
		switch t.kind {
		case tokStart:
			if t.name == nameCollection {
				p.IsCollection = true
			}
			if err := d.skip(); err != nil {
				return err
			}
		case tokEnd:
			return nil
		}
	}
}

// reportSet reads supported-report-set: supported-report/report/<name>.
func (d *Decoder) reportSet(p *Props) error {
	base := d.depth
	for d.depth >= base {
		t, err := d.token()
		if err != nil {
			return err
		}
		if t.kind == tokStart && d.depth == base+3 && len(p.Reports) < maxReports {
			p.Reports = append(p.Reports, t.name)
		}
	}
	return nil
}

// ReadError parses a DAV:error body (RFC 4918 §14.5) and returns the
// condition elements it names, for example [ErrCondFiniteDepth]. The same
// limits as [Decoder] apply.
func ReadError(r io.Reader, cfg Config) ([]PropName, error) {
	d := NewDecoder(r, cfg)
	if err := d.root(nameError, ErrMalformed); err != nil {
		return nil, err
	}
	return d.conditions()
}

// limitReader fails with [ErrTooLarge] once more than left bytes are read, and
// with [ErrTokenTooLarge] once more than maxTok bytes were read past mark, the
// input offset after the last token the decoder returned. The decoder reads
// at most one buffer ahead, so the effective limit is maxTok plus a few KiB.
type limitReader struct {
	r      io.Reader
	left   int64
	read   int64
	mark   int64 // set by the decoder's owner after every token
	maxTok int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left < 0 {
		return 0, ErrTooLarge
	}
	if l.maxTok > 0 {
		room := l.maxTok - (l.read - l.mark)
		if room < 0 {
			return 0, ErrTokenTooLarge
		}
		if int64(len(p)) > room+1 {
			p = p[:room+1]
		}
	}
	if int64(len(p)) > l.left+1 {
		p = p[:l.left+1]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	l.left -= int64(n)
	if l.left < 0 {
		return n + int(l.left), ErrTooLarge
	}
	return n, err
}
