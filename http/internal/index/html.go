package index

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// Flavor names the server layout ParseHTML recognized.
type Flavor int

// Recognized layouts.
const (
	FlavorNone     Flavor = iota // nothing recognized
	FlavorGeneric                // only same-directory links
	FlavorNginx                  // <pre> with "02-Jan-2006 15:04" and bytes
	FlavorApache                 // mod_autoindex table or <pre> with icons
	FlavorLighttpd               // mod_dirlisting table with classes n, m, s, t
)

func (f Flavor) String() string {
	switch f {
	case FlavorGeneric:
		return "generic"
	case FlavorNginx:
		return "nginx"
	case FlavorApache:
		return "apache"
	case FlavorLighttpd:
		return "lighttpd"
	}
	return "none"
}

// Limits on the token stream: one token may not exceed maxTokenBytes and the
// text after a link is cut at maxTailBytes.
const (
	maxTokenBytes = 1 << 20
	maxTailBytes  = 512

	// maxRecordsFactor bounds the link records kept before region choice
	// and deduplication, as a multiple of Limits.MaxEntries.
	maxRecordsFactor = 2
)

// ParseHTML reads an HTML listing for the directory whose decoded URL path is
// dirPath (with trailing slash). Times without a zone are read in loc (UTC
// if nil). It returns the entries and the flavor it recognized, or
// ErrNotListing when the page has no recognizable structure and no entries.
//
// Links are taken from the first <pre> or <table> that holds usable ones,
// otherwise from the whole page. The href, never the link text, gives the name.
func ParseHTML(r io.Reader, dirPath string, loc *time.Location, lim Limits) ([]Entry, Flavor, error) {
	lim = lim.resolved()
	if loc == nil {
		loc = time.UTC
	}
	p := &htmlParser{dirPath: dirPath, loc: loc, lim: lim}
	z := html.NewTokenizer(&limitReader{r: r, n: lim.MaxBytes})
	z.SetMaxBuf(maxTokenBytes)
	if err := p.run(z); err != nil {
		return nil, FlavorNone, err
	}
	return p.finish()
}

type htmlRecord struct {
	entry  Entry
	region int
}

type htmlParser struct {
	dirPath string
	loc     *time.Location
	lim     Limits

	records []htmlRecord
	err     error // first fatal problem found outside run's return paths

	// Region tracking: a region is a <pre> or <table> at depth zero.
	regionID    int
	region      int // current region id, 0 outside
	regionDepth int // nesting of pre/table inside the region

	inPre    bool
	inTitle  bool
	title    strings.Builder
	sawImg   bool // icon image with alt like "[DIR]"
	sawIndex bool // table id="indexlist"
	sawLight bool // <td class="n"> holding a link
	sawPre   bool
	sawTable bool

	inTDClass string

	// Current link.
	inAnchor bool
	cur      *Entry
	tail     strings.Builder
}

func (p *htmlParser) run(z *html.Tokenizer) error {
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			err := z.Err()
			if errors.Is(err, io.EOF) {
				p.flush()
				return p.err
			}
			if errors.Is(err, ErrTooLarge) {
				return ErrTooLarge
			}
			if errors.Is(err, html.ErrBufferExceeded) {
				return fmt.Errorf("%w: html token too large", ErrMalformed)
			}
			return fmt.Errorf("%w: html: %w", ErrMalformed, err)
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			if err := p.start(string(name), z, hasAttr); err != nil {
				return err
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			p.end(string(name))
		case html.TextToken:
			p.text(string(z.Text()))
		}
		if p.err != nil {
			return p.err
		}
	}
}

func attrs(z *html.Tokenizer, has bool) map[string]string {
	if !has {
		return nil
	}
	m := map[string]string{}
	for {
		k, v, more := z.TagAttr()
		if _, dup := m[string(k)]; !dup {
			m[string(k)] = string(v)
		}
		if !more {
			return m
		}
	}
}

func (p *htmlParser) start(tag string, z *html.Tokenizer, hasAttr bool) error {
	a := attrs(z, hasAttr)
	switch tag {
	case "title":
		p.inTitle = true
	case "pre", "table":
		p.flush()
		if p.region == 0 {
			p.regionID++
			p.region = p.regionID
		}
		p.regionDepth++
		if tag == "pre" {
			p.inPre, p.sawPre = true, true
		} else {
			p.sawTable = true
			if a["id"] == "indexlist" {
				p.sawIndex = true
			}
		}
	case "tr":
		p.flush()
	case "td", "th":
		p.inTDClass = a["class"]
	case "img":
		if alt := a["alt"]; strings.HasPrefix(alt, "[") && strings.HasSuffix(alt, "]") {
			p.sawImg = true
		}
	case "a":
		p.flush()
		href, ok := a["href"]
		if !ok {
			return nil
		}
		if strings.HasPrefix(href, "?C=") { // Apache column-sort link
			p.sawIndex = true
		}
		name, dir, good := CleanHref(href, p.dirPath)
		if !good || !validName(name, p.lim.MaxNameLen) {
			return nil
		}
		if p.inTDClass == "n" {
			p.sawLight = true
		}
		p.cur = &Entry{Name: name, Dir: dir}
		p.inAnchor = true
		p.tail.Reset()
	}
	return nil
}

func (p *htmlParser) end(tag string) {
	switch tag {
	case "title":
		p.inTitle = false
	case "a":
		// The tail starts after the anchor; text inside it is the link text.
		p.inAnchor = false
	case "tr", "td", "th":
		if tag == "tr" {
			p.flush()
		}
		if tag != "tr" {
			p.tail.WriteByte(' ')
		}
		p.inTDClass = ""
	case "pre", "table":
		p.flush()
		if p.regionDepth > 0 {
			p.regionDepth--
			if p.regionDepth == 0 {
				p.region = 0
			}
		}
		if tag == "pre" {
			p.inPre = false
		}
	}
}

func (p *htmlParser) text(s string) {
	if p.inTitle {
		if p.title.Len() < 256 {
			p.title.WriteString(s)
		}
		return
	}
	if p.cur == nil || p.inAnchor {
		return
	}
	if p.inPre {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			p.addTail(s[:i])
			p.flush()
			return
		}
	}
	p.addTail(s)
}

func (p *htmlParser) addTail(s string) {
	if p.tail.Len() < maxTailBytes {
		p.tail.WriteString(s)
		p.tail.WriteByte(' ')
	}
}

// flush finishes the current link, reading time and size from its tail.
func (p *htmlParser) flush() {
	if p.cur == nil {
		return
	}
	e := *p.cur
	p.cur = nil
	if t, size, exact, ok := parseTail(p.tail.String(), p.loc); ok {
		if !t.IsZero() {
			e.ModTime, e.ModTimeKnown = t, true
		}
		if size >= 0 && !e.Dir {
			e.Size, e.SizeExact = size, exact
		}
	}
	p.tail.Reset()
	// Records are filtered by region and deduplicated only in finish, so a
	// page of repeated links would otherwise grow this slice without bound.
	if len(p.records) >= maxRecordsFactor*p.lim.MaxEntries {
		p.err = ErrTooManyEntries
		return
	}
	p.records = append(p.records, htmlRecord{entry: e, region: p.region})
}

func (p *htmlParser) finish() ([]Entry, Flavor, error) {
	// Choose the first region with a usable link, else everything.
	pick := 0
	for _, r := range p.records {
		if r.region != 0 {
			pick = r.region
			break
		}
	}
	c := newCollector(p.lim)
	for _, r := range p.records {
		if pick != 0 && r.region != pick {
			continue
		}
		if err := c.add(r.entry); err != nil {
			return nil, FlavorNone, err
		}
	}
	title := strings.TrimSpace(p.title.String())
	titled := strings.HasPrefix(title, "Index of ") || strings.HasPrefix(title, "Directory listing for ")
	var f Flavor
	switch {
	case p.sawLight:
		f = FlavorLighttpd
	case p.sawIndex || p.sawImg:
		f = FlavorApache
	case p.sawPre && !p.sawTable && (titled || len(c.out) > 0):
		f = FlavorNginx
	case len(c.out) > 0 || titled:
		f = FlavorGeneric
	default:
		return nil, FlavorNone, ErrNotListing
	}
	return c.out, f, nil
}

var timeLayouts = []struct {
	layout string
	words  int
}{
	{"02-Jan-2006 15:04", 2},    // nginx
	{"2006-01-02 15:04", 2},     // Apache
	{"2006-Jan-02 15:04:05", 2}, // lighttpd
	{"2006-01-02 15:04:05", 2},  // seconds variants
	{"2006-01-02T15:04:05Z", 1}, // generic ISO 8601
	{"2006-01-02T15:04:05Z07:00", 1},
}

// parseTail finds a time and a size in the text that follows a link. ok is
// false when neither is found. size is -1 when absent or "-".
func parseTail(tail string, loc *time.Location) (t time.Time, size int64, exact, ok bool) {
	words := strings.Fields(tail)
	size = -1
	rest := words
	for i := range words {
		for _, l := range timeLayouts {
			if i+l.words > len(words) {
				continue
			}
			s := strings.Join(words[i:i+l.words], " ")
			if tm, err := time.ParseInLocation(l.layout, s, loc); err == nil {
				t, ok = tm.UTC(), true
				rest = words[i+l.words:]
				goto sizes
			}
		}
	}
sizes:
	if len(rest) > 0 {
		if rest[0] == "-" {
			return t, -1, false, ok
		}
		if n, ex, good := parseSize(rest[0]); good {
			return t, n, ex, true
		}
	}
	return t, size, false, ok
}

// parseSize reads "1234", "12K", "1.5M" and so on. Rounded sizes are not exact.
func parseSize(w string) (n int64, exact, ok bool) {
	if v, err := strconv.ParseInt(w, 10, 64); err == nil && v >= 0 {
		return v, true, true
	}
	if len(w) < 2 {
		return 0, false, false
	}
	var mult float64
	switch w[len(w)-1] {
	case 'B', 'b':
		mult = 1
	case 'K', 'k':
		mult = 1 << 10
	case 'M', 'm':
		mult = 1 << 20
	case 'G', 'g':
		mult = 1 << 30
	case 'T', 't':
		mult = 1 << 40
	case 'P', 'p':
		mult = 1 << 50
	default:
		return 0, false, false
	}
	f, err := strconv.ParseFloat(w[:len(w)-1], 64)
	if err != nil || f < 0 || f > 1<<12 {
		return 0, false, false
	}
	return int64(f * mult), false, true
}
