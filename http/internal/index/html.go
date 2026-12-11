package index

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// Flavor names the server layout [ParseHTML] recognized.
type Flavor int

// Recognized layouts.
const (
	FlavorNone      Flavor = iota // nothing recognized
	FlavorGeneric                 // only same-directory links
	FlavorNginx                   // <pre> with "02-Jan-2006 15:04" and bytes
	FlavorApache                  // mod_autoindex table or <pre> with icons
	FlavorLighttpd                // mod_dirlisting table with classes n, m, s, t
	FlavorIIS                     // IIS directory browsing: <pre>, date and size before each link
	FlavorLiteSpeed               // LiteSpeed autoindex table with data-sort values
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
	case FlavorIIS:
		return "iis"
	case FlavorLiteSpeed:
		return "litespeed"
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
// Links are taken from one <pre>, <table>, <ul> or <ol>, otherwise from the
// whole page. A header or readme the server adds can hold its own, so the
// block chosen has a listing marker, else the most links with a time or size,
// else the most links. The href, never the link text, gives the name.
func ParseHTML(r io.Reader, dirPath string, loc *time.Location, lim Limits) ([]Entry, Flavor, error) {
	return parseHTML(r, dirPath, "", loc, lim)
}

// ParseHTMLAt is [ParseHTML] for the page at base. Besides relative and
// path-absolute links, it takes absolute http(s) and scheme-relative links
// whose scheme, host and port are base's (see [Origin]).
func ParseHTMLAt(r io.Reader, base *url.URL, loc *time.Location, lim Limits) ([]Entry, Flavor, error) {
	dirPath := base.Path
	if !strings.HasSuffix(dirPath, "/") {
		dirPath += "/"
	}
	return parseHTML(r, dirPath, Origin(base), loc, lim)
}

func parseHTML(r io.Reader, dirPath, origin string, loc *time.Location, lim Limits) ([]Entry, Flavor, error) {
	lim = lim.resolved()
	if loc == nil {
		loc = time.UTC
	}
	p := &htmlParser{dirPath: dirPath, origin: origin, loc: loc, lim: lim, regions: make([]regionInfo, 1, 8), dataSize: -1}
	z := html.NewTokenizer(&limitReader{r: r, n: lim.MaxBytes})
	z.SetMaxBuf(maxTokenBytes)
	if err := p.run(z); err != nil {
		return nil, FlavorNone, err
	}
	return p.finish()
}

type htmlRecord struct {
	entry   Entry
	region  int
	listing bool // inside lighttpd's listing table
}

type htmlParser struct {
	dirPath string
	origin  string // see Origin; empty refuses absolute links
	loc     *time.Location
	lim     Limits

	records []htmlRecord
	err     error // first fatal problem found outside run's return paths

	// Region tracking: a region is a <pre>, <table>, <ul> or <ol> at depth
	// zero.
	regionID    int
	region      int // current region id, 0 outside
	regionDepth int // nesting of pre/table inside the region
	// regions[id] describes region id; index 0 is outside every region.
	regions []regionInfo

	inPre    bool
	inTitle  bool
	title    strings.Builder
	sawImg   bool // icon image with alt like "[DIR]"
	sawIndex bool // table id="indexlist"
	sawLight bool // <td class="n"> holding a link
	sawPre   bool
	sawTable bool
	sawIIS   bool // a "[To Parent Directory]" link, or a line in IIS's form

	inTDClassN bool // the current cell has class="n"

	// lighttpd's listing table, <table summary="Directory Listing">. Only its
	// rows are entries, so a header or readme page around it adds none.
	inListing    bool
	listingDepth int   // regionDepth of the listing table
	sawListing   bool  // a listing table was seen, even an empty one
	dataSize     int64 // data-value of the current row's size cell, -1 if none

	ls liteSpeedPage

	// Current link.
	inAnchor bool
	hasCur   bool
	cur      Entry
	tail     []byte
	words    [][]byte // scratch for parseTail

	// lead is the text of the current <pre> line before its link, where IIS
	// puts the date and size; curLead is the lead of the current link.
	lead    []byte
	curLead []byte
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
			p.start(name, z, hasAttr)
		case html.EndTagToken:
			name, _ := z.TagName()
			p.end(name)
		case html.TextToken:
			p.textToken(z)
		}
		if p.err != nil {
			return p.err
		}
	}
}

// tagAttrs holds the attributes the parser reads. The first occurrence of an
// attribute wins. Only href is kept as a string.
type tagAttrs struct {
	href    string
	hasHref bool
	indexID bool // id="indexlist"
	classN  bool // class="n"
	classS  bool // class="s"
	altIcon bool // alt="[...]"
	listID  bool // id="table-content"
	listing bool // summary="Directory Listing"

	// dataValue is the value of data-value when it is a non-negative
	// integer, else -1.
	dataValue int64
	sort      sortValue // data-sort="123"
}

// readAttrs reads the attributes of a start tag that the parser uses, without
// building a map.
func readAttrs(z *html.Tokenizer, has bool) (a tagAttrs) {
	a.dataValue = -1
	if !has {
		return a
	}
	var seenID, seenClass, seenAlt, seenSummary, seenData, seenSort bool
	for {
		k, v, more := z.TagAttr()
		switch string(k) {
		case "href":
			if !a.hasHref {
				a.href, a.hasHref = string(v), true
			}
		case "id":
			if !seenID {
				seenID, a.indexID = true, string(v) == "indexlist"
				a.listID = string(v) == "table-content"
			}
		case "summary":
			if !seenSummary {
				seenSummary, a.listing = true, string(v) == "Directory Listing"
			}
		case "data-value":
			if !seenData {
				seenData = true
				if n, ok := digits(v); ok && len(v) <= 18 {
					a.dataValue = int64(n)
				}
			}
		case "class":
			if !seenClass {
				seenClass, a.classN, a.classS = true, string(v) == "n", string(v) == "s"
			}
		case "data-sort":
			if !seenSort {
				seenSort, a.sort = true, parseSortValue(v)
			}
		case "alt":
			if !seenAlt {
				seenAlt = true
				a.altIcon = len(v) >= 2 && v[0] == '[' && v[len(v)-1] == ']'
			}
		}
		if !more {
			return a
		}
	}
}

func (p *htmlParser) start(tag []byte, z *html.Tokenizer, hasAttr bool) {
	switch string(tag) {
	case "title":
		p.inTitle = true
	case "ul", "ol":
		// Custom templates (Caddy's browse template, nginx fancyindex
		// themes) and Apache without FancyIndexing list files in a <ul>.
		p.flush()
		p.openRegion(false)
	case "link":
		p.ls.link(readAttrs(z, hasAttr).href)
	case "pre", "table":
		a := readAttrs(z, hasAttr)
		p.flush()
		p.openRegion(string(tag) == "pre")
		if string(tag) == "pre" {
			p.inPre, p.sawPre = true, true
			p.lead = p.lead[:0]
		} else {
			p.sawTable = true
			if a.indexID {
				p.sawIndex = true
				p.mark()
			}
			if a.listing && !p.inListing {
				p.inListing, p.sawListing, p.listingDepth = true, true, p.regionDepth
				p.mark()
			}
			if p.ls.table(a) {
				p.mark()
			}
		}
	case "tr":
		p.flush()
		if p.ls.listed {
			p.ls.row(z.Raw())
		}
	case "br":
		// IIS ends each line of its <pre> with <br> instead of a newline.
		if p.inPre {
			p.flush()
			p.lead = p.lead[:0]
		}
	case "td", "th":
		a := readAttrs(z, hasAttr)
		p.inTDClassN = a.classN
		// Since 1.4.79 lighttpd gives the exact size of a file in data-value.
		if a.classS && a.dataValue >= 0 && p.hasCur && p.inListing {
			p.dataSize = a.dataValue
		}
		if p.ls.listed && string(tag) == "td" {
			p.ls.cell(a)
		}
	case "img":
		if readAttrs(z, hasAttr).altIcon {
			p.sawImg = true
			p.mark()
		}
	case "a":
		a := readAttrs(z, hasAttr)
		p.flush()
		if !a.hasHref {
			return
		}
		href := a.href
		if strings.HasPrefix(href, "?C=") { // Apache column-sort link
			p.sawIndex = true
			p.mark()
		}
		name, dir, good := cleanHref(href, p.dirPath, p.origin)
		if !good || !validName(name, p.lim.MaxNameLen) {
			return
		}
		if p.inTDClassN {
			p.sawLight = true
			p.mark()
		}
		p.cur, p.hasCur = Entry{Name: name, Dir: dir}, true
		p.inAnchor = true
		p.tail = p.tail[:0]
		p.curLead = append(p.curLead[:0], p.lead...)
		p.lead = p.lead[:0]
	}
}

func (p *htmlParser) end(tag []byte) {
	switch string(tag) {
	case "title":
		p.inTitle = false
	case "a":
		// The tail starts after the anchor; text inside it is the link text.
		p.inAnchor = false
	case "tr", "td", "th":
		if string(tag) == "tr" {
			p.flush()
		} else {
			p.tail = append(p.tail, ' ')
		}
		p.inTDClassN = false
	case "pre", "table", "ul", "ol":
		p.flush()
		if p.inListing && string(tag) == "table" && p.regionDepth == p.listingDepth {
			p.inListing = false
		}
		if p.regionDepth > 0 {
			p.regionDepth--
			if p.regionDepth == 0 {
				p.region = 0
			}
		}
		if string(tag) == "pre" {
			p.inPre = false
		}
	}
}

// textToken handles a text token. Text outside the title and a link tail is
// never decoded.
func (p *htmlParser) textToken(z *html.Tokenizer) {
	if p.inTitle {
		if p.title.Len() < 256 {
			p.title.Write(z.Text())
		}
		return
	}
	if p.inAnchor || (!p.hasCur && !p.inPre) {
		return
	}
	// Raw is the text itself unless it holds a character reference, a
	// carriage return or a NUL; only then is Text needed.
	b := z.Raw()
	for _, c := range b {
		if c == '&' || c == '\r' || c == 0 {
			b = z.Text()
			break
		}
	}
	if !p.hasCur {
		// Text of a <pre> line before its link. IIS's first link,
		// "[To Parent Directory]", is outside the directory, so its text
		// arrives here too.
		if !p.regions[p.region].marked && bytes.Contains(b, toParentDirectory) {
			p.sawIIS = true
			p.mark()
			p.lead = p.lead[:0]
			return
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			p.lead = p.lead[:0]
			b = b[i+1:]
		}
		p.addLead(b)
		return
	}
	if p.inPre {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			p.addTail(b[:i])
			p.flush()
			p.addLead(b[i+1:])
			return
		}
	}
	p.addTail(b)
}

var toParentDirectory = []byte("[To Parent Directory]")

func (p *htmlParser) addLead(b []byte) {
	if len(p.lead) < maxTailBytes {
		p.lead = append(p.lead, b...)
		p.lead = append(p.lead, ' ')
	}
}

func (p *htmlParser) addTail(b []byte) {
	if len(p.tail) < maxTailBytes {
		p.tail = append(p.tail, b...)
		p.tail = append(p.tail, ' ')
	}
}

// flush finishes the current link, reading time and size from its tail.
func (p *htmlParser) flush() {
	if !p.hasCur {
		return
	}
	e := p.cur
	p.cur, p.hasCur = Entry{}, false
	var ok bool
	var t time.Time
	var size int64
	var exact bool
	t, size, exact, ok = p.parseTail()
	listing := p.inListing
	if listing {
		// lighttpd 1.4.74 ends every href with a slash, files too, so the
		// type cell says what the entry is.
		e.Dir = p.tailEndsWithDirectory()
		if p.dataSize >= 0 {
			size, exact, ok = p.dataSize, true, true
		}
		p.dataSize = -1
	}
	if !ok && len(p.curLead) > 0 {
		var dir bool
		t, size, exact, dir, ok = p.parseLead()
		// IIS marks a directory "<dir>" even when its href has no
		// trailing slash.
		e.Dir = e.Dir || dir
	}
	p.curLead = p.curLead[:0]
	if ok {
		if !t.IsZero() {
			e.ModTime, e.ModTimeKnown = t, true
		}
		if size >= 0 && !e.Dir {
			e.Size, e.SizeExact = size, exact
		}
	}
	if p.ls.listed {
		p.ls.apply(&e)
	}
	p.tail = p.tail[:0]
	// Records are filtered by region and deduplicated only in finish, so a
	// page of repeated links would otherwise grow this slice without bound.
	if len(p.records) >= maxRecordsFactor*p.lim.MaxEntries {
		p.err = ErrTooManyEntries
		return
	}
	p.records = append(p.records, htmlRecord{entry: e, region: p.region, listing: listing})
}

// openRegion enters a block: a new region at depth zero, else one level
// deeper in the current region.
func (p *htmlParser) openRegion(pre bool) {
	if p.region == 0 {
		p.regionID++
		p.region = p.regionID
		p.regions = append(p.regions, regionInfo{pre: pre})
	}
	p.regionDepth++
}

// regionInfo describes a <pre>, <table>, <ul> or <ol> at depth zero.
type regionInfo struct {
	// marked reports a listing marker in the region: Apache's indexlist
	// table, column-sort links or icons, a lighttpd listing table or name
	// cell, or an IIS parent link or line.
	marked bool
	pre    bool // the region is a <pre>, not a <table>
}

// mark records a listing marker in the current region.
func (p *htmlParser) mark() {
	if p.region != 0 {
		p.regions[p.region].marked = true
	}
}

// pickRegion chooses the region that holds the listing, or 0 for the whole
// page when no region has a usable link. A server's own header or readme
// (Apache HeaderName, lighttpd show-header, nginx add_before_body) can put
// another block of links before the listing, so the first region is
// not enough. The listing is the region with a marker, then the one with the
// most links that carry a time or size, then the one with the most links; an
// earlier region wins a tie.
func (p *htmlParser) pickRegion() int {
	type score struct{ links, meta int }
	scores := make([]score, len(p.regions))
	for _, r := range p.records {
		if r.region == 0 {
			continue
		}
		sc := &scores[r.region]
		sc.links++
		if r.entry.ModTimeKnown || r.entry.SizeExact || r.entry.Size > 0 {
			sc.meta++
		}
	}
	better := func(a, b int) bool {
		switch {
		case p.regions[a].marked != p.regions[b].marked:
			return p.regions[a].marked
		case scores[a].meta != scores[b].meta:
			return scores[a].meta > scores[b].meta
		default:
			return scores[a].links > scores[b].links
		}
	}
	pick := 0
	for id := 1; id < len(scores); id++ {
		if scores[id].links > 0 && (pick == 0 || better(id, pick)) {
			pick = id
		}
	}
	return pick
}

func (p *htmlParser) finish() ([]Entry, Flavor, error) {
	// With a lighttpd listing table only its rows count, wherever they are.
	pick := 0
	if !p.sawListing {
		pick = p.pickRegion()
	}
	c := newCollector(p.lim, len(p.records))
	for _, r := range p.records {
		if pick != 0 && r.region != pick || p.sawListing && !r.listing {
			continue
		}
		if err := c.add(r.entry); err != nil {
			return nil, FlavorNone, err
		}
	}
	title := strings.TrimSpace(p.title.String())
	if !p.sawIIS && p.sawPre && isIISTitle(title, p.dirPath) {
		// An IIS root with nothing in it has no parent link and no lines.
		p.sawIIS = true
	}
	titled := strings.HasPrefix(title, "Index of ") || strings.HasPrefix(title, "Directory listing for ")
	// nginx lists in a <pre>; a page whose listing is a <pre> may still
	// have a table in its header.
	nginxLike := p.sawPre && !p.sawTable
	if pick != 0 {
		nginxLike = p.regions[pick].pre
	}
	var f Flavor
	switch {
	case p.ls.listed:
		// First: the icons of LiteSpeed's 1.8 page have Apache's alt text.
		f = FlavorLiteSpeed
	case p.sawLight || p.sawListing:
		f = FlavorLighttpd
	case p.sawIIS && p.sawPre:
		f = FlavorIIS
	case p.sawIndex || p.sawImg:
		f = FlavorApache
	case nginxLike && (titled || len(c.out) > 0):
		f = FlavorNginx
	case len(c.out) > 0 || titled:
		f = FlavorGeneric
	default:
		return nil, FlavorNone, ErrNotListing
	}
	return c.out, f, nil
}

// tailEndsWithDirectory reports whether the text after the link ends in the
// word "Directory", which lighttpd writes in the type cell of a directory.
func (p *htmlParser) tailEndsWithDirectory() bool {
	t := bytes.TrimRight(p.tail, " ")
	t, ok := bytes.CutSuffix(t, []byte("Directory"))
	return ok && (len(t) == 0 || t[len(t)-1] == ' ')
}

// parseTail finds a time and a size in the text that follows a link. ok is
// false when neither is found. size is -1 when absent or "-".
func (p *htmlParser) parseTail() (t time.Time, size int64, exact, ok bool) {
	words := splitWords(p.words[:0], p.tail)
	p.words = words[:0]
	size = -1
	rest := words
search:
	for i := range words {
		if tm, n, found := parseTimeAt(words[i:], p.loc); found {
			t, ok = tm, true
			rest = words[i+n:]
			break search
		}
	}
	if len(rest) > 0 {
		if string(rest[0]) == "-" {
			return t, -1, false, ok
		}
		if n, ex, good := parseSize(rest[0]); good {
			return t, n, ex, true
		}
	}
	return t, size, false, ok
}

// iisLongLayout is the date IIS writes before a link with showFlags LongDate
// in the en-US locale.
const iisLongLayout = "Monday, January 2, 2006 3:04 PM"

// parseLead reads the IIS form "12/11/2026  5:30 PM  12345" from the text
// before a link; dir reports "<dir>" in place of the size. The date may also
// be a long date, or a 24-hour clock after a numeric date (see iisTime).
//
// A 12-hour or long date marks the page as IIS. A 24-hour date counts only on
// a page already known to be IIS or before "<dir>", because "2024-01-03 10:00
// 12" is also the text after a link in other listings. Without a date the size
// alone is taken only on a page known to be IIS.
func (p *htmlParser) parseLead() (t time.Time, size int64, exact, dir, ok bool) {
	words := splitWords(p.words[:0], p.curLead)
	p.words = words[:0]
	var rest [][]byte
	switch {
	case len(words) >= 3 && isAMPM(words[2]):
		if tm, good := iisTime(words[:3], p.loc); good {
			t, ok, rest = tm, true, words[3:]
		}
	case len(words) >= 6 && isAMPM(words[5]):
		s := string(bytes.Join(words[:5], []byte(" "))) + " " + strings.ToUpper(string(words[5]))
		if tm, err := time.ParseInLocation(iisLongLayout, s, p.loc); err == nil {
			t, ok, rest = tm.UTC(), true, words[6:]
		}
	case len(words) >= 2:
		if p.knownIIS() || (len(words) == 3 && string(words[2]) == "<dir>") {
			if tm, good := iisTime(words[:2], p.loc); good {
				t, ok, rest = tm, true, words[2:]
			}
		}
	}
	if ok {
		p.sawIIS = true
		p.mark()
	} else {
		if !p.knownIIS() || len(words) == 0 {
			return t, -1, false, false, false
		}
		// A date in a form not read here: the size is still the last word.
		rest = words[len(words)-1:]
	}
	if len(rest) != 1 {
		return t, -1, false, false, ok
	}
	if string(rest[0]) == "<dir>" {
		return t, -1, false, true, true
	}
	if n, err := strconv.ParseInt(string(rest[0]), 10, 64); err == nil && n >= 0 {
		return t, n, true, false, true
	}
	return t, -1, false, false, ok
}

// knownIIS reports whether the page is already known to be IIS, by an
// earlier line, a parent link or the title, which comes before the listing.
func (p *htmlParser) knownIIS() bool {
	if !p.sawIIS && !p.inTitle && isIISTitle(strings.TrimSpace(p.title.String()), p.dirPath) {
		p.sawIIS = true
	}
	return p.sawIIS
}

// isAMPM reports whether w is "AM" or "PM" in any case.
func isAMPM(w []byte) bool {
	return bytes.EqualFold(w, []byte("AM")) || bytes.EqualFold(w, []byte("PM"))
}

// iisTime reads the date and time words of an IIS line: "M/D/YYYY h:mm AM"
// (en-US, any case), or a 24-hour clock after a date with the year first
// (Y-M-D, Y/M/D, Y.M.D) or last (D.M.Y, D/M/Y, D-M-Y). With AM or PM a
// year-last date is read month first, without it day first; when that order
// gives a month over 12 the other order is used. Seconds are accepted. The
// time is read in loc.
func iisTime(words [][]byte, loc *time.Location) (time.Time, bool) {
	var pm, twelve bool
	switch len(words) {
	case 2:
	case 3:
		if !isAMPM(words[2]) {
			return time.Time{}, false
		}
		twelve = true
		pm = bytes.EqualFold(words[2], []byte("PM"))
	default:
		return time.Time{}, false
	}
	f, ok := dateFields(words[0])
	if !ok {
		return time.Time{}, false
	}
	var year, month, day int
	switch {
	case f[0].width == 4 && f[1].width <= 2 && f[2].width <= 2:
		year, month, day = f[0].n, f[1].n, f[2].n
	case f[2].width == 4 && f[0].width <= 2 && f[1].width <= 2:
		year, month, day = f[2].n, f[1].n, f[0].n // day first
		if twelve {
			month, day = f[0].n, f[1].n
		}
		if month > 12 {
			month, day = day, month
		}
	default:
		return time.Time{}, false
	}
	if month < 1 || month > 12 || day < 1 || day > daysIn(month, year) {
		return time.Time{}, false
	}
	hh, mm, ss, ok := clockFields(words[1])
	if !ok {
		return time.Time{}, false
	}
	if twelve {
		if hh < 1 || hh > 12 {
			return time.Time{}, false
		}
		hh %= 12
		if pm {
			hh += 12
		}
	} else if hh > 23 {
		return time.Time{}, false
	}
	return time.Date(year, time.Month(month), day, hh, mm, ss, 0, loc).UTC(), true
}

// dateField is one number of a date with the count of digits it had.
type dateField struct {
	n, width int
}

// dateFields splits w into three numbers of one to four digits around one
// separator, '/', '.' or '-', allowing a trailing separator ("20.08.2020.").
func dateFields(w []byte) (f [3]dateField, ok bool) {
	if len(w) < 5 || len(w) > 11 {
		return f, false
	}
	i := bytes.IndexAny(w, "/.-")
	if i < 0 {
		return f, false
	}
	sep := w[i]
	if w[len(w)-1] == sep {
		w = w[:len(w)-1]
	}
	for k := range f {
		j := bytes.IndexByte(w, sep)
		part := w
		if k < 2 {
			if j < 0 {
				return f, false
			}
			part, w = w[:j], w[j+1:]
		} else if j >= 0 {
			return f, false
		}
		n, good := digits(part)
		if !good || len(part) > 4 {
			return f, false
		}
		f[k] = dateField{n: n, width: len(part)}
	}
	return f, true
}

// clockFields reads "h:mm" or "h:mm:ss" with a one- or two-digit hour.
func clockFields(w []byte) (hh, mm, ss int, ok bool) {
	var parts [3][]byte
	n := 0
	for {
		j := bytes.IndexByte(w, ':')
		if n == 2 && j >= 0 {
			return 0, 0, 0, false
		}
		if j < 0 {
			parts[n] = w
			n++
			break
		}
		parts[n], w = w[:j], w[j+1:]
		n++
	}
	if n < 2 || len(parts[0]) < 1 || len(parts[0]) > 2 || len(parts[1]) != 2 {
		return 0, 0, 0, false
	}
	if hh, ok = digits(parts[0]); !ok {
		return 0, 0, 0, false
	}
	if mm, ok = digits(parts[1]); !ok || mm > 59 {
		return 0, 0, 0, false
	}
	if n == 3 {
		if len(parts[2]) != 2 {
			return 0, 0, 0, false
		}
		if ss, ok = digits(parts[2]); !ok || ss > 59 {
			return 0, 0, 0, false
		}
	}
	return hh, mm, ss, true
}

// isIISTitle reports whether title has the IIS form "host - /path/" for the
// listed directory dirPath. IIS compares paths without regard to case.
func isIISTitle(title, dirPath string) bool {
	i := strings.Index(title, " - /")
	if i <= 0 || strings.ContainsAny(title[:i], " \t") {
		return false
	}
	return strings.EqualFold(strings.Trim(title[i+3:], "/"), strings.Trim(dirPath, "/"))
}

// splitWords splits b around white space as [strings.Fields] does, appending
// the words to dst.
func splitWords(dst [][]byte, b []byte) [][]byte {
	start := -1
	for i := 0; i < len(b); {
		c := b[i]
		w := 1
		var space bool
		if c < utf8.RuneSelf {
			space = asciiSpace[c]
		} else {
			var r rune
			r, w = utf8.DecodeRune(b[i:])
			space = unicode.IsSpace(r)
		}
		if space {
			if start >= 0 {
				dst = append(dst, b[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
		i += w
	}
	if start >= 0 {
		dst = append(dst, b[start:])
	}
	return dst
}

var asciiSpace = [utf8.RuneSelf]bool{'\t': true, '\n': true, '\v': true, '\f': true, '\r': true, ' ': true}

// twoWordLayouts are the date layouts made of a date word and a clock word.
var twoWordLayouts = [...]string{
	"02-Jan-2006 15:04",    // nginx
	"2006-01-02 15:04",     // Apache
	"2006-Jan-02 15:04:05", // lighttpd
	"2006-01-02 15:04:05",  // seconds variants
}

// isoLayouts are the one-word ISO 8601 layouts.
var isoLayouts = [...]string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05Z07:00"}

// parseTimeAt reads a time from the front of words and returns the number of
// words it used. It accepts the layouts in twoWordLayouts and isoLayouts, with
// the strictness of [time.ParseInLocation]. A hand-written reader takes the
// plain forms; a word shaped like a date that it rejects goes to
// [time.ParseInLocation], so the two never disagree.
func parseTimeAt(words [][]byte, loc *time.Location) (time.Time, int, bool) {
	w := words[0]
	if len(w) >= 20 && w[4] == '-' && w[10] == 'T' {
		s := string(w)
		for _, layout := range isoLayouts {
			if tm, err := time.ParseInLocation(layout, s, loc); err == nil {
				return tm.UTC(), 1, true
			}
		}
		return time.Time{}, 0, false
	}
	if len(words) < 2 {
		return time.Time{}, 0, false
	}
	switch {
	case len(w) == 11 && w[2] == '-', len(w) == 11 && w[4] == '-', len(w) == 10 && w[4] == '-' && w[7] == '-':
	default:
		return time.Time{}, 0, false
	}
	if tm, ok := fastTime(w, words[1], loc); ok {
		return tm, 2, true
	}
	s := string(w) + " " + string(words[1])
	for _, layout := range twoWordLayouts {
		if tm, err := time.ParseInLocation(layout, s, loc); err == nil {
			return tm.UTC(), 2, true
		}
	}
	return time.Time{}, 0, false
}

// fastTime reads the plain forms of the two-word layouts: date word d and
// clock word c, with no fractional seconds. It reports ok=false for anything
// else, including valid inputs it does not handle.
func fastTime(d, c []byte, loc *time.Location) (time.Time, bool) {
	var year, month, day int
	var ok1, ok2, ok3 bool
	secs := 0 // 0: no seconds, 1: seconds optional, 2: seconds required
	switch {
	case len(d) == 11 && d[2] == '-' && d[6] == '-': // 02-Jan-2006
		day, ok1 = digits(d[0:2])
		month, ok2 = monthAt(d[3:6])
		year, ok3 = digits(d[7:11])
	case len(d) == 11 && d[4] == '-' && d[8] == '-': // 2006-Jan-02
		year, ok1 = digits(d[0:4])
		month, ok2 = monthAt(d[5:8])
		day, ok3 = digits(d[9:11])
		secs = 2
	case len(d) == 10: // 2006-01-02
		secs = 1
		year, ok1 = digits(d[0:4])
		month, ok2 = digits(d[5:7])
		day, ok3 = digits(d[8:10])
	default:
		return time.Time{}, false
	}
	if !ok1 || !ok2 || !ok3 || month < 1 || month > 12 || day < 1 || day > daysIn(month, year) {
		return time.Time{}, false
	}
	// Clock: H:MM or HH:MM, then optionally :SS.
	var hh, mm, ss int
	i := 1
	if len(c) > 1 && c[1] != ':' {
		i = 2
	}
	if len(c) < i+3 || c[i] != ':' {
		return time.Time{}, false
	}
	var ok bool
	if hh, ok = digits(c[:i]); !ok || hh > 23 {
		return time.Time{}, false
	}
	if mm, ok = digits(c[i+1 : i+3]); !ok || mm > 59 {
		return time.Time{}, false
	}
	switch rest := c[i+3:]; {
	case len(rest) == 0 && secs < 2:
	case len(rest) == 3 && rest[0] == ':' && secs > 0:
		if ss, ok = digits(rest[1:]); !ok || ss > 59 {
			return time.Time{}, false
		}
	default:
		return time.Time{}, false
	}
	return time.Date(year, time.Month(month), day, hh, mm, ss, 0, loc).UTC(), true
}

// digits reads b as a decimal number made only of ASCII digits.
func digits(b []byte) (int, bool) {
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, len(b) > 0
}

// monthAt reads a three-letter English month name, ignoring case.
func monthAt(b []byte) (int, bool) {
	if len(b) != 3 {
		return 0, false
	}
	k := string([]byte{b[0] | 0x20, b[1] | 0x20, b[2] | 0x20})
	for i, name := range [...]string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"} {
		if k == name {
			return i + 1, true
		}
	}
	return 0, false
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

// parseSize reads "1234", "12K", "1.5M" and so on. Rounded sizes are not exact.
func parseSize(w []byte) (n int64, exact, ok bool) {
	if v, err := strconv.ParseInt(string(w), 10, 64); err == nil && v >= 0 {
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
	f, err := strconv.ParseFloat(string(w[:len(w)-1]), 64)
	if err != nil || f < 0 || f > 1<<12 {
		return 0, false, false
	}
	return int64(f * mult), false, true
}
