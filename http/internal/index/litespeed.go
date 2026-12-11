package index

import (
	"bytes"
	"strings"
	"time"
)

// LiteSpeed's page is a table with a name, a time and a size cell per row.
// Each cell has a data-sort attribute for sorting in the browser, which holds
// more than the cell's text does: the time as seconds since 1970 (the text is
// to the minute, in the server's zone) and the size in bytes (the text is in
// kilobytes, rounded up).
//
// Two forms exist. OpenLiteSpeed 1.9 marks each row class="entry" and gives
// the file's length. The PHP script of 1.7 and 1.8 leaves the rows unmarked
// and gives the disk space the file takes when that is more than its length,
// so a 13-byte file reads as 4096. Sizes from that form are not exact.

// liteSpeedStylesheet ends the href of the stylesheet that both forms link.
const liteSpeedStylesheet = "/_autoindex/assets/css/autoindex.css"

// liteSpeedDirShift is what the page subtracts from a directory's time in
// data-sort, 50 years of 365 days, so that directories sort before files.
const liteSpeedDirShift = 50 * 365 * 24 * 60 * 60

// liteSpeedPage is what the parser knows about a page in LiteSpeed's layout.
type liteSpeedPage struct {
	styled bool // the stylesheet was linked
	listed bool // and the listing's table followed it

	// The current row.
	entryRow bool // class="entry"
	cells    int  // <td> elements seen
	mtime    sortValue
	size     sortValue
}

// sortValue is the number in a cell's data-sort attribute, if it has one.
type sortValue struct {
	n  int64
	ok bool
}

// parseSortValue reads a decimal integer, possibly negative, without
// allocating. The name cell's data-sort is the name, so most other values are
// rejected here. Numbers of more than 15 digits are rejected too: no real
// time or size is that large, and the sum with liteSpeedDirShift cannot
// overflow.
func parseSortValue(b []byte) sortValue {
	neg := len(b) > 0 && b[0] == '-'
	if neg {
		b = b[1:]
	}
	if len(b) == 0 || len(b) > 15 {
		return sortValue{}
	}
	var n int64
	for _, c := range b {
		if c < '0' || c > '9' {
			return sortValue{}
		}
		n = n*10 + int64(c-'0')
	}
	if neg {
		n = -n
	}
	return sortValue{n: n, ok: true}
}

func (l *liteSpeedPage) link(href string) {
	if strings.HasSuffix(href, liteSpeedStylesheet) {
		l.styled = true
	}
}

// table reports whether the table is LiteSpeed's listing.
func (l *liteSpeedPage) table(a tagAttrs) bool {
	if l.styled && a.listID {
		l.listed = true
	}
	return l.listed
}

// entryClass marks the rows of 1.9. The start tag's text is searched rather
// than its attributes read, because reading an attribute allocates and a
// page has a row per file.
var entryClass = []byte(`class="entry"`)

// row starts a row. tag is the text of its <tr> tag.
func (l *liteSpeedPage) row(tag []byte) {
	l.entryRow = bytes.Contains(tag, entryClass)
	l.cells, l.mtime, l.size = 0, sortValue{}, sortValue{}
}

func (l *liteSpeedPage) cell(a tagAttrs) {
	l.cells++
	switch l.cells {
	case 2:
		l.mtime = a.sort
	case 3:
		l.size = a.sort
	}
}

// apply replaces what was read from the text of e's row with the exact values
// of its data-sort attributes, where the row has them. It uses up the row, so
// a later link cannot take the same values.
func (l *liteSpeedPage) apply(e *Entry) {
	if l.mtime.ok {
		sec := l.mtime.n
		if e.Dir {
			sec += liteSpeedDirShift
		}
		e.ModTime, e.ModTimeKnown = time.Unix(sec, 0).UTC(), true
	}
	if l.size.ok && l.size.n >= 0 && !e.Dir {
		e.Size, e.SizeExact = l.size.n, l.entryRow
	}
	l.mtime, l.size = sortValue{}, sortValue{}
}
