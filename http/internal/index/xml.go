package index

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// maxXMLDepth is the deepest element nesting [ParseXML] accepts. nginx emits
// list > file, so 4 leaves room for a wrapper and nothing more.
const maxXMLDepth = 4

// ParseXML reads nginx "autoindex_format xml": a root element holding
// <file mtime=".." size="..">name</file>, <directory mtime="..">name</directory>
// and <other>name</other> children. mtime is ISO 8601 (RFC 3339).
func ParseXML(r io.Reader, lim Limits) ([]Entry, error) {
	lim = lim.resolved()
	lr := &limitReader{r: r, n: lim.MaxBytes, maxTok: lim.MaxTokenBytes}
	dec := xml.NewDecoder(lr)
	c := newCollector(lim, 0)
	depth := 0
	sawRoot := false
	var cur *Entry
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, ErrTooLarge) {
				return nil, ErrTooLarge
			}
			if errors.Is(err, errTokenTooLarge) {
				return nil, fmt.Errorf("%w: xml token over %d bytes", ErrTooLarge, lim.MaxTokenBytes)
			}
			return nil, fmt.Errorf("%w: xml: %w", ErrMalformed, err)
		}
		lr.mark = dec.InputOffset()
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > maxXMLDepth {
				return nil, fmt.Errorf("%w: xml: nesting too deep", ErrMalformed)
			}
			if depth == 1 {
				sawRoot = true
				continue
			}
			var e Entry
			switch t.Name.Local {
			case "file":
			case "directory":
				e.Dir = true
			case "other":
				e.Other = true
			default:
				continue
			}
			for _, a := range t.Attr {
				switch a.Name.Local {
				case "mtime":
					if tm, err := time.Parse(time.RFC3339, a.Value); err == nil {
						e.ModTime, e.ModTimeKnown = tm.UTC(), true
					}
				case "size":
					if n, err := strconv.ParseInt(a.Value, 10, 64); err == nil && n >= 0 && !e.Dir {
						e.Size, e.SizeExact = n, true
					}
				}
			}
			cur = &e
			text.Reset()
		case xml.CharData:
			if cur != nil {
				if text.Len()+len(t) > lim.MaxNameLen*4 {
					return nil, fmt.Errorf("%w: xml: name too long", ErrMalformed)
				}
				text.Write(t)
			}
		case xml.EndElement:
			if cur != nil && depth == 2 {
				cur.Name = text.String()
				if err := c.add(*cur); err != nil {
					return nil, err
				}
				cur = nil
			}
			depth--
		}
	}
	if !sawRoot {
		return nil, fmt.Errorf("%w: xml: no root element", ErrMalformed)
	}
	return c.out, nil
}
