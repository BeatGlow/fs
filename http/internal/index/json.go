package index

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

const httpDate = "Mon, 02 Jan 2006 15:04:05 GMT"

// maxJSONDepth bounds the nesting that ParseJSON skips inside an object.
const maxJSONDepth = 8

// ParseJSON reads a JSON listing: an array of objects with "name", "type"
// ("file", "directory", "other"), "mtime" and "size". It follows nginx
// autoindex_format json and also accepts the variants lighttpd and Caddy
// produce: "dir" as a type, a trailing "/" on directory names, and epoch
// seconds or RFC 3339 for "mtime". Unknown keys are ignored.
func ParseJSON(r io.Reader, lim Limits) ([]Entry, error) {
	lim = lim.resolved()
	dec := json.NewDecoder(&limitReader{r: r, n: lim.MaxBytes})
	dec.UseNumber()
	if err := expectDelim(dec, '['); err != nil {
		return nil, err
	}
	c := newCollector(lim)
	for dec.More() {
		e, err := readJSONEntry(dec)
		if err != nil {
			return nil, err
		}
		if err := c.add(e); err != nil {
			return nil, err
		}
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return c.out, nil
}

func jsonErr(err error) error {
	if errors.Is(err, ErrTooLarge) {
		return err
	}
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%w: json: %w", ErrMalformed, err)
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	t, err := dec.Token()
	if err != nil {
		return jsonErr(err)
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return fmt.Errorf("%w: json: expected %q, got %v", ErrMalformed, rune(want), t)
	}
	return nil
}

func readJSONEntry(dec *json.Decoder) (Entry, error) {
	var e Entry
	if err := expectDelim(dec, '{'); err != nil {
		return e, err
	}
	var typ, mtime string
	var size json.Number
	haveSize := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return e, jsonErr(err)
		}
		key, ok := kt.(string)
		if !ok {
			return e, fmt.Errorf("%w: json: object key %v", ErrMalformed, kt)
		}
		vt, err := dec.Token()
		if err != nil {
			return e, jsonErr(err)
		}
		if d, isDelim := vt.(json.Delim); isDelim {
			if d == '{' || d == '[' {
				if err := skipJSON(dec, 1); err != nil {
					return e, err
				}
			} else {
				return e, fmt.Errorf("%w: json: unexpected %v", ErrMalformed, vt)
			}
			continue
		}
		switch key {
		case "name":
			if s, ok := vt.(string); ok {
				e.Name = s
			}
		case "type":
			if s, ok := vt.(string); ok {
				typ = s
			}
		case "mtime":
			switch v := vt.(type) {
			case string:
				mtime = v
			case json.Number:
				mtime = v.String()
			}
		case "size":
			if n, ok := vt.(json.Number); ok {
				size, haveSize = n, true
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return e, err
	}
	switch strings.ToLower(typ) {
	case "directory", "dir":
		e.Dir = true
	case "other":
		e.Other = true
	}
	if strings.HasSuffix(e.Name, "/") {
		e.Name = strings.TrimSuffix(e.Name, "/")
		e.Dir = true
	}
	if t, ok := parseJSONTime(mtime); ok {
		e.ModTime, e.ModTimeKnown = t, true
	}
	if haveSize && !e.Dir {
		if n, err := strconv.ParseInt(size.String(), 10, 64); err == nil && n >= 0 {
			e.Size, e.SizeExact = n, true
		}
	}
	return e, nil
}

// skipJSON consumes tokens until the container opened at depth closes.
func skipJSON(dec *json.Decoder, depth int) error {
	for depth > 0 {
		t, err := dec.Token()
		if err != nil {
			return jsonErr(err)
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > maxJSONDepth {
					return fmt.Errorf("%w: json: nesting too deep", ErrMalformed)
				}
			default:
				depth--
			}
		}
	}
	return nil
}

func parseJSONTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(httpDate, s); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 && f < math.MaxInt32*4 {
		return time.Unix(int64(f), 0).UTC(), true
	}
	return time.Time{}, false
}
