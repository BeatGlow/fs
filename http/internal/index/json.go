package index

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const httpDate = "Mon, 02 Jan 2006 15:04:05 GMT"

// maxJSONDepth bounds the nesting that [ParseJSON] skips inside an object.
const maxJSONDepth = 8

// ParseJSON reads a JSON listing: an array of objects with "name", "type"
// ("file", "directory", "other"), "mtime" and "size". It follows nginx
// autoindex_format json and also accepts the variants lighttpd and Caddy
// produce: "dir" as a type, a trailing "/" on directory names, epoch seconds
// or RFC 3339 for "mtime", and Caddy's "mod_time" (RFC 3339 with fractional
// seconds) and "is_dir" (before Caddy 2.6, directory names have no trailing
// "/"), and lighttpd 1.4.79's habit of writing the bytes 0x80 to 0x9F of a
// name as \u escapes. Keys are matched without regard to case, so Caddy 1's "Name",
// "ModTime" and "IsDir" work too. A bare null is an empty listing: Caddy 1,
// and Caddy 2.7 and later, answer that for an empty directory. Unknown keys
// are ignored.
func ParseJSON(r io.Reader, lim Limits) ([]Entry, error) {
	lim = lim.resolved()
	dec := jsontext.NewDecoder(&limitReader{r: r, n: lim.MaxBytes},
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return nil, jsonErr(err)
		}
		return nil, nil
	}
	if err := expectDelim(dec, '['); err != nil {
		return nil, err
	}
	c := newCollector(lim, 0)
	for dec.PeekKind() != ']' {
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

func expectDelim(dec *jsontext.Decoder, want jsontext.Kind) error {
	t, err := dec.ReadToken()
	if err != nil {
		return jsonErr(err)
	}
	if t.Kind() != want {
		return fmt.Errorf("%w: json: expected %q, got %v", ErrMalformed, rune(want), t.Kind())
	}
	return nil
}

// jsonString returns the string held by the JSON string value raw (with its
// quotes). The common case, no escapes and valid UTF-8, copies the bytes;
// anything else is decoded, replacing invalid UTF-8 with U+FFFD.
func jsonString(raw jsontext.Value) (string, error) {
	in := raw[1 : len(raw)-1]
	valid := utf8.Valid(in)
	if valid && bytes.IndexByte(in, '\\') < 0 {
		return string(in), nil
	}
	if !valid {
		if s, ok := repairLighttpdString(in); ok {
			return s, nil
		}
	}
	return decodeJSONString(raw)
}

// repairLighttpdString reads the JSON string body in as lighttpd 1.4.79 and
// later write it. They copy a name's bytes but escape the bytes 0x80 to 0x9F
// ("\u0097"), which in UTF-8 are continuation bytes, so a name such as "日本"
// is not valid UTF-8 as sent. Reading each such escape as the byte it stands
// for gives the name back. ok is false unless that makes the string valid
// UTF-8 and every other escape is a plain one.
func repairLighttpdString(in []byte) (string, bool) {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if i+1 >= len(in) {
			return "", false
		}
		i++
		switch in[i] {
		case '"', '\\', '/':
			out = append(out, in[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			// Only \u00XX with XX in 0x7F to 0x9F: the bytes lighttpd escapes.
			if i+4 >= len(in) || in[i+1] != '0' || in[i+2] != '0' {
				return "", false
			}
			hi, ok1 := hexNibble(in[i+3])
			lo, ok2 := hexNibble(in[i+4])
			b := hi<<4 | lo
			if !ok1 || !ok2 || b < 0x7F || b > 0x9F {
				return "", false
			}
			out = append(out, b)
			i += 4
		default:
			return "", false
		}
	}
	if !utf8.Valid(out) {
		return "", false
	}
	return string(out), true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func decodeJSONString(raw jsontext.Value) (string, error) {
	t, err := json.NewDecoder(bytes.NewReader(raw)).Token()
	if err != nil {
		return "", jsonErr(err)
	}
	s, _ := t.(string)
	return s, nil
}

func readJSONEntry(dec *jsontext.Decoder) (Entry, error) {
	var e Entry
	if err := expectDelim(dec, '{'); err != nil {
		return e, err
	}
	var typ, mtime string
	var size int64
	haveSize, isDir := false, false
	for dec.PeekKind() != '}' {
		kv, err := dec.ReadValue()
		if err != nil {
			return e, jsonErr(err)
		}
		if kv.Kind() != '"' {
			return e, fmt.Errorf("%w: json: object key %s", ErrMalformed, kv)
		}
		// Keys are plain ASCII in practice; one with escapes is decoded.
		var key string
		if bytes.IndexByte(kv, '\\') < 0 {
			key = jsonKey(kv[1 : len(kv)-1])
		} else if k, err := decodeJSONString(kv); err == nil {
			key = jsonKey([]byte(k))
		}
		switch k := dec.PeekKind(); k {
		case '{', '[':
			if _, err := dec.ReadToken(); err != nil {
				return e, jsonErr(err)
			}
			if err := skipJSON(dec, 1); err != nil {
				return e, err
			}
			continue
		}
		v, err := dec.ReadValue()
		if err != nil {
			return e, jsonErr(err)
		}
		switch key {
		case "name":
			if v.Kind() == '"' {
				if e.Name, err = jsonString(v); err != nil {
					return e, err
				}
			}
		case "type":
			if v.Kind() == '"' {
				if typ, err = jsonString(v); err != nil {
					return e, err
				}
			}
		case "mtime":
			switch v.Kind() {
			case '"':
				if mtime, err = jsonString(v); err != nil {
					return e, err
				}
			case '0':
				mtime = string(v)
			}
		case "is_dir":
			isDir = v.Kind() == 't'
		case "size":
			if v.Kind() == '0' {
				if n, err := strconv.ParseInt(string(v), 10, 64); err == nil {
					size, haveSize = n, true
				} else {
					size, haveSize = -1, true // a number that is not a non-negative integer
				}
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return e, err
	}
	switch {
	case strings.EqualFold(typ, "directory"), strings.EqualFold(typ, "dir"), isDir:
		e.Dir = true
	case strings.EqualFold(typ, "other"):
		e.Other = true
	}
	if strings.HasSuffix(e.Name, "/") {
		e.Name = strings.TrimSuffix(e.Name, "/")
		e.Dir = true
	}
	if t, ok := parseJSONTime(mtime); ok {
		e.ModTime, e.ModTimeKnown = t, true
	}
	if haveSize && !e.Dir && size >= 0 {
		e.Size, e.SizeExact = size, true
	}
	return e, nil
}

// Object keys ParseJSON reads, compared without regard to case.
var (
	keyName    = []byte("name")
	keyType    = []byte("type")
	keySize    = []byte("size")
	keyMtime   = []byte("mtime")
	keyModTime = []byte("mod_time")
	keyModtime = []byte("modtime")
	keyIsDir   = []byte("is_dir")
	keyIsdir   = []byte("isdir")
)

// jsonKey returns the field the object key k names: "name", "type",
// "size", "mtime" or "is_dir", or "" for any other key. Case is ignored,
// and "mod_time" and "ModTime" mean "mtime", "IsDir" means "is_dir": Caddy 2
// writes snake case and Caddy 1 Go's field names.
func jsonKey(k []byte) string {
	switch {
	case bytes.EqualFold(k, keyName):
		return "name"
	case bytes.EqualFold(k, keyType):
		return "type"
	case bytes.EqualFold(k, keySize):
		return "size"
	case bytes.EqualFold(k, keyMtime), bytes.EqualFold(k, keyModTime), bytes.EqualFold(k, keyModtime):
		return "mtime"
	case bytes.EqualFold(k, keyIsDir), bytes.EqualFold(k, keyIsdir):
		return "is_dir"
	}
	return ""
}

// skipJSON consumes tokens until the container opened at depth closes.
func skipJSON(dec *jsontext.Decoder, depth int) error {
	for depth > 0 {
		t, err := dec.ReadToken()
		if err != nil {
			return jsonErr(err)
		}
		switch t.Kind() {
		case '{', '[':
			depth++
			if depth > maxJSONDepth {
				return fmt.Errorf("%w: json: nesting too deep", ErrMalformed)
			}
		case '}', ']':
			depth--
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
