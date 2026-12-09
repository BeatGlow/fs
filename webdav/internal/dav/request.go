package dav

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// ErrBadName means a property name cannot be written as an XML element.
var ErrBadName = errors.New("dav: invalid property name")

const xmlHeader = `<?xml version="1.0" encoding="utf-8"?>` + "\n"

// coreProps is the explicit list requested by every PROPFIND. allprop is
// never sent.
var coreProps = [...]PropName{
	PropResourceType,
	PropContentLength,
	PropLastModified,
	PropETag,
	PropContentType,
	PropDisplayName,
}

// PropfindBody returns a PROPFIND request body asking for the core
// properties (resourcetype, getcontentlength, getlastmodified, getetag,
// getcontenttype, displayname) and the extra ones, such as
// {"http://owncloud.org/ns", "fileid"}.
func PropfindBody(extra ...PropName) ([]byte, error) {
	var b bytes.Buffer
	b.Grow(bodySize(len(coreProps) + len(extra)))
	b.WriteString(xmlHeader)
	b.WriteString(`<D:propfind xmlns:D="DAV:">`)
	if err := writeProps(&b, coreProps[:], extra); err != nil {
		return nil, err
	}
	b.WriteString(`</D:propfind>`)
	return b.Bytes(), nil
}

// PropfindPropsBody returns a PROPFIND body asking for exactly the named
// properties.
func PropfindPropsBody(names ...PropName) ([]byte, error) {
	var b bytes.Buffer
	b.Grow(bodySize(len(names)))
	b.WriteString(xmlHeader)
	b.WriteString(`<D:propfind xmlns:D="DAV:">`)
	if err := writeProps(&b, names, nil); err != nil {
		return nil, err
	}
	b.WriteString(`</D:propfind>`)
	return b.Bytes(), nil
}

// bodySize estimates the size of a request body naming n properties, so a
// body is built with one allocation: the envelope takes about 130 bytes and
// a property element about 40 (more for a namespace declaration).
func bodySize(n int) int { return 130 + 48*n }

// SupportedReportSetBody returns the PROPFIND body that asks a collection for
// DAV:supported-report-set, used to detect sync-collection (RFC 6578 §3.2).
func SupportedReportSetBody() []byte {
	b, err := PropfindPropsBody(PropSupportedReportSet)
	if err != nil {
		panic("dav: static request failed: " + err.Error()) // unreachable: fixed valid name
	}
	return b
}

// SyncCollectionBody returns a REPORT body for DAV:sync-collection at sync
// level 1 (RFC 6578 §3.3). An empty token requests the initial sync. The
// core properties and the extra ones are requested for each member.
func SyncCollectionBody(token string, extra ...PropName) ([]byte, error) {
	var b bytes.Buffer
	b.Grow(bodySize(len(coreProps)+len(extra)) + len(token))
	b.WriteString(xmlHeader)
	b.WriteString(`<D:sync-collection xmlns:D="DAV:">`)
	if token == "" {
		b.WriteString(`<D:sync-token/>`)
	} else {
		b.WriteString(`<D:sync-token>`)
		escape(&b, token)
		b.WriteString(`</D:sync-token>`)
	}
	b.WriteString(`<D:sync-level>1</D:sync-level>`)
	if err := writeProps(&b, coreProps[:], extra); err != nil {
		return nil, err
	}
	b.WriteString(`</D:sync-collection>`)
	return b.Bytes(), nil
}

// writeProps writes <D:prop> with each distinct name once. Names outside DAV:
// get a generated prefix declared on the element itself.
func writeProps(b *bytes.Buffer, first, second []PropName) error {
	b.WriteString(`<D:prop>`)
	var seenBuf [16]PropName // a request names a handful of properties; no map needed
	seen := seenBuf[:0]
	n := 0
	for _, list := range [2][]PropName{first, second} {
		for _, name := range list {
			if slices.Contains(seen, name) {
				continue
			}
			seen = append(seen, name)
			if !validLocal(name.Local) {
				return fmt.Errorf("%w: %q", ErrBadName, name.Local)
			}
			if name.Space == NSDAV {
				b.WriteString("<D:")
				b.WriteString(name.Local)
				b.WriteString("/>")
				continue
			}
			b.WriteString("<x")
			b.WriteString(strconv.Itoa(n))
			b.WriteByte(':')
			b.WriteString(name.Local)
			b.WriteString(" xmlns:x")
			b.WriteString(strconv.Itoa(n))
			b.WriteString(`="`)
			n++
			escape(b, name.Space)
			b.WriteString(`"/>`)
		}
	}
	b.WriteString(`</D:prop>`)
	return nil
}

func escape(b *bytes.Buffer, s string) {
	// bytes.Buffer.Write never fails.
	_ = xml.EscapeText(b, []byte(s))
}

// validLocal reports whether s is a safe XML local name: ASCII letters,
// digits, '-', '_' and '.', not starting with a digit, '-' or '.'.
func validLocal(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case i > 0 && (c >= '0' && c <= '9' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}
