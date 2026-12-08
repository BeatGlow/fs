package dav

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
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
	var b strings.Builder
	b.WriteString(xmlHeader)
	b.WriteString(`<D:propfind xmlns:D="DAV:">`)
	if err := writeProps(&b, coreProps[:], extra); err != nil {
		return nil, err
	}
	b.WriteString(`</D:propfind>`)
	return []byte(b.String()), nil
}

// PropfindPropsBody returns a PROPFIND body asking for exactly the named
// properties.
func PropfindPropsBody(names ...PropName) ([]byte, error) {
	var b strings.Builder
	b.WriteString(xmlHeader)
	b.WriteString(`<D:propfind xmlns:D="DAV:">`)
	if err := writeProps(&b, names, nil); err != nil {
		return nil, err
	}
	b.WriteString(`</D:propfind>`)
	return []byte(b.String()), nil
}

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
	var b strings.Builder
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
	return []byte(b.String()), nil
}

// writeProps writes <D:prop> with each distinct name once. Names outside DAV:
// get a generated prefix declared on the element itself.
func writeProps(b *strings.Builder, first, second []PropName) error {
	b.WriteString(`<D:prop>`)
	seen := make(map[PropName]bool, len(first)+len(second))
	n := 0
	for _, list := range [2][]PropName{first, second} {
		for _, name := range list {
			if seen[name] {
				continue
			}
			seen[name] = true
			if !validLocal(name.Local) {
				return fmt.Errorf("%w: %q", ErrBadName, name.Local)
			}
			if name.Space == NSDAV {
				b.WriteString("<D:" + name.Local + "/>")
				continue
			}
			prefix := fmt.Sprintf("x%d", n)
			n++
			b.WriteString("<" + prefix + ":" + name.Local + " xmlns:" + prefix + `="`)
			escape(b, name.Space)
			b.WriteString(`"/>`)
		}
	}
	b.WriteString(`</D:prop>`)
	return nil
}

func escape(b *strings.Builder, s string) {
	// strings.Builder.Write never fails.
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
