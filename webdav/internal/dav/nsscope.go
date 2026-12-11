package dav

import "encoding/xml"

const (
	xmlnsPrefix = "xmlns"
	xmlPrefix   = "xml"
	xmlURL      = "http://www.w3.org/XML/1998/namespace"
)

// nsScope resolves namespace prefixes for the raw tokens of an
// [xml.Decoder]. [encoding/xml]'s Token does the same, but it boxes every start
// and end element a second time and keeps its scope in a map with a linked
// stack, which showed up as a fifth of the allocations of a PROPFIND reply.
// nsScope reproduces Token's rules, including its quirks:
//
//   - xmlns and xmlns:p attributes bind before the element's own name is
//     translated, and the binding ends with the element;
//   - an unprefixed element name takes the default namespace, or none;
//   - a prefix without binding stays in Space as written;
//   - the "xml" prefix means the XML namespace, names with the "xmlns" prefix
//     and an element named "xmlns" are left alone;
//   - an end tag must match its start tag in prefix and local name.
//
// Attribute names are not needed and are not translated.
type nsScope struct {
	binds  []nsBinding
	frames []nsFrame
}

type nsBinding struct{ prefix, uri string }

// nsFrame is an open element: its name as written and how many bindings were
// in scope before it.
type nsFrame struct {
	name  xml.Name
	binds int
}

// start opens the element e and returns its translated name.
func (s *nsScope) start(e xml.StartElement) PropName {
	s.frames = append(s.frames, nsFrame{name: e.Name, binds: len(s.binds)})
	for _, a := range e.Attr {
		if a.Name.Space == xmlnsPrefix {
			s.binds = append(s.binds, nsBinding{a.Name.Local, a.Value})
		}
		if a.Name.Space == "" && a.Name.Local == xmlnsPrefix {
			s.binds = append(s.binds, nsBinding{"", a.Value})
		}
	}
	return s.translate(e.Name)
}

// end closes the innermost element, which must be the one e names. The error
// is an [*xml.SyntaxError] with the messages [encoding/xml] uses; line is the
// decoder's current line.
func (s *nsScope) end(e xml.EndElement, line int) error {
	if len(s.frames) == 0 {
		return &xml.SyntaxError{Msg: "unexpected end element </" + e.Name.Local + ">", Line: line}
	}
	top := s.frames[len(s.frames)-1]
	switch {
	case top.name.Local != e.Name.Local:
		return &xml.SyntaxError{Msg: "element <" + top.name.Local + "> closed by </" + e.Name.Local + ">", Line: line}
	case top.name.Space != e.Name.Space:
		space := e.Name.Space
		if space == "" {
			space = `""`
		}
		return &xml.SyntaxError{Msg: "element <" + top.name.Local + "> in space " + top.name.Space +
			" closed by </" + e.Name.Local + "> in space " + space, Line: line}
	}
	s.frames = s.frames[:len(s.frames)-1]
	s.binds = s.binds[:top.binds]
	return nil
}

// translate maps the element name n as written to its namespace.
func (s *nsScope) translate(n xml.Name) PropName {
	switch {
	case n.Space == xmlnsPrefix, n.Space == "" && n.Local == xmlnsPrefix:
		return PropName{n.Space, n.Local}
	case n.Space == xmlPrefix:
		return PropName{xmlURL, n.Local}
	}
	for i := len(s.binds) - 1; i >= 0; i-- {
		if s.binds[i].prefix == n.Space {
			return PropName{s.binds[i].uri, n.Local}
		}
	}
	return PropName{n.Space, n.Local} // no default namespace, or an unbound prefix
}
