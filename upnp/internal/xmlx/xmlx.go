// Package xmlx is the guarded XML token reader that the UPnP decoders share.
//
// Device descriptions, SOAP envelopes and DIDL-Lite documents all come from
// the server and are untrusted. A Reader wraps encoding/xml's token decoder
// and enforces limits on nesting depth and token count as it goes, refuses
// DOCTYPE declarations with an internal subset, and accepts the two
// encodings UPnP servers declare: UTF-8 and, from a few old servers,
// ISO-8859-1. The byte budget is the caller's: wrap the source in a limited
// reader first.
package xmlx

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// ErrLimit reports a document that exceeds one of the Reader's limits.
var ErrLimit = errors.New("xml limit exceeded")

// Limits bound one document. Zero fields take the defaults in parentheses.
type Limits struct {
	// MaxDepth is the deepest element nesting allowed (32).
	MaxDepth int

	// MaxTokens is the most tokens read from the document (1 << 20).
	MaxTokens int
}

const (
	defaultMaxDepth  = 32
	defaultMaxTokens = 1 << 20
)

// Reader reads tokens with limits. It tracks the element path, so callers
// can match on depth and names without keeping their own stack.
type Reader struct {
	dec    *xml.Decoder
	lim    Limits
	tokens int
	stack  []xml.Name
}

// NewReader returns a Reader over r. Strict parsing is on unless lenient is
// set; lenient also maps HTML entities such as &nbsp;, which some servers put
// in DIDL-Lite, to their characters. Neither mode fetches external entities.
func NewReader(r io.Reader, lim Limits, lenient bool) *Reader {
	if lim.MaxDepth <= 0 {
		lim.MaxDepth = defaultMaxDepth
	}
	if lim.MaxTokens <= 0 {
		lim.MaxTokens = defaultMaxTokens
	}
	dec := xml.NewDecoder(r)
	dec.CharsetReader = charsetReader
	if lenient {
		dec.Strict = false
		dec.Entity = xml.HTMLEntity
	}
	return &Reader{dec: dec, lim: lim}
}

// Depth returns the number of open elements, counting the one that the last
// StartElement opened.
func (r *Reader) Depth() int { return len(r.stack) }

// Path returns the names of the open elements, outermost first. The slice
// is reused by later calls.
func (r *Reader) Path() []xml.Name { return r.stack }

// Token returns the next token, or io.EOF at the end of the document. Start
// and end elements, character data and nothing else are returned: comments,
// processing instructions and directives are skipped (a DOCTYPE with an
// internal subset is an error). The returned token is only valid until the
// next call.
func (r *Reader) Token() (xml.Token, error) {
	for {
		if r.tokens >= r.lim.MaxTokens {
			return nil, fmt.Errorf("%w: more than %d tokens", ErrLimit, r.lim.MaxTokens)
		}
		r.tokens++
		tok, err := r.dec.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(r.stack) >= r.lim.MaxDepth {
				return nil, fmt.Errorf("%w: elements nested deeper than %d", ErrLimit, r.lim.MaxDepth)
			}
			r.stack = append(r.stack, t.Name)
			return t, nil
		case xml.EndElement:
			if len(r.stack) > 0 {
				r.stack = r.stack[:len(r.stack)-1]
			}
			return t, nil
		case xml.CharData:
			return t, nil
		case xml.Directive:
			if bytes.HasPrefix(bytes.TrimSpace(t), []byte("DOCTYPE")) && bytes.ContainsRune(t, '[') {
				return nil, errors.New("xml: DOCTYPE with an internal subset is not accepted")
			}
		}
	}
}

// Skip reads up to and including the end of the element whose StartElement
// was just returned.
func (r *Reader) Skip() error {
	depth := len(r.stack)
	for len(r.stack) >= depth {
		if _, err := r.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// Text reads the character data of the element whose StartElement was just
// returned, up to and including its end. Child elements are skipped and
// their text is ignored. At most limit bytes are kept; the rest is read and
// dropped, and the result is cut back to a whole UTF-8 sequence.
func (r *Reader) Text(limit int) (string, error) {
	var b []byte
	depth := len(r.stack)
	for {
		tok, err := r.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			if len(r.stack) == depth && len(b) < limit {
				b = append(b, t[:min(len(t), limit-len(b))]...)
			}
		case xml.EndElement:
			if len(r.stack) < depth {
				return string(TrimUTF8(b)), nil
			}
		}
	}
}

// TrimUTF8 drops a partial UTF-8 sequence from the end of b.
func TrimUTF8(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
		r, size := utf8.DecodeLastRune(b)
		if r != utf8.RuneError || size > 1 {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

// TruncateString cuts s to at most n bytes on a rune boundary.
func TruncateString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return string(TrimUTF8([]byte(s[:n])))
}

// charsetReader accepts UTF-8 and ISO-8859-1 (and its common aliases). The
// standard library has no ISO-8859-1 decoder outside x/text, and every byte
// of it is one code point, so the conversion is a few lines.
func charsetReader(label string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return input, nil
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "l1", "cp819", "iso_8859-1":
		return &latin1Reader{r: input}, nil
	}
	return nil, fmt.Errorf("xml: unsupported encoding %q", label)
}

// latin1Reader converts ISO-8859-1 bytes to UTF-8.
type latin1Reader struct {
	r   io.Reader
	buf []byte // raw input
	out []byte // converted, not yet returned
}

func (l *latin1Reader) Read(p []byte) (int, error) {
	if len(l.out) == 0 {
		if cap(l.buf) == 0 {
			l.buf = make([]byte, 2048)
		}
		n, err := l.r.Read(l.buf[:cap(l.buf)])
		for _, c := range l.buf[:n] {
			l.out = utf8.AppendRune(l.out, rune(c))
		}
		if n == 0 {
			return 0, err
		}
	}
	n := copy(p, l.out)
	l.out = l.out[n:]
	if len(l.out) == 0 {
		l.out = l.out[:0:0]
	}
	return n, nil
}
