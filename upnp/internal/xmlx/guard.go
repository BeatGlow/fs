package xmlx

import (
	"fmt"
	"io"
)

// Scanner states of a [tagGuard].
const (
	gText    = iota // outside markup
	gOpen           // just after '<', deciding what kind of markup follows
	gTag            // inside a start tag, end tag or declaration
	gComment        // inside <!-- ... -->
	gCDATA          // inside <![CDATA[ ... ]]>
	gPI             // inside <? ... ?>
	gDecl           // inside <!DOCTYPE ...> or another declaration
)

// tagGuard fails a read with [ErrLimit] when one markup tag is longer than
// max bytes. encoding/xml keeps every attribute of a tag in memory before it
// returns the tag, and a token limit cannot see inside a tag, so a document of
// nothing but attributes would otherwise grow the heap several times its own
// size. The guard looks at the raw bytes only; the markup characters it cares
// about are ASCII in every encoding [charsetReader] accepts.
//
// Comments, CDATA sections and processing instructions are not tags and have
// no limit here. Text between tags has none either. A tag runs from '<' to the
// first '>' outside a quoted attribute value.
type tagGuard struct {
	r     io.Reader
	max   int
	state int
	n     int     // bytes of the current tag so far, counting '<'
	quote byte    // open quote inside a tag, or 0
	pre   [8]byte // bytes seen after '<' while in gOpen
	npre  int
	win   uint32 // last three bytes in a comment, CDATA section or PI
	err   error
}

func (g *tagGuard) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	n, err := g.r.Read(p)
	for i, c := range p[:n] {
		if lerr := g.step(c); lerr != nil {
			g.err = lerr
			// Hand over what came before the offending byte; the next
			// Read returns the error.
			if i == 0 {
				return 0, lerr
			}
			return i, nil
		}
	}
	return n, err
}

// step advances the scanner by one byte. It returns an error when the current
// tag has grown past the limit.
func (g *tagGuard) step(c byte) error {
	switch g.state {
	case gText:
		if c == '<' {
			g.state, g.n, g.npre, g.quote = gOpen, 1, 0, 0
		}
	case gOpen:
		g.n++
		g.pre[g.npre] = c
		g.npre++
		switch s := string(g.pre[:g.npre]); {
		case s == "?":
			g.state, g.win = gPI, 0
		case s == "!--":
			g.state, g.win = gComment, 0
		case s == "![CDATA[":
			g.state, g.win = gCDATA, 0
		case isPrefix(s, "!--") || isPrefix(s, "![CDATA["):
			// Undecided: keep reading.
		default:
			g.state = gTag
			if g.pre[0] == '!' {
				// encoding/xml copies the byte after "<!" before it starts
				// tracking quotes and nesting, so a quote or '>' there means
				// something else to it than to the guard. Only a named
				// declaration is accepted: comments and CDATA were handled
				// above.
				if !isASCIILetter(g.pre[1]) {
					return fmt.Errorf("%w: unsupported markup declaration", ErrLimit)
				}
				g.state = gDecl
			}
			return g.tagStep(c)
		}
		return g.check()
	case gTag, gDecl:
		g.n++
		return g.tagStep(c)
	case gComment:
		g.win = g.win<<8 | uint32(c)
		if g.win&0xffffff == '-'<<16|'-'<<8|'>' {
			g.state = gText
		}
	case gCDATA:
		g.win = g.win<<8 | uint32(c)
		if g.win&0xffffff == ']'<<16|']'<<8|'>' {
			g.state = gText
		}
	case gPI:
		g.win = g.win<<8 | uint32(c)
		if g.win&0xffff == '?'<<8|'>' {
			g.state = gText
		}
	}
	return nil
}

// tagStep handles one byte of a tag or declaration. encoding/xml nests '<'
// and '>' inside a declaration and treats comments, quotes and CDATA there by
// its own rules, so the guard cannot follow where such a declaration ends. A
// declaration with a '<' outside quotes (an internal subset, which Reader
// rejects anyway) is refused instead.
func (g *tagGuard) tagStep(c byte) error {
	if g.state == gDecl && g.quote == 0 && c == '<' {
		return fmt.Errorf("%w: '<' inside a declaration", ErrLimit)
	}
	g.tagByte(c)
	return g.check()
}

// tagByte handles one byte of a tag: it tracks quotes and finds the end.
func (g *tagGuard) tagByte(c byte) {
	switch {
	case g.quote != 0:
		if c == g.quote {
			g.quote = 0
		}
	case c == '"' || c == '\'':
		g.quote = c
	case c == '>':
		g.state = gText
	}
}

func (g *tagGuard) check() error {
	if g.n > g.max {
		return fmt.Errorf("%w: markup tag longer than %d bytes", ErrLimit, g.max)
	}
	return nil
}

func isPrefix(s, of string) bool {
	return len(s) < len(of) && of[:len(s)] == s
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
