package dav

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// oracleToken is the decoder's token method as it was before nsScope: it
// reads through xml.Decoder.Token, which resolves namespaces itself.
func oracleToken(d *Decoder) (tok, error) {
	for {
		t, err := d.xd.Token()
		if err != nil {
			return tok{}, d.wrap(err)
		}
		d.lr.mark = d.xd.InputOffset()
		switch t := t.(type) {
		case xml.StartElement:
			d.depth++
			if d.depth > d.cfg.MaxDepth {
				return tok{}, fmt.Errorf("%w (limit %d)", ErrTooDeep, d.cfg.MaxDepth)
			}
			return tok{kind: tokStart, name: PropName{t.Name.Space, t.Name.Local}}, nil
		case xml.EndElement:
			d.depth--
			return tok{kind: tokEnd}, nil
		case xml.CharData:
			return tok{kind: tokText, text: t}, nil
		case xml.Directive:
			return tok{}, fmt.Errorf("%w: DTD directive not allowed", ErrMalformed)
		}
	}
}

// tokenLog drains next and describes every token and the final error class.
func tokenLog(d *Decoder, next func(*Decoder) (tok, error)) []string {
	var out []string
	for range 100000 {
		t, err := next(d)
		if err != nil {
			class := "other"
			for _, e := range []error{ErrMalformed, ErrTooDeep, ErrTokenTooLarge, ErrTooLarge} {
				if errors.Is(err, e) {
					class = e.Error()
					break
				}
			}
			return append(out, "error: "+class)
		}
		switch t.kind {
		case tokStart:
			out = append(out, fmt.Sprintf("start {%s}%s", t.name.Space, t.name.Local))
		case tokEnd:
			out = append(out, "end")
		case tokText:
			out = append(out, fmt.Sprintf("text %q", t.text))
		}
	}
	return out
}

func compareTokenStreams(t testing.TB, data []byte) {
	t.Helper()
	cfg := Config{MaxDepth: 8, MaxToken: 4096}
	got := tokenLog(NewDecoder(bytes.NewReader(data), cfg), (*Decoder).token)
	want := tokenLog(NewDecoder(bytes.NewReader(data), cfg), oracleToken)
	if !slices.Equal(got, want) {
		t.Fatalf("token streams differ for %q\n got %q\nwant %q", data, got, want)
	}
}

func TestNamespaceScopeMatchesToken(t *testing.T) {
	t.Parallel()
	docs := []string{
		`<a xmlns="DAV:"><b/></a>`,
		`<D:a xmlns:D="DAV:"><D:b/><c/></D:a>`,
		`<a xmlns="x"><b xmlns="y"><c xmlns=""><d/></c><e/></b><f/></a>`,
		`<p:a xmlns:p="x"><p:b xmlns:p="y"><p:c/></p:b><p:d/></p:a>`,
		`<p:a><q:b/></p:a>`,                         // unbound prefixes stay as written
		`<xml:a xml:lang="en"><b/></xml:a>`,         // the xml prefix
		`<xmlns:a xmlns:xmlns="z"/>`,                // element with the xmlns prefix
		`<xmlns xmlns="d"/>`,                        // element named xmlns
		`<a xmlns:p=""><p:b/></a>`,                  // prefix bound to the empty URI
		`<a xmlns:p="x" xmlns="y"><p:b/><b/></a>`,   // both kinds on one element
		`<a xmlns:p="x"><b xmlns:p="y"/><p:c/></a>`, // binding ends with the self-closing element
		`<p:a xmlns:p="x"></q:a>`,                   // end tag prefix mismatch
		`<p:a xmlns:p="x"></p:b>`,                   // end tag local mismatch
		`<a></a></b>`, `</a>`, `<a>`, `<a><b></a>`, `<a/><b/>`, ` <a/> text`,
		`<?xml version="1.0"?><a/>`, `<?xml version="1.0" encoding="latin1"?><a/>`, `<!DOCTYPE a><a/>`, `<!-- c --><a><!-- c --></a>`,
		`<a><b><c><d><e><f><g><h><i/></h></g></f></e></d></c></b></a>`, // deeper than MaxDepth 8
		`<a x="1" xmlns:p="x" y="2"><p:b p:z="3"/></a>`,
		`<a xmlns:p="x"><![CDATA[<p:b>]]>&amp;&#65;&bogus;</a>`,
	}
	files, _ := filepath.Glob("testdata/*.xml")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, string(b))
	}
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: a fixed seed makes the mutation corpus reproducible
	for _, doc := range slices.Clone(docs) {
		for range 300 { // mutations: flips, deletions, insertions, truncation
			b := []byte(doc)
			for range 1 + rng.IntN(3) {
				if len(b) == 0 {
					break
				}
				i := rng.IntN(len(b))
				switch rng.IntN(4) {
				case 0:
					b[i] = byte(rng.IntN(256)) //nolint:gosec // G115: the value is below 256
				case 1:
					b = slices.Delete(b, i, i+1)
				case 2:
					b = slices.Insert(b, i, "<>/:=\"' &xmlns"[rng.IntN(14)])
				default:
					b = b[:i]
				}
			}
			docs = append(docs, string(b))
		}
	}
	for _, doc := range docs {
		compareTokenStreams(t, []byte(doc))
	}
}

func FuzzNamespaceScopeMatchesToken(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.xml")
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`<p:a xmlns:p="x"><p:b xmlns:p="y"/><p:c/></p:a>`))
	f.Add([]byte(`<xmlns:a xmlns:xmlns="z"/>`))
	f.Fuzz(func(t *testing.T, data []byte) { compareTokenStreams(t, data) })
}
