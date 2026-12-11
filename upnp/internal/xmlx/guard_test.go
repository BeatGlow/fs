package xmlx

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

func TestTagGuard(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	longValue := strings.Repeat("v", 32<<10)
	for _, tc := range []struct {
		name    string
		doc     string
		lenient bool
		wantErr error
	}{
		{"strict attribute bomb", "<r " + strings.Repeat(`a="" `, mib/5) + "/>", false, ErrLimit},
		{"lenient attribute bomb", "<r " + strings.Repeat("a ", mib/2) + "/>", true, ErrLimit},
		{"bomb in a child", "<r><c " + strings.Repeat(`a="" `, mib/5) + "/></r>", false, ErrLimit},
		{"bomb in a declaration", "<!DOCTYPE r " + strings.Repeat(`"x" `, mib/4) + "><r/>", false, ErrLimit},
		{"too many attributes", "<r " + strings.Repeat(`a="" `, 300) + "/>", true, ErrLimit},
		{"long value under the limit", `<r a="` + longValue + `">x</r>`, false, nil},
		{"long text", "<r>" + strings.Repeat("t", 3*defaultMaxTagBytes) + "</r>", false, nil},
		{"gt in quoted value", `<r a="` + strings.Repeat(">", 100) + `" b='>'/>`, false, nil},
		{"quote in other quote", `<r a="it's" b='say "x"'/>`, false, nil},
		{"long comment", "<r><!-- " + strings.Repeat("c>", defaultMaxTagBytes) + " --></r>", false, nil},
		{"comment with quote", `<r><!-- " ' > --><a/></r>`, false, nil},
		{"long cdata", "<r><![CDATA[" + strings.Repeat("]>'\"", defaultMaxTagBytes) + "]]></r>", false, nil},
		{"long pi", "<r><?x " + strings.Repeat("'>", defaultMaxTagBytes) + "?></r>", false, nil},
		{"tag after comment", "<r><!-- c --><c " + strings.Repeat(`a="" `, 20000) + "/></r>", false, ErrLimit},
		{"tag after cdata", "<r><![CDATA[x]]><c " + strings.Repeat(`a="" `, 20000) + "/></r>", false, ErrLimit},
		{"tag after pi", "<r><?p?><c " + strings.Repeat(`a="" `, 20000) + "/></r>", false, ErrLimit},
		{"declaration with public id", `<!DOCTYPE r PUBLIC "a>b" "c"><r/>`, false, nil},
		{"plain declaration", `<!DOCTYPE r><r/>`, false, nil},
		{"quote after declaration start", `<!"><r x=">"` + strings.Repeat(`a="" `, mib/5) + `/>`, false, ErrLimit},
		{"lenient quote after declaration start", `<!'><r x='>'` + strings.Repeat(" a", mib/2) + `/>`, true, ErrLimit},
		{"gt after declaration start", `<!><?>><r ` + strings.Repeat(`a="" `, mib/5) + `/>`, false, ErrLimit},
		{"nested angle in declaration", `<!X <<><?>>><r/>`, false, ErrLimit},
		{"unterminated quote", `<r a="` + strings.Repeat("x", 2*defaultMaxTagBytes), false, ErrLimit},
	} {
		for _, split := range []string{"whole", "one byte"} {
			t.Run(tc.name+"/"+split, func(t *testing.T) {
				t.Parallel()
				var src io.Reader = strings.NewReader(tc.doc)
				if split == "one byte" {
					src = iotest.OneByteReader(src)
				}
				err := drain(NewReader(src, Limits{}, tc.lenient))
				if tc.wantErr == nil {
					if err != nil {
						t.Fatalf("err = %v", err)
					}
					return
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				var se *xml.SyntaxError
				if errors.As(err, &se) {
					t.Errorf("limit error is a syntax error: %v", err)
				}
			})
		}
	}
}

func TestTagGuardCustomLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  string
		lim  Limits
		ok   bool
	}{
		{"at the limit", `<r a="12"/>`, Limits{MaxTagBytes: 11}, true},
		{"one over", `<r a="123"/>`, Limits{MaxTagBytes: 11}, false},
		{"attributes at the limit", `<r a="" b=""/>`, Limits{MaxAttrs: 2}, true},
		{"attributes over", `<r a="" b="" c=""/>`, Limits{MaxAttrs: 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := drain(NewReader(strings.NewReader(tc.doc), tc.lim, false))
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrLimit)) {
				t.Errorf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

// TestTagGuardAllocations checks that a 4 MiB attribute bomb is refused before
// encoding/xml has stored its attributes. Unguarded, it costs over 100 MiB.
func TestTagGuardAllocations(t *testing.T) {
	doc := []byte("<r " + strings.Repeat(`a="" `, 4<<20/5) + "/>")
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := drain(NewReader(bytes.NewReader(doc), Limits{}, false))
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Errorf("allocated %d bytes for a refused bomb", got)
	}
}

// TestTagGuardDeclarationBypass checks that nested '<' in a declaration, which
// encoding/xml counts but a plain scan to the first '>' does not, cannot hide
// a huge start tag from the guard.
//
// Not parallel: the allocation bound reads process-wide counters, and a
// parallel test would overlap the other parallel tests of the package.
func TestTagGuardDeclarationBypass(t *testing.T) {
	bomb := `<r ` + strings.Repeat(`a="" `, 4<<20/5) + `z="?>"/>`
	for _, tc := range []struct{ name, prefix string }{
		{"pi", `<!X <<><?>>>`},
		{"cdata", `<!X <<><![CDATA[>>>`},
		{"comment", `<!X <<><!-- >>>`},
		{"comment end", `<!DOCTYPE <<>-->>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := []byte(tc.prefix + bomb)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			err := drain(NewReader(bytes.NewReader(doc), Limits{}, false))
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrLimit) {
				t.Fatalf("err = %v, want ErrLimit", err)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
				t.Errorf("allocated %d bytes for a refused bomb", got)
			}
		})
	}
}

// TestTagGuardDeclarationStart checks the byte right after "<!", which
// encoding/xml copies before it tracks quotes, against an allocation bound.
func TestTagGuardDeclarationStart(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, attr string
		lenient            bool
	}{
		{"quote", `<!"><r x=">"`, `a="" `, false},
		{"lenient quote", `<!'><r x='>'`, ` a`, true},
		{"gt", `<!><?>><r `, `a="" `, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Not parallel: the allocation bound reads process-wide counters.
			doc := []byte(tc.prefix + strings.Repeat(tc.attr, 4<<20/len(tc.attr)) + `/>`)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			err := drain(NewReader(bytes.NewReader(doc), Limits{}, tc.lenient))
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrLimit) {
				t.Fatalf("err = %v, want ErrLimit", err)
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
				t.Errorf("allocated %d bytes for a refused bomb", got)
			}
		})
	}
}

// FuzzTagGuard runs a plain decoder and one behind the guard in lockstep. A
// tag the plain decoder reads that is longer than the guard's limit must
// already have stopped the guarded decoder with ErrLimit.
func FuzzTagGuard(f *testing.F) {
	for _, s := range []string{
		`<!"><r x=">"` + strings.Repeat(`a="" `, 8) + `/>`,
		`<!'><r x='>'` + strings.Repeat(" a", 12) + `/>`,
		`<!><?>><r ` + strings.Repeat(`a="" `, 8) + `/>`,
		`<!X <<><?>>><r a="" a="" a="" a="" a="" z="?>"/>`,
		`<!X <<><![CDATA[>>><r a="" a="" a="" a="" a="" z="?>"/>`,
		`<!X <<><!-- >>><r a="" a="" a="" a="" a="" z="?>"/>`,
		`<!DOCTYPE r PUBLIC "a>b" "c"><r/>`,
		`<a b="c">d<!-- > --><![CDATA[ ]]><?p ?></a>`,
		`<r aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa="1"/>`,
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	const limit = 24
	f.Fuzz(func(t *testing.T, b []byte, lenient bool) {
		plain := xml.NewDecoder(bytes.NewReader(b))
		guarded := xml.NewDecoder(&tagGuard{r: bytes.NewReader(b), max: limit})
		plain.Strict, guarded.Strict = !lenient, !lenient
		for {
			start := plain.InputOffset()
			tok, perr := plain.RawToken()
			long := false
			switch tok.(type) {
			case xml.StartElement, xml.EndElement, xml.Directive:
				long = perr == nil && plain.InputOffset()-start > limit
			}
			_, gerr := guarded.RawToken()
			if long && !errors.Is(gerr, ErrLimit) {
				t.Fatalf("tag of %d bytes at %d passed the guard (err %v) in %q", plain.InputOffset()-start, start, gerr, b)
			}
			if perr != nil || gerr != nil {
				return
			}
		}
	})
}

func FuzzReader(f *testing.F) {
	for _, s := range []string{
		`<a b="c">d</a>`,
		`<a><!-- > --><![CDATA[ ]]> ]]><?p ?></a>`,
		`<!DOCTYPE a><a b='"'/>`,
		"<a b c d>x &nbsp; </a>",
		`<!DOCTYPE r PUBLIC "a>b" "c"><r/>`,
		`<!X <<><?>>><r a="" z="?>"/>`,
		`<!X <<><![CDATA[>>><r a=""/>`,
		`<!X <<><!-- >>><r a=""/>`,
		`<?xml version="1.0" encoding="ISO-8859-1"?><a>caf` + "\xe9</a>",
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	f.Fuzz(func(t *testing.T, b []byte, lenient bool) {
		// A tiny tag limit makes the guard fire often; it must not panic.
		_ = drain(NewReader(iotest.OneByteReader(bytes.NewReader(b)), Limits{MaxTagBytes: 16, MaxAttrs: 4}, lenient))
		// With the defaults, a document shorter than the tag limit cannot
		// trip it.
		if len(b) <= defaultMaxTagBytes {
			err := drain(NewReader(bytes.NewReader(b), Limits{}, lenient))
			if err != nil && strings.Contains(err.Error(), "markup tag longer") {
				t.Errorf("short document hit the tag limit: %v", err)
			}
		}
	})
}
