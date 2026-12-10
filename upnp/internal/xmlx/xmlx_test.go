package xmlx

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"
)

// drain reads all tokens and returns the first error other than io.EOF.
func drain(r *Reader) error {
	for {
		_, err := r.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		doc     string
		lim     Limits
		wantErr error
		ok      bool
	}{
		{"plain", "<a><b>x</b><!-- c --><?pi x?></a>", Limits{}, nil, true},
		{"depth", "<a><b><c/></b></a>", Limits{MaxDepth: 2}, ErrLimit, false},
		{"depth ok", "<a><b/></a>", Limits{MaxDepth: 2}, nil, true},
		{"tokens", "<a><b/><b/><b/></a>", Limits{MaxTokens: 4}, ErrLimit, false},
		{"doctype subset", `<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>`, Limits{}, nil, false},
		{"doctype plain", `<!DOCTYPE a><a/>`, Limits{}, nil, true},
		{"latin1", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>caf\xe9</a>", Limits{}, nil, true},
		{"unknown charset", `<?xml version="1.0" encoding="EBCDIC"?><a/>`, Limits{}, nil, false},
		{"broken", "<a><b></a>", Limits{}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := drain(NewReader(strings.NewReader(tc.doc), tc.lim, false))
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestTextAndSkip(t *testing.T) {
	t.Parallel()
	r := NewReader(strings.NewReader("<a><t>h\xc3\xa9llo<x>skipped</x> world</t><s><deep><er/></deep></s><u>z</u></a>"), Limits{}, false)
	var got []string
	for {
		tok, err := r.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "t":
			v, err := r.Text(3) // "h" + 2-byte é = 3 bytes
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, v)
		case "s":
			if err := r.Skip(); err != nil {
				t.Fatal(err)
			}
		case "u":
			v, err := r.Text(10)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, v)
		case "deep", "er":
			t.Errorf("Skip did not skip <%s>", se.Name.Local)
		}
	}
	if want := []string{"hé", "z"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}
	// Truncation inside a multi-byte rune drops the partial rune.
	r = NewReader(strings.NewReader("<t>h\xc3\xa9</t>"), Limits{}, false)
	if _, err := r.Token(); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.Text(2); v != "h" {
		t.Errorf("Text(2) = %q, want h", v)
	}
	// Truncated documents.
	r = NewReader(strings.NewReader("<t>abc"), Limits{}, false)
	_, _ = r.Token()
	if _, err := r.Text(10); err == nil {
		t.Error("Text on a truncated document succeeded")
	}
	r = NewReader(strings.NewReader("<t><x>"), Limits{}, false)
	_, _ = r.Token()
	if err := r.Skip(); err == nil {
		t.Error("Skip on a truncated document succeeded")
	}
}

func TestLenient(t *testing.T) {
	t.Parallel()
	r := NewReader(strings.NewReader("<t>a&nbsp;b & c</t>"), Limits{}, true)
	_, _ = r.Token()
	v, err := r.Text(100)
	if err != nil || v != "a b & c" {
		t.Errorf("lenient Text = %q, %v", v, err)
	}
	if r.Depth() != 0 || len(r.Path()) != 0 {
		t.Errorf("depth %d after the document", r.Depth())
	}
}

func TestTruncateString(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s    string
		n    int
		want string
	}{
		{"abc", 5, "abc"}, {"abc", 2, "ab"}, {"héllo", 2, "h"}, {"héllo", 3, "hé"}, {"", 0, ""},
	} {
		if got := TruncateString(tc.s, tc.n); got != tc.want {
			t.Errorf("TruncateString(%q, %d) = %q, want %q", tc.s, tc.n, got, tc.want)
		}
	}
}

func TestLatin1Reader(t *testing.T) {
	t.Parallel()
	in := strings.Repeat("\xe9", 5000)
	b, err := io.ReadAll(&latin1Reader{r: strings.NewReader(in)})
	if err != nil || string(b) != strings.Repeat("é", 5000) {
		t.Errorf("latin1 conversion: %d bytes, %v", len(b), err)
	}
}
