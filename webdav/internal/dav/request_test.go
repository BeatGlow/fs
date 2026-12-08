package dav

import (
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// namesIn parses body with encoding/xml and returns the names found inside
// the first element called list, plus the root element name.
func parseProps(t *testing.T, body []byte, listLocal string) (root PropName, props []PropName) {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(string(body)))
	depth, in := 0, -1
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return root, props
		}
		if err != nil {
			t.Fatalf("request body is not well-formed XML: %v\n%s", err, body)
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				root = PropName{tok.Name.Space, tok.Name.Local}
			}
			if in >= 0 && depth == in+1 {
				props = append(props, PropName{tok.Name.Space, tok.Name.Local})
			}
			if tok.Name.Local == listLocal && tok.Name.Space == NSDAV {
				in = depth
			}
		case xml.EndElement:
			if depth == in {
				in = -1
			}
			depth--
		}
	}
}

func TestPropfindBody(t *testing.T) {
	t.Parallel()
	oc := PropName{"http://owncloud.org/ns", "fileid"}
	body, err := PropfindBody(oc, PropETag, oc)
	if err != nil {
		t.Fatal(err)
	}
	root, got := parseProps(t, body, "prop")
	want := append(slices.Clone(coreProps[:]), oc)
	if root != (PropName{NSDAV, "propfind"}) || !slices.Equal(got, want) {
		t.Errorf("PropfindBody root = %v props = %v, want propfind and %v", root, got, want)
	}
	if strings.Contains(string(body), "allprop") {
		t.Error("PropfindBody contains allprop")
	}
}

func TestPropfindPropsBody(t *testing.T) {
	t.Parallel()
	body, err := PropfindPropsBody(PropSyncToken, PropName{`urn:a"b<c>&d`, "x.y-z"})
	if err != nil {
		t.Fatal(err)
	}
	_, got := parseProps(t, body, "prop")
	want := []PropName{PropSyncToken, {`urn:a"b<c>&d`, "x.y-z"}}
	if !slices.Equal(got, want) {
		t.Errorf("props = %v, want %v", got, want)
	}

	_, got = parseProps(t, SupportedReportSetBody(), "prop")
	if !slices.Equal(got, []PropName{PropSupportedReportSet}) {
		t.Errorf("SupportedReportSetBody props = %v", got)
	}
}

func TestBadPropNames(t *testing.T) {
	t.Parallel()
	for _, local := range []string{"", "a b", "a>", "1a", "-a", "a:b", "é", "a/", `a"`} {
		if _, err := PropfindBody(PropName{"urn:x", local}); !errors.Is(err, ErrBadName) {
			t.Errorf("PropfindBody(local %q) error = %v, want ErrBadName", local, err)
		}
		if _, err := PropfindPropsBody(PropName{"urn:x", local}); !errors.Is(err, ErrBadName) {
			t.Errorf("PropfindPropsBody(local %q) error = %v, want ErrBadName", local, err)
		}
		if _, err := SyncCollectionBody("", PropName{"urn:x", local}); !errors.Is(err, ErrBadName) {
			t.Errorf("SyncCollectionBody(local %q) error = %v, want ErrBadName", local, err)
		}
	}
}

func TestSyncCollectionBody(t *testing.T) {
	t.Parallel()
	for _, token := range []string{"", "http://example.com/ns/sync/1238", `a<b>&"c'`} {
		body, err := SyncCollectionBody(token)
		if err != nil {
			t.Fatal(err)
		}
		d := xml.NewDecoder(strings.NewReader(string(body)))
		var gotToken, level string
		var cur string
		for {
			tok, err := d.Token()
			if err != nil {
				break
			}
			switch tok := tok.(type) {
			case xml.StartElement:
				cur = tok.Name.Local
			case xml.CharData:
				switch cur {
				case "sync-token":
					gotToken += string(tok)
				case "sync-level":
					level += string(tok)
				}
			case xml.EndElement:
				cur = ""
			}
		}
		if gotToken != token || level != "1" {
			t.Errorf("SyncCollectionBody(%q): token = %q level = %q", token, gotToken, level)
		}
		root, props := parseProps(t, body, "prop")
		if root != ReportSyncCollection || !slices.Equal(props, coreProps[:]) {
			t.Errorf("SyncCollectionBody(%q): root = %v props = %v", token, root, props)
		}
	}
}
