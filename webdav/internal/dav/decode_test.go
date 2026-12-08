package dav

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

var ocProps = []PropName{{"http://owncloud.org/ns", "fileid"}, {"http://owncloud.org/ns", "size"}}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return b
}

// decodeAll drains d and returns the responses and the terminal error
// (nil after a clean io.EOF).
func decodeAll(d *Decoder) ([]*Response, error) {
	var out []*Response
	for {
		r, err := d.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
}

// describe renders the merged properties of r on one line.
func describe(r *Response) string {
	p, err := r.Props()
	s := fmt.Sprintf("%s status=%d coll=%t", r.Href, r.Status, p.IsCollection)
	if p.HasSize {
		s += fmt.Sprintf(" size=%d", p.Size)
	}
	if p.HasModTime {
		s += " mod=" + p.ModTime.Format("2006-01-02T15:04:05Z")
	}
	if p.HasETag {
		s += " etag=" + p.ETag
	}
	if p.HasContentType {
		s += " type=" + p.ContentType
	}
	if p.HasDisplayName && p.DisplayName != "" {
		s += " name=" + p.DisplayName
	}
	if !p.Created.IsZero() {
		s += " created=" + p.Created.Format("2006-01-02T15:04:05Z")
	}
	if v := p.Extra[ocProps[0]]; v != "" {
		s += " fileid=" + v
	}
	if v := p.Extra[ocProps[1]]; v != "" {
		s += " ocsize=" + v
	}
	if err != nil {
		s += " err"
	}
	return s
}

func TestDecodeFixtures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		file     string
		want     []string
		wantSync string
	}{
		{
			file: "rfc4918-9.1.3.xml",
			want: []string{"http://www.example.com/file status=0 coll=false"},
		},
		{
			file: "rfc4918-9.1.5.xml",
			want: []string{
				"/container/ status=0 coll=true name=Example collection created=1997-12-02T01:42:21Z",
				"/container/front.html status=0 coll=false size=4525 mod=1998-01-12T09:25:56Z etag=\"zzyzx\" type=text/html name=Example HTML resource created=1997-12-02T02:27:21Z",
			},
		},
		{
			file: "rfc4918-9.1.4.xml",
			want: []string{
				"http://www.example.com/container/ status=0 coll=true",
				"http://www.example.com/container/front.html status=0 coll=false size=4525",
			},
		},
		{
			file: "apache.xml",
			want: []string{
				"/dav/music/ status=0 coll=true mod=2026-11-03T10:11:12Z etag=\"1000-5f3c2a1b4c0d0\" type=httpd/unix-directory",
				"/dav/music/Bj%C3%B6rk%20-%20Vespertine.flac status=0 coll=false size=31457280 mod=2026-11-02T08:00:00Z etag=\"1e00000-5f3c29f0a1b00\" type=audio/flac",
				"/dav/music/sub%20dir/ status=0 coll=true mod=2026-11-01T07:00:00Z etag=\"1000-5f3c1a1b4c0d0\" type=httpd/unix-directory",
			},
		},
		{
			file: "nginx.xml",
			want: []string{
				"/music/ status=0 coll=true mod=2026-11-03T10:11:12Z",
				"/music/a.mp3 status=0 coll=false size=4096 mod=2026-11-02T08:00:00Z",
			},
		},
		{
			file: "sabredav.xml",
			want: []string{
				"/remote.php/dav/files/alice/ status=0 coll=true mod=2026-11-04T09:00:00Z etag=\"5f3c2a1b4c0d0\" fileid=00000042ocabc ocsize=123456",
				"/remote.php/dav/files/alice/track%20%231.ogg status=0 coll=false size=2048 mod=2026-11-04T08:30:00Z etag=W/\"weak-1\" type=audio/ogg name=track #1.ogg fileid=00000043ocabc",
			},
		},
		{
			file: "sync.xml",
			want: []string{
				"http://webdav.example.com/home/cyrusdaboo/file1.txt status=0 coll=false etag=\"00001-abcd1\"",
				"http://webdav.example.com/home/cyrusdaboo/file2.txt status=404 coll=false",
			},
			wantSync: "http://example.com/ns/sync/1238",
		},
		{
			file: "sync507.xml",
			want: []string{
				"/home/cyrusdaboo/file1.txt status=0 coll=false etag=\"1\"",
				"/home/cyrusdaboo/ status=507 coll=false",
			},
			wantSync: "http://example.com/ns/sync/1239",
		},
	}
	for _, tc := range tests {
		t.Run(strings.TrimSuffix(tc.file, ".xml"), func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(bytes.NewReader(readFixture(t, tc.file)), Config{Extra: ocProps})
			rs, err := decodeAll(d)
			if err != nil {
				t.Fatalf("decoding %s: %v", tc.file, err)
			}
			var got []string
			for _, r := range rs {
				got = append(got, describe(r))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%s decoded to\n%q\nwant\n%q", tc.file, got, tc.want)
			}
			if tok := d.SyncToken(); tok != tc.wantSync {
				t.Errorf("SyncToken() = %q, want %q", tok, tc.wantSync)
			}
		})
	}
}

func TestResponseDetails(t *testing.T) {
	t.Parallel()

	t.Run("propstat statuses", func(t *testing.T) {
		t.Parallel()
		rs, err := decodeAll(NewDecoder(bytes.NewReader(readFixture(t, "apache.xml")), Config{}))
		if err != nil {
			t.Fatal(err)
		}
		ps := rs[0].Propstats
		if len(ps) != 2 || ps[0].Status != 200 || ps[1].Status != 404 {
			t.Fatalf("propstat statuses = %+v, want 200 then 404", ps)
		}
	})

	t.Run("weak etag", func(t *testing.T) {
		t.Parallel()
		rs, err := decodeAll(NewDecoder(bytes.NewReader(readFixture(t, "sabredav.xml")), Config{}))
		if err != nil {
			t.Fatal(err)
		}
		p, _ := rs[1].Props()
		if StrongETag(p.ETag) {
			t.Errorf("StrongETag(%q) = true, want false", p.ETag)
		}
		if op, weak, ok := ParseETag(p.ETag); op != "weak-1" || !weak || !ok {
			t.Errorf("ParseETag(%q) = %q, %t, %t", p.ETag, op, weak, ok)
		}
	})

	t.Run("removed and truncated", func(t *testing.T) {
		t.Parallel()
		rs, err := decodeAll(NewDecoder(bytes.NewReader(readFixture(t, "sync507.xml")), Config{}))
		if err != nil {
			t.Fatal(err)
		}
		if !rs[1].Truncated() || rs[1].Removed() {
			t.Errorf("response 507: Truncated=%t Removed=%t", rs[1].Truncated(), rs[1].Removed())
		}
		if got := rs[1].Conditions; len(got) != 1 || got[0] != ErrCondNumberOfMatches {
			t.Errorf("Conditions = %v, want number-of-matches-within-limits", got)
		}
		rs, _ = decodeAll(NewDecoder(bytes.NewReader(readFixture(t, "sync.xml")), Config{}))
		if !rs[1].Removed() || rs[0].Removed() {
			t.Errorf("Removed() = %t, %t, want false, true", rs[0].Removed(), rs[1].Removed())
		}
	})

	t.Run("supported reports", func(t *testing.T) {
		t.Parallel()
		rs, err := decodeAll(NewDecoder(bytes.NewReader(readFixture(t, "reportset.xml")), Config{}))
		if err != nil {
			t.Fatal(err)
		}
		p, _ := rs[0].Props()
		if !p.SupportsReport(ReportSyncCollection) {
			t.Errorf("SupportsReport(sync-collection) = false; Reports = %v", p.Reports)
		}
		if p.SupportsReport(PropName{NSDAV, "version-tree"}) {
			t.Error("SupportsReport(version-tree) = true, want false")
		}
	})

	t.Run("multiple hrefs", func(t *testing.T) {
		t.Parallel()
		const doc = `<multistatus xmlns="DAV:"><response><href>/a</href><href>/b</href>
			<status>HTTP/1.1 424 Failed Dependency</status></response></multistatus>`
		rs, err := decodeAll(NewDecoder(strings.NewReader(doc), Config{}))
		if err != nil || len(rs) != 1 {
			t.Fatalf("decode = %v, %v", rs, err)
		}
		if rs[0].Href != "/a" || len(rs[0].Hrefs) != 2 || rs[0].Status != 424 {
			t.Errorf("response = %+v", rs[0])
		}
	})
}

func TestNamespaces(t *testing.T) {
	t.Parallel()
	// The same response written with a default namespace, a prefix, a
	// redeclared prefix and a different prefix for the same URI.
	docs := map[string]string{
		"default": `<multistatus xmlns="DAV:"><response><href>/a</href><propstat><prop>
			<getcontentlength>7</getcontentlength></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>`,
		"prefix": `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/a</D:href><D:propstat><D:prop>
			<D:getcontentlength>7</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`,
		"weird prefix": `<x:multistatus xmlns:x="DAV:"><y:response xmlns:y="DAV:"><y:href>/a</y:href><z:propstat xmlns:z="DAV:"><z:prop>
			<q:getcontentlength xmlns:q="DAV:">7</q:getcontentlength></z:prop><z:status>HTTP/1.1 200 OK</z:status></z:propstat></y:response></x:multistatus>`,
		"default switched in subtree": `<multistatus xmlns="DAV:"><response><href>/a</href><propstat><prop xmlns="urn:other">
			<getcontentlength>99</getcontentlength></prop><status>HTTP/1.1 200 OK</status></propstat>
			<propstat><prop><getcontentlength>7</getcontentlength></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>`,
	}
	for name, doc := range docs {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			rs, err := decodeAll(NewDecoder(strings.NewReader(doc), Config{}))
			if err != nil || len(rs) != 1 {
				t.Fatalf("decode = %v, %v", rs, err)
			}
			p, _ := rs[0].Props()
			if !p.HasSize || p.Size != 7 {
				t.Errorf("Size = %d (has %t), want 7", p.Size, p.HasSize)
			}
		})
	}

	t.Run("wrong namespace is ignored", func(t *testing.T) {
		t.Parallel()
		const doc = `<D:multistatus xmlns:D="DAV:" xmlns:X="urn:x"><D:response><D:href>/a</D:href><D:propstat><D:prop>
			<X:getcontentlength>5</X:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`
		rs, err := decodeAll(NewDecoder(strings.NewReader(doc), Config{}))
		if err != nil {
			t.Fatal(err)
		}
		if p, _ := rs[0].Props(); p.HasSize {
			t.Errorf("foreign getcontentlength was read as size %d", p.Size)
		}
	})
}

func TestDecodeValues(t *testing.T) {
	t.Parallel()
	wrap := func(prop string) string {
		return `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/a</D:href><D:propstat><D:prop>` + prop +
			`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`
	}
	tests := []struct {
		name    string
		prop    string
		wantErr bool
		check   func(Props) bool
	}{
		{name: "negative length", prop: `<D:getcontentlength>-1</D:getcontentlength>`, wantErr: true,
			check: func(p Props) bool { return !p.HasSize }},
		{name: "text length", prop: `<D:getcontentlength>big</D:getcontentlength>`, wantErr: true,
			check: func(p Props) bool { return !p.HasSize }},
		{name: "overflow length", prop: `<D:getcontentlength>9223372036854775808</D:getcontentlength>`, wantErr: true,
			check: func(p Props) bool { return !p.HasSize }},
		{name: "max length", prop: `<D:getcontentlength>9223372036854775807</D:getcontentlength>`,
			check: func(p Props) bool { return p.Size == 1<<63-1 }},
		{name: "empty length", prop: `<D:getcontentlength> </D:getcontentlength>`,
			check: func(p Props) bool { return !p.HasSize }},
		{name: "bad date", prop: `<D:getlastmodified>yesterday</D:getlastmodified>`,
			check: func(p Props) bool { return p.ModTime.IsZero() && !p.HasModTime }},
		{name: "rfc850 date", prop: `<D:getlastmodified>Sunday, 06-Nov-94 08:49:37 GMT</D:getlastmodified>`,
			check: func(p Props) bool { return p.ModTime.Year() == 1994 && p.ModTime.Hour() == 8 }},
		{name: "asctime date", prop: `<D:getlastmodified>Sun Nov  6 08:49:37 1994</D:getlastmodified>`,
			check: func(p Props) bool { return p.ModTime.Year() == 1994 && p.ModTime.Day() == 6 }},
		{name: "numeric zone date", prop: `<D:getlastmodified>Sun, 06 Nov 1994 10:49:37 +0200</D:getlastmodified>`,
			check: func(p Props) bool { return p.ModTime.Hour() == 8 && p.ModTime.Location().String() == "UTC" }},
		{name: "empty etag", prop: `<D:getetag/>`,
			check: func(p Props) bool { return !p.HasETag }},
		{name: "unquoted etag kept", prop: `<D:getetag>abc</D:getetag>`,
			check: func(p Props) bool { return p.ETag == "abc" }},
		{name: "display name keeps spaces", prop: `<D:displayname> a b </D:displayname>`,
			check: func(p Props) bool { return p.DisplayName == " a b " }},
		{name: "nested unknown skipped", prop: `<X:foo xmlns:X="urn:x"><X:bar><D:getcontentlength>3</D:getcontentlength></X:bar></X:foo>`,
			check: func(p Props) bool { return !p.HasSize }},
		{name: "resourcetype other child", prop: `<D:resourcetype><X:calendar xmlns:X="urn:x"/></D:resourcetype>`,
			check: func(p Props) bool { return p.HasResourceType && !p.IsCollection }},
		{name: "sync token prop", prop: `<D:sync-token> tok-1 </D:sync-token>`,
			check: func(p Props) bool { return p.SyncToken == "tok-1" }},
		{name: "comments and PIs ignored", prop: `<!-- c --><?pi x?><D:getcontentlength>4<!-- c -->2</D:getcontentlength>`,
			check: func(p Props) bool { return p.Size == 42 }},
		{name: "entity", prop: `<D:displayname>a&amp;b&#x41;</D:displayname>`,
			check: func(p Props) bool { return p.DisplayName == "a&bA" }},
	}
	for _, tc := range tests {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			rs, err := decodeAll(NewDecoder(strings.NewReader(wrap(tc.prop)), Config{}))
			if err != nil || len(rs) != 1 {
				t.Fatalf("decode = %v, %v", rs, err)
			}
			p, perr := rs[0].Props()
			if (perr != nil) != tc.wantErr {
				t.Errorf("Props() error = %v, want error %t", perr, tc.wantErr)
			}
			if perr != nil && !errors.Is(perr, ErrBadValue) {
				t.Errorf("Props() error = %v, want ErrBadValue", perr)
			}
			if !tc.check(p) {
				t.Errorf("Props() = %+v", p)
			}
		})
	}
}

func TestDecodeLimits(t *testing.T) {
	t.Parallel()
	const head = `<D:multistatus xmlns:D="DAV:">`
	resp := `<D:response><D:href>/a</D:href><D:status>HTTP/1.1 200 OK</D:status></D:response>`
	nested := func(n int) string {
		return head + `<D:response><D:href>/a</D:href><D:propstat><D:prop>` +
			strings.Repeat("<X:a xmlns:X='u'>", n) + strings.Repeat("</X:a>", n) +
			`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`
	}
	tests := []struct {
		name string
		doc  string
		cfg  Config
		want error
	}{
		{name: "bytes", doc: head + strings.Repeat(resp, 50) + `</D:multistatus>`, cfg: Config{MaxBytes: 500}, want: ErrTooLarge},
		{name: "responses", doc: head + strings.Repeat(resp, 5) + `</D:multistatus>`, cfg: Config{MaxResponses: 4}, want: ErrTooManyResponses},
		{name: "depth", doc: nested(40), cfg: Config{MaxDepth: 10}, want: ErrTooDeep},
		{name: "default depth", doc: nested(40), want: ErrTooDeep},
		{name: "field", doc: head + `<D:response><D:href>/` + strings.Repeat("a", 100) + `</D:href></D:response></D:multistatus>`,
			cfg: Config{MaxField: 50}, want: ErrFieldTooLong},
		{name: "field split by comments", doc: head + `<D:response><D:href>` + strings.Repeat("a<!--x-->", 100) + `</D:href></D:response></D:multistatus>`,
			cfg: Config{MaxField: 50}, want: ErrFieldTooLong},
		{name: "doctype", doc: `<!DOCTYPE x [<!ENTITY e "boom">]>` + head + resp + `</D:multistatus>`, want: ErrMalformed},
		{name: "unknown entity", doc: head + `<D:response><D:href>&e;</D:href></D:response></D:multistatus>`, want: ErrMalformed},
		{name: "truncated", doc: head + resp + `<D:response><D:hr`, want: ErrMalformed},
		{name: "truncated after responses", doc: head + resp, want: ErrMalformed},
		{name: "empty", doc: ``, want: ErrMalformed},
		{name: "text before root", doc: `junk` + head + `</D:multistatus>`, want: ErrMalformed},
		{name: "not multistatus", doc: `<html><body/></html>`, want: ErrNotMultistatus},
		{name: "no href", doc: head + `<D:response><D:status>HTTP/1.1 200 OK</D:status></D:response></D:multistatus>`, want: ErrMalformed},
		{name: "bad status", doc: head + `<D:response><D:href>/a</D:href><D:status>OK</D:status></D:response></D:multistatus>`, want: ErrMalformed},
		{name: "mismatched tags", doc: head + `<D:response></D:href></D:multistatus>`, want: ErrMalformed},
		{name: "bad encoding", doc: `<?xml version="1.0" encoding="x-unknown"?>` + head + `</D:multistatus>`, want: ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			d := NewDecoder(strings.NewReader(tc.doc), tc.cfg)
			_, err := decodeAll(d)
			if !errors.Is(err, tc.want) {
				t.Errorf("decode error = %v, want %v", err, tc.want)
			}
			if _, err2 := d.Next(); err2 == nil || errors.Is(err2, io.EOF) {
				t.Errorf("Next() after failure = %v, want the sticky error", err2)
			}
		})
	}
}

func TestDecodeReaderError(t *testing.T) {
	t.Parallel()
	boom := errors.New("connection reset")
	doc := `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/a</D:href>`
	r := io.MultiReader(strings.NewReader(doc), iotest.ErrReader(boom))
	_, err := decodeAll(NewDecoder(r, Config{}))
	if !errors.Is(err, boom) {
		t.Errorf("decode error = %v, want it to wrap the reader error", err)
	}
}

func TestDecodeStreamsFirstResponse(t *testing.T) {
	t.Parallel()
	// The first response must be available before the rest of the body is
	// read: the reader fails after the first response.
	doc := `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/a</D:href><D:status>HTTP/1.1 200 OK</D:status></D:response>`
	r := io.MultiReader(strings.NewReader(doc), iotest.ErrReader(io.ErrClosedPipe))
	d := NewDecoder(r, Config{})
	first, err := d.Next()
	if err != nil || first.Href != "/a" {
		t.Fatalf("first Next() = %v, %v", first, err)
	}
	if _, err := d.Next(); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("second Next() error = %v, want io.ErrClosedPipe", err)
	}
}

func TestReadError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		doc  string
		want []PropName
		err  error
	}{
		{name: "finite depth", doc: `<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>`, want: []PropName{ErrCondFiniteDepth}},
		{name: "sync token", doc: `<?xml version="1.0"?><error xmlns="DAV:"><valid-sync-token/></error>`, want: []PropName{ErrCondValidSyncToken}},
		{name: "two", doc: `<D:error xmlns:D="DAV:"><D:a/><X:b xmlns:X="u"><c/></X:b></D:error>`,
			want: []PropName{{NSDAV, "a"}, {"u", "b"}}},
		{name: "wrong root", doc: `<D:multistatus xmlns:D="DAV:"/>`, err: ErrMalformed},
		{name: "garbage", doc: `<<`, err: ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			got, err := ReadError(strings.NewReader(tc.doc), Config{})
			if !errors.Is(err, tc.err) {
				t.Fatalf("ReadError error = %v, want %v", err, tc.err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("ReadError = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLimitReader(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		n       int64
		in      string
		wantErr bool
	}{
		{n: 5, in: "12345"},
		{n: 5, in: "123456", wantErr: true},
		{n: 0, in: "", wantErr: false},
		{n: 0, in: "x", wantErr: true},
	} {
		got, err := io.ReadAll(&limitReader{r: strings.NewReader(tc.in), left: tc.n})
		if (err != nil) != tc.wantErr {
			t.Errorf("ReadAll(limit %d, %q) error = %v, want error %t", tc.n, tc.in, err, tc.wantErr)
		}
		if int64(len(got)) > tc.n {
			t.Errorf("ReadAll(limit %d, %q) returned %d bytes", tc.n, tc.in, len(got))
		}
	}
}

func TestParseStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want int
		ok   bool
	}{
		{"HTTP/1.1 200 OK", 200, true},
		{" HTTP/1.0 404 Not Found ", 404, true},
		{"HTTP/1.1 507", 507, true},
		{"HTTP/1.1 20 OK", 0, false},
		{"HTTP/1.1 099 x", 0, false},
		{"HTTP/1.1 600 x", 0, false},
		{"HTTP/1.1 abc", 0, false},
		{"200 OK", 0, false},
		{"", 0, false},
	}
	for _, tc := range tests {
		got, err := ParseStatus(tc.in)
		if got != tc.want || (err == nil) != tc.ok {
			t.Errorf("ParseStatus(%q) = %d, %v; want %d, ok=%t", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestParseETag(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in     string
		opaque string
		weak   bool
		ok     bool
	}{
		{`"abc"`, "abc", false, true},
		{`W/"abc"`, "abc", true, true},
		{` "a" `, "a", false, true},
		{`""`, "", false, true},
		{`abc`, "", false, false},
		{`"abc`, "", false, false},
		{`W/abc`, "", false, false},
		{``, "", false, false},
		{`"`, "", false, false},
	}
	for _, tc := range tests {
		op, weak, ok := ParseETag(tc.in)
		if op != tc.opaque || weak != tc.weak || ok != tc.ok {
			t.Errorf("ParseETag(%q) = %q, %t, %t; want %q, %t, %t", tc.in, op, weak, ok, tc.opaque, tc.weak, tc.ok)
		}
	}
}

func TestParseDate(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"Sun, 06 Nov 1994 08:49:37 GMT",
		"Sun, 06 Nov 1994 08:49:37 UTC",
		"Sunday, 06-Nov-94 08:49:37 GMT",
		"Sun Nov  6 08:49:37 1994",
		"1994-11-06T08:49:37Z",
		"1994-11-06T09:49:37+01:00",
	} {
		got, err := ParseDate(in)
		if err != nil || got.Unix() != 784111777 {
			t.Errorf("ParseDate(%q) = %v, %v; want unix 784111777", in, got, err)
		}
	}
	for _, in := range []string{"", "tomorrow", "06 Nov 1994"} {
		if _, err := ParseDate(in); !errors.Is(err, ErrBadValue) {
			t.Errorf("ParseDate(%q) error = %v, want ErrBadValue", in, err)
		}
	}
}

func TestMergeProps(t *testing.T) {
	t.Parallel()
	const doc = `<D:multistatus xmlns:D="DAV:" xmlns:X="urn:x"><D:response><D:href>/a</D:href>
	<D:propstat><D:prop><D:getcontentlength>5</D:getcontentlength><D:creationdate>1997-12-01T17:42:21-08:00</D:creationdate>
	  <D:getcontenttype>a/b</D:getcontenttype><D:displayname>n</D:displayname></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
	<D:propstat><D:prop><D:getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</D:getlastmodified><D:getetag>"e"</D:getetag>
	  <D:resourcetype><D:collection/></D:resourcetype><X:x>v</X:x><D:sync-token>t</D:sync-token>
	  <D:supported-report-set><D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report></D:supported-report-set>
	  </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
	<D:propstat><D:prop><D:getcontentlength>-4</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
	<D:propstat><D:prop><D:getcontentlength>99</D:getcontentlength></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status><D:error><D:x/></D:error></D:propstat>
	<D:propstat><D:prop><D:getetag>"ignored"</D:getetag></D:prop></D:propstat>
	</D:response></D:multistatus>`
	rs, err := decodeAll(NewDecoder(strings.NewReader(doc), Config{Extra: []PropName{{"urn:x", "x"}}}))
	if err != nil {
		t.Fatal(err)
	}
	p, perr := rs[0].Props()
	if !errors.Is(perr, ErrBadValue) {
		t.Errorf("Props() error = %v, want ErrBadValue from the third propstat", perr)
	}
	if p.Size != 5 || p.ETag != `"e"` || !p.IsCollection || p.Extra[PropName{"urn:x", "x"}] != "v" ||
		p.ContentType != "a/b" || p.DisplayName != "n" || p.SyncToken != "t" || p.Created.IsZero() ||
		p.ModTime.IsZero() || !p.SupportsReport(ReportSyncCollection) {
		t.Errorf("merged Props = %+v", p)
	}
	if got := rs[0].Propstats[3].Conditions; len(got) != 1 {
		t.Errorf("propstat conditions = %v, want one", got)
	}
}

func TestPropName(t *testing.T) {
	t.Parallel()
	if got := PropETag.String(); got != "{DAV:}getetag" {
		t.Errorf("String() = %q", got)
	}
}

// endlessAttrs yields head, then the attribute text a="" forever, and counts
// the bytes it handed out.
type endlessAttrs struct {
	head string
	sent int64
}

func (e *endlessAttrs) Read(p []byte) (int, error) {
	const attr = `a="" `
	n := 0
	if e.sent < int64(len(e.head)) {
		n = copy(p, e.head[e.sent:])
	}
	for ; n < len(p); n++ {
		p[n] = attr[(e.sent+int64(n)-int64(len(e.head)))%int64(len(attr))]
	}
	e.sent += int64(n)
	return n, nil
}

// TestDecodeGiantStartTag is the M2 regression: one start tag with millions
// of attributes must fail after about MaxToken bytes, not after MaxBytes.
func TestDecodeGiantStartTag(t *testing.T) {
	t.Parallel()
	const maxTok = 64 << 10
	src := &endlessAttrs{head: `<D:multistatus xmlns:D="DAV:" `}
	d := NewDecoder(src, Config{MaxToken: maxTok})
	_, err := d.Next()
	if !errors.Is(err, ErrTokenTooLarge) || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTokenTooLarge (an ErrTooLarge)", err)
	}
	if src.sent > 4*maxTok {
		t.Errorf("read %d bytes before failing, want about %d", src.sent, maxTok)
	}
}

func TestDecodeTokenLimitDoesNotHitNormalDocs(t *testing.T) {
	t.Parallel()
	body := readFixture(t, "apache.xml")
	if _, err := decodeAll(NewDecoder(bytes.NewReader(body), Config{MaxToken: 4096})); err != nil {
		t.Fatalf("fixture with MaxToken 4096: %v", err)
	}
}
