package index_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beatglow/fs/http/internal/index"
)

func fixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func utc(y int, m time.Month, d, h, mi, s int) time.Time {
	return time.Date(y, m, d, h, mi, s, 0, time.UTC)
}

func TestParseJSON(t *testing.T) {
	t.Parallel()
	want := []index.Entry{
		{Name: "docs", Dir: true, ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true},
		{Name: "a b.txt", Size: 12, SizeExact: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
		{Name: "100%.txt", SizeExact: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
		{Name: "pipe", Other: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
	}
	got, err := index.ParseJSON(strings.NewReader(fixture(t, "nginx.json")), index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	equalEntries(t, got, want)
}

func TestParseJSON_Variants(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want []index.Entry
	}{
		{"empty", fixture(t, "empty.json"), nil},
		{"trailing slash and dir type", `[{"name":"d/","size":5},{"name":"e","type":"dir"}]`,
			[]index.Entry{{Name: "d", Dir: true}, {Name: "e", Dir: true}}},
		{"epoch and rfc3339", `[{"name":"a","mtime":1704276000,"size":1},{"name":"b","mtime":"2024-01-03T10:00:00Z"}]`,
			[]index.Entry{
				{Name: "a", Size: 1, SizeExact: true, ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true},
				{Name: "b", ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true},
			}},
		{"unknown and nested keys ignored", `[{"name":"a","extra":{"x":[1,{"y":2}]},"size":3.5}]`,
			[]index.Entry{{Name: "a"}}},
		{"unsafe names dropped", `[{"name":""},{"name":"."},{"name":"a\u0000b"},{"name":"ok"}]`,
			[]index.Entry{{Name: "ok"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := index.ParseJSON(strings.NewReader(tc.in), index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			equalEntries(t, got, tc.want)
		})
	}
}

func TestParseJSON_Errors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		lim  index.Limits
		want error
	}{
		{"not an array", `{"name":"a"}`, index.Limits{}, index.ErrMalformed},
		{"truncated", `[{"name":"a"},{"name":`, index.Limits{}, index.ErrMalformed},
		{"empty input", ``, index.Limits{}, index.ErrMalformed},
		{"too deep", `[{"a":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}]`, index.Limits{}, index.ErrMalformed},
		{"too many entries", `[{"name":"a"},{"name":"b"},{"name":"c"}]`, index.Limits{MaxEntries: 2}, index.ErrTooManyEntries},
		{"too large", `[` + strings.Repeat(`{"name":"a"},`, 100) + `{"name":"b"}]`, index.Limits{MaxBytes: 64}, index.ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := index.ParseJSON(strings.NewReader(tc.in), tc.lim)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseXML(t *testing.T) {
	t.Parallel()
	want := []index.Entry{
		{Name: "docs", Dir: true, ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true},
		{Name: "a b.txt", Size: 12, SizeExact: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
		{Name: "<tag>&.txt", SizeExact: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
		{Name: "pipe", Other: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
	}
	got, err := index.ParseXML(strings.NewReader(fixture(t, "nginx.xml")), index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	equalEntries(t, got, want)
}

func TestParseXML_Errors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		lim  index.Limits
		want error
	}{
		{"no root", ``, index.Limits{}, index.ErrMalformed},
		{"unclosed", `<list><file>a`, index.Limits{}, index.ErrMalformed},
		{"too deep", `<a><b><c><d><e></e></d></c></b></a>`, index.Limits{}, index.ErrMalformed},
		{"too many", `<list><file>a</file><file>b</file></list>`, index.Limits{MaxEntries: 1}, index.ErrTooManyEntries},
		{"too large", `<list>` + strings.Repeat(`<file>a</file>`, 50) + `</list>`, index.Limits{MaxBytes: 40}, index.ErrTooLarge},
		{"huge name", `<list><file>` + strings.Repeat("a", 5000) + `</file></list>`, index.Limits{MaxNameLen: 10}, index.ErrMalformed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := index.ParseXML(strings.NewReader(tc.in), tc.lim)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseHTML(t *testing.T) {
	t.Parallel()
	at := func(h, m int) time.Time { return utc(2024, 1, 3, h, m, 0) }
	tests := []struct {
		file   string
		flavor index.Flavor
		want   []index.Entry
	}{
		{"nginx.html", index.FlavorNginx, []index.Entry{
			{Name: "docs", Dir: true, ModTime: at(10, 0), ModTimeKnown: true},
			{Name: "a b.txt", Size: 12, SizeExact: true, ModTime: at(10, 1), ModTimeKnown: true},
			{Name: "résumé.pdf", Size: 1234567, SizeExact: true, ModTime: at(10, 1), ModTimeKnown: true},
			{Name: "a&b#c.txt", SizeExact: true, ModTime: at(10, 1), ModTimeKnown: true},
		}},
		{"nginx_rounded.html", index.FlavorNginx, []index.Entry{
			{Name: "docs", Dir: true, ModTime: at(10, 0), ModTimeKnown: true},
			{Name: "big.iso", Size: 1288490188, ModTime: at(10, 1), ModTimeKnown: true},
			{Name: "small.txt", Size: 3072, ModTime: at(10, 1), ModTimeKnown: true},
		}},
		{"nginx_empty.html", index.FlavorNginx, nil},
		{"apache_table.html", index.FlavorApache, []index.Entry{
			{Name: "docs", Dir: true, ModTime: at(10, 0), ModTimeKnown: true},
			{Name: "a b.txt", Size: 12, SizeExact: true, ModTime: at(10, 1), ModTimeKnown: true},
			{Name: "big.iso", Size: 1288490188, ModTime: at(10, 1), ModTimeKnown: true},
		}},
		{"apache_pre.html", index.FlavorApache, []index.Entry{
			{Name: "docs", Dir: true, ModTime: at(10, 0), ModTimeKnown: true},
			{Name: "a b.txt", Size: 12, SizeExact: true, ModTime: at(10, 1), ModTimeKnown: true},
			{Name: "big.iso", Size: 1288490188, ModTime: at(10, 1), ModTimeKnown: true},
		}},
		{"lighttpd.html", index.FlavorLighttpd, []index.Entry{
			{Name: "docs", Dir: true, ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true},
			{Name: "a b.txt", Size: 12, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
			{Name: "big.iso", Size: 1288490188, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
		}},
		{"generic.html", index.FlavorGeneric, []index.Entry{
			{Name: "docs", Dir: true},
			{Name: "a b.txt"},
			{Name: "abs.txt"},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			dir := "/pub/"
			got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, tc.file)), dir, nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor != tc.flavor {
				t.Errorf("flavor = %v, want %v", flavor, tc.flavor)
			}
			equalEntries(t, got, tc.want)
		})
	}
}

func TestParseHTML_TimeZone(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	got, _, err := index.ParseHTML(strings.NewReader(fixture(t, "nginx.html")), "/pub/", loc, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if want := utc(2024, 1, 3, 9, 0, 0); !got[0].ModTime.Equal(want) {
		t.Errorf("ModTime = %v, want %v", got[0].ModTime, want)
	}
}

func TestParseHTML_NotListing(t *testing.T) {
	t.Parallel()
	for _, in := range []string{fixture(t, "spa.html"), "", "plain text"} {
		_, _, err := index.ParseHTML(strings.NewReader(in), "/pub/", nil, index.Limits{})
		if !errors.Is(err, index.ErrNotListing) {
			t.Errorf("ParseHTML(%.20q) err = %v, want ErrNotListing", in, err)
		}
	}
}

func TestParseHTML_Limits(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("<html><body><pre>")
	for i := range 1000 {
		b.WriteString(`<a href="f` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + `-` + time.Duration(i).String() + `">n</a>` + "\n")
	}
	b.WriteString("</pre></body></html>")
	page := b.String()
	if _, _, err := index.ParseHTML(strings.NewReader(page), "/", nil, index.Limits{MaxEntries: 10}); !errors.Is(err, index.ErrTooManyEntries) {
		t.Errorf("entries: err = %v", err)
	}
	if _, _, err := index.ParseHTML(strings.NewReader(page), "/", nil, index.Limits{MaxBytes: 1000}); !errors.Is(err, index.ErrTooLarge) {
		t.Errorf("bytes: err = %v", err)
	}
	huge := "<a href=\"" + strings.Repeat("a", 2<<20) + "\">x</a>"
	if _, _, err := index.ParseHTML(strings.NewReader(huge), "/", nil, index.Limits{}); !errors.Is(err, index.ErrMalformed) {
		t.Errorf("token: err = %v", err)
	}
}

func TestCleanHref(t *testing.T) {
	t.Parallel()
	tests := []struct {
		href, dir string
		name      string
		isDir, ok bool
	}{
		{"a.txt", "/", "a.txt", false, true},
		{"./a.txt", "/", "a.txt", false, true},
		{"sub/", "/", "sub", true, true},
		{"a%20b", "/", "a b", false, true},
		{"%2e%2e/", "/", "", false, false},
		{"..", "/", "", false, false},
		{"../", "/", "", false, false},
		{"./", "/", "", false, false},
		{"a%2Fb", "/", "", false, false},
		{"a%00b", "/", "", false, false},
		{"a/b", "/", "", false, false},
		{"?C=N;O=D", "/", "", false, false},
		{"a?x=1", "/", "", false, false},
		{"a#frag", "/", "", false, false},
		{"https://h/a", "/", "", false, false},
		{"//h/a", "/", "", false, false},
		{"mailto:x@y", "/", "", false, false},
		{"a:b", "/", "a:b", false, true},
		{"/pub/a.txt", "/pub/", "a.txt", false, true},
		{"/pub/d/", "/pub/", "d", true, true},
		{"/pub/", "/pub/", "", false, false},
		{"/", "/pub/", "", false, false},
		{"/other/a", "/pub/", "", false, false},
		{"/a.txt", "/", "a.txt", false, true},
		{"/pub%2Fx/a", "/pub/", "", false, false},
		{"%zz", "/", "", false, false},
		{"", "/", "", false, false},
	}
	for _, tc := range tests {
		name, dir, ok := index.CleanHref(tc.href, tc.dir)
		if name != tc.name || dir != tc.isDir || ok != tc.ok {
			t.Errorf("CleanHref(%q, %q) = %q, %v, %v; want %q, %v, %v", tc.href, tc.dir, name, dir, ok, tc.name, tc.isDir, tc.ok)
		}
	}
}

func TestDetect(t *testing.T) {
	t.Parallel()
	tests := []struct {
		ct, body string
		want     index.Kind
	}{
		{"application/json", "", index.KindJSON},
		{"application/json; charset=utf-8", "", index.KindJSON},
		{"text/xml", "", index.KindXML},
		{"application/xml", "", index.KindXML},
		{"text/html; charset=utf-8", "", index.KindHTML},
		{"application/xhtml+xml", "", index.KindHTML},
		{"text/plain", "[ {", index.KindJSON},
		{"text/plain", "\xef\xbb\xbf\n <?xml version", index.KindXML},
		{"", "<html>", index.KindHTML},
		{"application/octet-stream", "hello", index.KindUnknown},
	}
	for _, tc := range tests {
		if got := index.Detect(tc.ct, []byte(tc.body)); got != tc.want {
			t.Errorf("Detect(%q, %q) = %v, want %v", tc.ct, tc.body, got, tc.want)
		}
	}
}

func equalEntries(t *testing.T, got, want []index.Entry) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d entries %+v, want %d %+v", len(got), got, len(want), want)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.Name != w.Name || g.Dir != w.Dir || g.Other != w.Other || g.Size != w.Size ||
			g.SizeExact != w.SizeExact || g.ModTimeKnown != w.ModTimeKnown || !g.ModTime.Equal(w.ModTime) {
			t.Errorf("entry %d = %+v, want %+v", i, g, w)
		}
	}
}

// The real_* fixtures are the output of nginx 1.27.0 and Apache 2.4.61 from
// the integration containers (test/integration), captured on 2026-12-08.
func TestRealServerFixtures(t *testing.T) {
	t.Parallel()
	const stamp = "2026-12-08T20:39:39Z"
	mt, _ := time.Parse(time.RFC3339, stamp)
	file := func(n string, size int64) index.Entry {
		return index.Entry{Name: n, Size: size, SizeExact: true, ModTime: mt, ModTimeKnown: true}
	}
	dir := func(n string) index.Entry { return index.Entry{Name: n, Dir: true, ModTime: mt, ModTimeKnown: true} }
	other := index.Entry{Name: "escape", Other: true, ModTime: mt, ModTimeKnown: true}
	structured := []index.Entry{
		dir("dir"), dir("empty"), dir("many"), file("big.bin", 5242880), file("big.bin.sha256", 65),
		other, file("hello.txt", 13), file("link", 13), file("ünïcödé.txt", 8),
	}
	t.Run("nginx json", func(t *testing.T) {
		t.Parallel()
		got, err := index.ParseJSON(strings.NewReader(fixture(t, "real_nginx.json")), index.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		equalEntries(t, got, structured)
	})
	t.Run("nginx xml", func(t *testing.T) {
		t.Parallel()
		got, err := index.ParseXML(strings.NewReader(fixture(t, "real_nginx.xml")), index.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		equalEntries(t, got, structured)
	})
	t.Run("nginx html", func(t *testing.T) {
		t.Parallel()
		got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, "real_nginx.html")), "/html/", nil, index.Limits{})
		if err != nil || flavor != index.FlavorNginx {
			t.Fatalf("flavor %v, err %v", flavor, err)
		}
		// Minute precision, and "other" shows as a file.
		m := mt.Truncate(time.Minute)
		f := func(n string, s int64) index.Entry {
			return index.Entry{Name: n, Size: s, SizeExact: true, ModTime: m, ModTimeKnown: true}
		}
		d := func(n string) index.Entry { return index.Entry{Name: n, Dir: true, ModTime: m, ModTimeKnown: true} }
		equalEntries(t, got, []index.Entry{d("dir"), d("empty"), d("many"), f("big.bin", 5242880), f("big.bin.sha256", 65),
			f("escape", 9), f("hello.txt", 13), f("link", 13), f("ünïcödé.txt", 8)})
	})
	t.Run("apache", func(t *testing.T) {
		t.Parallel()
		got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, "real_apache.html")), "/index/", nil, index.Limits{})
		if err != nil || flavor != index.FlavorApache {
			t.Fatalf("flavor %v, err %v", flavor, err)
		}
		m := mt.Truncate(time.Minute)
		f := func(n string, s int64, exact bool) index.Entry {
			return index.Entry{Name: n, Size: s, SizeExact: exact, ModTime: m, ModTimeKnown: true}
		}
		d := func(n string) index.Entry { return index.Entry{Name: n, Dir: true, ModTime: m, ModTimeKnown: true} }
		equalEntries(t, got, []index.Entry{f("big.bin", 5<<20, false), f("big.bin.sha256", 65, true), d("dir"), d("empty"),
			f("hello.txt", 13, true), f("link", 13, true), d("many"), f("ünïcödé.txt", 8, true)})
	})
}

// attrFlood yields head, then a=\"\" attributes forever, counting the bytes.
type attrFlood struct {
	head string
	sent int64
}

func (f *attrFlood) Read(p []byte) (int, error) {
	const attr = `a="" `
	n := 0
	if f.sent < int64(len(f.head)) {
		n = copy(p, f.head[f.sent:])
	}
	for ; n < len(p); n++ {
		p[n] = attr[(f.sent+int64(n)-int64(len(f.head)))%int64(len(attr))]
	}
	f.sent += int64(n)
	return n, nil
}

// TestParseXML_GiantStartTag is the M2 regression: one start tag with
// millions of attributes fails after about MaxTokenBytes, not MaxBytes.
func TestParseXML_GiantStartTag(t *testing.T) {
	t.Parallel()
	const maxTok = 64 << 10
	src := &attrFlood{head: "<list "}
	_, err := index.ParseXML(src, index.Limits{MaxTokenBytes: maxTok})
	if !errors.Is(err, index.ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if src.sent > 4*maxTok {
		t.Errorf("read %d bytes before failing, want about %d", src.sent, maxTok)
	}
}

// linkFlood yields an HTML listing head and then the same link forever,
// counting the bytes it handed out.
type linkFlood struct {
	sent int64
}

func (f *linkFlood) Read(p []byte) (int, error) {
	const head = "<html><body><pre>"
	const link = "<a href=\"x\">x</a> 01-Jan-2024 10:00 5\n"
	n := 0
	for n < len(p) {
		off := f.sent + int64(n)
		if off < int64(len(head)) {
			n += copy(p[n:], head[off:])
			continue
		}
		n += copy(p[n:], link[(off-int64(len(head)))%int64(len(link)):])
	}
	f.sent += int64(n)
	return n, nil
}

// TestParseHTML_DuplicateLinkFlood is the M3 regression: a page made of one
// link repeated must stop at a bounded number of records, not collect every
// link until the byte limit.
func TestParseHTML_DuplicateLinkFlood(t *testing.T) {
	t.Parallel()
	const maxEntries = 1000
	src := &linkFlood{}
	_, _, err := index.ParseHTML(src, "/", time.UTC, index.Limits{MaxEntries: maxEntries, MaxBytes: 1 << 30})
	if !errors.Is(err, index.ErrTooManyEntries) {
		t.Fatalf("err = %v, want ErrTooManyEntries", err)
	}
	if limit := int64(4 * maxEntries * 64); src.sent > limit {
		t.Errorf("read %d bytes before failing, want at most %d", src.sent, limit)
	}
}
