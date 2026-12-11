package index_test

import (
	"strings"
	"testing"

	"github.com/BeatGlow/fs/http/internal/index"
)

// Servers let an admin add a header or readme around the listing (Apache
// HeaderName and ReadmeName, lighttpd show-header and show-readme, nginx
// add_before_body and add_after_body, IIS and Caddy templates). Its HTML is
// arbitrary and may hold a <pre> or <table> of links into the same
// directory, more of them than the listing has. The listing must still be the
// part that is read.
func TestParseHTML_HeaderAndReadme(t *testing.T) {
	t.Parallel()
	// Links with no date or size, more than any fixture lists, so neither
	// "first region" nor "most links" alone would pick the listing.
	var many strings.Builder
	for i := range 40 {
		many.WriteString(`<a href="note` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `.txt">note</a>` + "\n")
	}
	extras := []struct {
		name, header, readme string
	}{
		{
			name:   "table of links",
			header: `<table><tr><td><a href="cover.jpg">Cover</a></td><td><a href="notes.txt">Notes</a></td></tr></table>`,
			readme: `<table><tr><td><a href="readme.txt">Read me</a></td></tr></table>`,
		},
		{
			name:   "pre of many links",
			header: "<pre>" + many.String() + "</pre>",
			readme: "<pre>See <a href=\"notes.txt\">notes.txt</a>\n</pre>",
		},
		{
			name:   "nested table of many links",
			header: "<div><table><tr><td><table><tr><td>" + many.String() + "</td></tr></table></td></tr></table></div>",
			readme: `<p>Mirror of <a href="https://example.org/">example.org</a>, <a href="/about.html">about</a>, <a href="terms.html">terms</a></p>`,
		},
	}
	pages := []struct {
		file, dir string
	}{
		{"nginx.html", "/pub/"},
		{"nginx_rounded.html", "/pub/"},
		{"real_nginx.html", "/html/"},
		{"apache_table.html", "/pub/"},
		{"apache_pre.html", "/pub/"},
		{"real_apache.html", "/index/"},
		{"lighttpd.html", "/pub/"},
		{"real_lighttpd_1.4.55.html", "/pub/"},
		{"real_lighttpd_1.4.74.html", "/pub/"},
		{"real_lighttpd_1.4.85.html", "/pub/"},
		{"real_lighttpd_readme_1.4.85.html", "/pub/"},
		{"real_lighttpd_rawreadme_1.4.69.html", "/pub/"},
		{"iis.html", "/folder/"},
		{"iis_long.html", "/folder/"},
		{"real_iis.html", "/"},
		{"real_litespeed.html", "/pub/"},
		{"real_litespeed_odd.html", "/odd/"},
		{"real_litespeed_1.8.html", "/odd/"},
		{"real_iis_files.html", "/ftp/"},
		{"real_caddy.html", "/"},
	}
	for _, pg := range pages {
		page := fixture(t, pg.file)
		want, wantFlavor, err := index.ParseHTML(strings.NewReader(page), pg.dir, nil, index.Limits{})
		if err != nil {
			t.Fatalf("%s without extras: %v", pg.file, err)
		}
		for _, ex := range extras {
			t.Run(pg.file+"/"+ex.name, func(t *testing.T) {
				t.Parallel()
				in := wrapBody(page, ex.header, ex.readme)
				got, flavor, err := index.ParseHTML(strings.NewReader(in), pg.dir, nil, index.Limits{})
				if err != nil {
					t.Fatal(err)
				}
				if flavor != wantFlavor {
					t.Errorf("flavor = %v, want %v", flavor, wantFlavor)
				}
				equalEntries(t, got, want)
			})
		}
	}
}

// wrapBody puts header at the start of page's body and readme at its end.
func wrapBody(page, header, readme string) string {
	lower := strings.ToLower(page)
	if i := strings.Index(lower, "<body"); i >= 0 {
		j := strings.IndexByte(page[i:], '>')
		at := i + j + 1
		page = page[:at] + header + page[at:]
	} else {
		page = header + page
	}
	lower = strings.ToLower(page)
	if i := strings.LastIndex(lower, "</body>"); i >= 0 {
		return page[:i] + readme + page[i:]
	}
	return page + readme
}

// Without any marker or metadata, as on a page of bare links, the region with
// the most links is the listing, and an earlier one wins a tie.
func TestParseHTML_RegionChoice(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		page string
		want []string
	}{
		{
			name: "most links",
			page: `<pre><a href="a">a</a></pre><ul></ul><pre><a href="b">b</a> <a href="c">c</a></pre>`,
			want: []string{"b", "c"},
		},
		{
			name: "tie goes to the first",
			page: `<pre><a href="a">a</a></pre><pre><a href="b">b</a></pre>`,
			want: []string{"a"},
		},
		{
			name: "dates beat count",
			page: "<pre><a href=\"a\">a</a> <a href=\"b\">b</a> <a href=\"c\">c</a></pre><pre><a href=\"d\">d</a> 03-Jan-2024 10:01 13\n</pre>",
			want: []string{"d"},
		},
		{
			name: "marker beats dates",
			page: "<pre><a href=\"d\">d</a> 03-Jan-2024 10:01 13\n<a href=\"e\">e</a> 03-Jan-2024 10:01 13\n</pre>" +
				`<table id="indexlist"><tr><td><a href="f">f</a></td></tr></table>`,
			want: []string{"f"},
		},
		{
			name: "links outside every region",
			page: `<p><a href="a">a</a> <a href="b">b</a></p>`,
			want: []string{"a", "b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _, err := index.ParseHTML(strings.NewReader(tt.page), "/", nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range got {
				names = append(names, e.Name)
			}
			if strings.Join(names, ",") != strings.Join(tt.want, ",") {
				t.Errorf("names = %v, want %v", names, tt.want)
			}
		})
	}
}

// Custom templates (Caddy's browse template, nginx fancyindex themes) and
// Apache without FancyIndexing list files in a <ul> or <ol>, which competes
// with a header's blocks like a <pre> or <table> does.
func TestParseHTML_ListTemplates(t *testing.T) {
	t.Parallel()
	const header = `<table><tr><td><a href="cover.jpg">Cover</a></td><td><a href="notes.txt">Notes</a></td></tr></table>`
	tests := []struct {
		name string
		page string
		want []string
	}{
		{
			name: "caddy template with a header table",
			page: `<html><head><title>My Music</title></head><body>` + header +
				`<ul><li><a href="./sub/">sub/</a></li><li><a href="./a.flac">a.flac</a></li><li><a href="./b.flac">b.flac</a></li></ul></body></html>`,
			want: []string{"sub", "a.flac", "b.flac"},
		},
		{
			name: "ordered list",
			page: header + `<ol><li><a href="a.flac">a.flac</a></li><li><a href="b.flac">b.flac</a></li><li><a href="c.flac">c.flac</a></li></ol>`,
			want: []string{"a.flac", "b.flac", "c.flac"},
		},
		{
			name: "nav menu of other pages",
			page: `<ul class="nav"><li><a href="/">Home</a></li><li><a href="#top">Top</a></li><li><a href="https://example.org/">Blog</a></li><li><a href="mailto:admin@example.org">Mail</a></li></ul>` +
				`<ul><li><a href="a.flac">a.flac</a></li></ul>`,
			want: []string{"a.flac"},
		},
		{
			name: "nested lists are one block",
			page: header + `<ul><li><a href="a/">a/</a><ul><li><a href="b.flac">b.flac</a></li></ul></li><li><a href="c.flac">c.flac</a></li></ul>`,
			want: []string{"a", "b.flac", "c.flac"},
		},
		{
			name: "a header list as long as the listing comes first",
			page: `<ul><li><a href="cover.jpg">Cover</a></li></ul><ul><li><a href="a.flac">a.flac</a></li></ul>`,
			want: []string{"cover.jpg"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _, err := index.ParseHTML(strings.NewReader(tt.page), "/", nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range got {
				names = append(names, e.Name)
			}
			if strings.Join(names, ",") != strings.Join(tt.want, ",") {
				t.Errorf("names = %v, want %v", names, tt.want)
			}
		})
	}
}

// Python's http.server lists in a <ul>; a header table with fewer links must
// not replace it.
func TestParseHTML_PythonWithHeader(t *testing.T) {
	t.Parallel()
	page := fixture(t, "python.html")
	want, wantFlavor, err := index.ParseHTML(strings.NewReader(page), "/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	in := wrapBody(page, `<table><tr><td><a href="cover.jpg">Cover</a></td><td><a href="notes.txt">Notes</a></td></tr></table>`, "")
	got, flavor, err := index.ParseHTML(strings.NewReader(in), "/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if flavor != wantFlavor {
		t.Errorf("flavor = %v, want %v", flavor, wantFlavor)
	}
	equalEntries(t, got, want)
}
