package index_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/http/internal/index"
)

var fuzzLimits = index.Limits{MaxBytes: 1 << 20, MaxEntries: 1000, MaxNameLen: 256}

func checkEntries(t *testing.T, es []index.Entry) {
	t.Helper()
	seen := map[string]bool{}
	for _, e := range es {
		if e.Name == "" || e.Name == "." || e.Name == ".." || strings.ContainsAny(e.Name, "/\x00") {
			t.Fatalf("unsafe name %q", e.Name)
		}
		if seen[e.Name] {
			t.Fatalf("duplicate %q", e.Name)
		}
		seen[e.Name] = true
		if e.Size < 0 {
			t.Fatalf("negative size for %q", e.Name)
		}
	}
	if len(es) > fuzzLimits.MaxEntries {
		t.Fatalf("%d entries exceed the limit", len(es))
	}
}

func FuzzParseJSON(f *testing.F) {
	for _, s := range []string{fixture(f, "nginx.json"), fixture(f, "empty.json"), `[{"name":"a","size":1e400}]`, `[{`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		es, err := index.ParseJSON(strings.NewReader(in), fuzzLimits)
		if err == nil {
			checkEntries(t, es)
		}
	})
}

func FuzzParseXML(f *testing.F) {
	for _, s := range []string{fixture(f, "nginx.xml"), `<list/>`, `<a><file>x`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		es, err := index.ParseXML(strings.NewReader(in), fuzzLimits)
		if err == nil {
			checkEntries(t, es)
		}
	})
}

func FuzzParseHTML(f *testing.F) {
	for _, n := range []string{"nginx.html", "nginx_rounded.html", "apache_table.html", "apache_pre.html", "lighttpd.html", "generic.html", "spa.html", "iis.html", "iis_long.html", "real_iis.html", "real_iis_files.html",
		"real_lighttpd.html", "real_lighttpd_1.4.69.html", "real_lighttpd_1.4.74.html", "real_lighttpd_1.4.85.html", "real_lighttpd_empty_1.4.85.html",
		"real_lighttpd_options_1.4.69.html", "real_lighttpd_rawreadme_1.4.85.html",
		"real_litespeed.html", "real_litespeed_odd.html", "real_litespeed_1.8.html", "real_litespeed_1.9.0.html"} {
		f.Add(fixture(f, n))
	}
	f.Add(`<ul><li><a href="http://example.com/pub/a">a</a></li><li><a href="//EXAMPLE.com:80/pub/b/">b</a></li>` +
		`<li><a href="http://user@example.com/pub/c">c</a></li><li><a href="http://[::1]/pub/d">d</a></li></ul>`)
	// The page's own origin, so absolute links take the same-origin path too.
	base := &url.URL{Scheme: "http", Host: "example.com", Path: "/pub/"}
	f.Fuzz(func(t *testing.T, in string) {
		es, _, err := index.ParseHTMLAt(strings.NewReader(in), base, nil, fuzzLimits)
		if err == nil {
			checkEntries(t, es)
		}
	})
}

func FuzzName(f *testing.F) {
	for _, s := range []string{"a", "../", "a%2Fb", "/pub/x", "?x", "a:b", "%00", "./a/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, href string) {
		name, _, ok := index.CleanHref(href, "/pub/")
		if ok && (name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00")) {
			t.Fatalf("CleanHref(%q) = %q", href, name)
		}
	})
}
