package index_test

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/BeatGlow/fs/http/internal/idxtest"
	"github.com/BeatGlow/fs/http/internal/index"
)

// genListing returns the listing body that an idxtest server of the given
// flavor serves for a directory of n entries, one in ten of them a directory.
func genListing(tb testing.TB, flavor idxtest.Flavor, n int) string {
	tb.Helper()
	fsys := fstest.MapFS{}
	mod := time.Date(2024, 1, 3, 10, 1, 0, 0, time.UTC)
	for i := range n {
		if i%10 == 0 {
			fsys[fmt.Sprintf("d/sub-%05d/.keep", i)] = &fstest.MapFile{ModTime: mod}
			continue
		}
		fsys[fmt.Sprintf("d/file name %05d & more.dat", i)] = &fstest.MapFile{Data: make([]byte, i*37), ModTime: mod}
	}
	srv := idxtest.New(fsys, idxtest.Options{Flavor: flavor})
	tb.Cleanup(srv.Close)
	resp, err := http.Get(srv.URL + "/d/")
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		tb.Fatal(err)
	}
	return string(b)
}

func benchParse(b *testing.B, body string, parse func(io.Reader) error) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if err := parse(strings.NewReader(body)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseJSON(b *testing.B) {
	run := func(name, body string) {
		b.Run(name, func(b *testing.B) {
			benchParse(b, body, func(r io.Reader) error { _, err := index.ParseJSON(r, index.Limits{}); return err })
		})
	}
	run("fixture-nginx", fixture(b, "nginx.json"))
	run("fixture-real", fixture(b, "real_nginx.json"))
	run("n1500", genListing(b, idxtest.NginxJSON, 1500))
	run("n20000", genListing(b, idxtest.NginxJSON, 20000))
}

func BenchmarkParseXML(b *testing.B) {
	run := func(name, body string) {
		b.Run(name, func(b *testing.B) {
			benchParse(b, body, func(r io.Reader) error { _, err := index.ParseXML(r, index.Limits{}); return err })
		})
	}
	run("fixture-nginx", fixture(b, "nginx.xml"))
	run("fixture-real", fixture(b, "real_nginx.xml"))
	run("n1500", genListing(b, idxtest.NginxXML, 1500))
	run("n20000", genListing(b, idxtest.NginxXML, 20000))
}

func BenchmarkParseHTML(b *testing.B) {
	run := func(name, body, dir string) {
		b.Run(name, func(b *testing.B) {
			benchParse(b, body, func(r io.Reader) error {
				_, _, err := index.ParseHTML(r, dir, nil, index.Limits{})
				return err
			})
		})
	}
	for _, f := range []string{"nginx.html", "real_nginx.html", "apache_table.html", "apache_pre.html", "real_apache.html", "lighttpd.html", "real_lighttpd_1.4.69.html", "real_lighttpd_1.4.74.html", "real_lighttpd_1.4.85.html", "generic.html", "real_litespeed.html", "real_litespeed_odd.html", "real_litespeed_1.8.html"} {
		run("fixture-"+strings.TrimSuffix(f, ".html"), fixture(b, f), "/")
	}
	flavors := []struct {
		name string
		f    idxtest.Flavor
	}{
		{"nginx", idxtest.NginxHTML}, {"apachetable", idxtest.ApacheTable}, {"apachepre", idxtest.ApachePre},
		{"lighttpd", idxtest.Lighttpd}, {"generic", idxtest.Generic},
	}
	for _, fl := range flavors {
		run(fmt.Sprintf("%s-n1500", fl.name), genListing(b, fl.f, 1500), "/d/")
		run(fmt.Sprintf("%s-n20000", fl.name), genListing(b, fl.f, 20000), "/d/")
	}
}

func BenchmarkCleanHref(b *testing.B) {
	hrefs := []string{
		"file%20name%2000001%20%26%20more.dat", "sub-00010/", "./c%3Ad.txt", "/a%20b/c.txt",
		"../", "http://example.com/x", "?C=N;O=D", "plain.txt",
	}
	b.ReportAllocs()
	for b.Loop() {
		for _, h := range hrefs {
			index.CleanHref(h, "/a b/")
		}
	}
}
