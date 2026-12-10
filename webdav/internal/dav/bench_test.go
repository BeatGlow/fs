package dav

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

var benchSizes = [...]int{1, 100, 1500, 20000}

// apacheMultistatus builds a Depth 1 PROPFIND reply shaped like mod_dav:
// namespace declarations repeated on every response, lp1/lp2 prefixes, and a
// 404 propstat for the properties the server does not have.
func apacheMultistatus(n int) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\" xmlns:ns0=\"DAV:\">\n")
	for i := range n {
		fmt.Fprintf(&b, "<D:response xmlns:lp1=\"DAV:\" xmlns:lp2=\"http://apache.org/dav/props/\">\n"+
			"<D:href>/dav/music/Bj%%C3%%B6rk%%20-%%20track%%20%d.flac</D:href>\n"+
			"<D:propstat>\n<D:prop>\n<lp1:resourcetype/>\n<lp1:getcontentlength>%d</lp1:getcontentlength>\n"+
			"<lp1:getlastmodified>Mon, 02 Nov 2026 08:00:%02d GMT</lp1:getlastmodified>\n"+
			"<lp1:getetag>\"1e00000-5f3c29f0a1b%02x\"</lp1:getetag>\n<lp2:executable>F</lp2:executable>\n"+
			"<D:getcontenttype>audio/flac</D:getcontenttype>\n</D:prop>\n<D:status>HTTP/1.1 200 OK</D:status>\n</D:propstat>\n"+
			"<D:propstat>\n<D:prop>\n<D:displayname/>\n</D:prop>\n<D:status>HTTP/1.1 404 Not Found</D:status>\n</D:propstat>\n"+
			"</D:response>\n", i, 31457280+i, i%60, i%256)
	}
	b.WriteString("</D:multistatus>\n")
	return b.Bytes()
}

// sabreMultistatus builds a reply shaped like SabreDAV/Nextcloud: one root
// declaration, d: and oc: prefixes, indentation, and the oc properties.
func sabreMultistatus(n int) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\"?>\n<d:multistatus xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\" xmlns:oc=\"http://owncloud.org/ns\">\n")
	for i := range n {
		fmt.Fprintf(&b, " <d:response>\n  <d:href>/remote.php/dav/files/alice/track%%20%%23%d.ogg</d:href>\n"+
			"  <d:propstat>\n   <d:prop>\n    <d:getlastmodified>Wed, 04 Nov 2026 08:30:%02d GMT</d:getlastmodified>\n"+
			"    <d:getcontentlength>%d</d:getcontentlength>\n    <d:resourcetype/>\n    <d:getetag>&quot;%08x&quot;</d:getetag>\n"+
			"    <d:getcontenttype>audio/ogg</d:getcontenttype>\n    <d:displayname>track #%d.ogg</d:displayname>\n"+
			"    <oc:fileid>%08d</oc:fileid>\n    <oc:size>%d</oc:size>\n   </d:prop>\n   <d:status>HTTP/1.1 200 OK</d:status>\n  </d:propstat>\n </d:response>\n",
			i, i%60, 2048+i, uint32(i)*2654435761, i, i, 2048+i)
	}
	b.WriteString("</d:multistatus>\n")
	return b.Bytes()
}

// syncMultistatus builds a sync-collection reply: changed members with only
// an ETag, every fifth member removed, then the sync token.
func syncMultistatus(n int) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<D:multistatus xmlns:D=\"DAV:\">\n")
	for i := range n {
		if i%5 == 4 {
			fmt.Fprintf(&b, "  <D:response>\n    <D:href>http://webdav.example.com/home/cyrusdaboo/file%d.txt</D:href>\n    <D:status>HTTP/1.1 404 Not Found</D:status>\n  </D:response>\n", i)
			continue
		}
		fmt.Fprintf(&b, "  <D:response>\n    <D:href>http://webdav.example.com/home/cyrusdaboo/file%d.txt</D:href>\n    <D:propstat>\n"+
			"      <D:prop><D:getetag>\"%05d-abcd1\"</D:getetag></D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n  </D:response>\n", i, i)
	}
	b.WriteString("  <D:sync-token>http://example.com/ns/sync/1238</D:sync-token>\n</D:multistatus>\n")
	return b.Bytes()
}

func benchDecode(b *testing.B, body []byte, cfg Config, want int) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		d := NewDecoder(bytes.NewReader(body), cfg)
		got := 0
		for {
			r, err := d.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				b.Fatal(err)
			}
			if _, err := r.Props(); err != nil {
				b.Fatal(err)
			}
			got++
		}
		if got != want {
			b.Fatalf("decoded %d responses, want %d", got, want)
		}
	}
}

func BenchmarkDecodeApache(b *testing.B) {
	for _, n := range benchSizes {
		b.Run(strconv.Itoa(n), func(b *testing.B) { benchDecode(b, apacheMultistatus(n), Config{}, n) })
	}
}

func BenchmarkDecodeSabre(b *testing.B) {
	cfg := Config{Extra: ocProps}
	for _, n := range benchSizes {
		b.Run(strconv.Itoa(n), func(b *testing.B) { benchDecode(b, sabreMultistatus(n), cfg, n) })
	}
}

func BenchmarkDecodeSync(b *testing.B) {
	for _, n := range [...]int{100, 1500, 20000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) { benchDecode(b, syncMultistatus(n), Config{}, n) })
	}
}

var benchHrefs = []struct{ name, href string }{
	{"plain", "/dav/music/track1.flac"},
	{"absolute", "http://webdav.example.com/dav/music/track1.flac"},
	{"escaped", "/dav/music/Bj%C3%B6rk%20-%20Vespertine%20%231.flac"},
	{"dir", "/dav/music/sub%20dir/"},
	{"relative", "track1.flac"},
}

func BenchmarkResolve(b *testing.B) {
	u, err := url.Parse("http://webdav.example.com/dav/music/")
	if err != nil {
		b.Fatal(err)
	}
	base, err := NewBase(u)
	if err != nil {
		b.Fatal(err)
	}
	for _, h := range benchHrefs {
		b.Run(h.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := base.Resolve(h.href); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

var benchExtra = []PropName{{"http://owncloud.org/ns", "fileid"}, {"http://owncloud.org/ns", "size"}}

func BenchmarkPropfindBody(b *testing.B) {
	b.Run("core", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := PropfindBody(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("extra", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := PropfindBody(benchExtra...); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("reportset", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = SupportedReportSetBody()
		}
	})
}

func BenchmarkSyncCollectionBody(b *testing.B) {
	token := "http://example.com/ns/sync/" + strings.Repeat("1238", 8)
	b.Run("initial", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := SyncCollectionBody("", benchExtra...); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("token", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := SyncCollectionBody(token, benchExtra...); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkParseDate(b *testing.B) {
	for _, c := range []struct{ name, s string }{
		{"rfc1123gmt", "Mon, 02 Nov 2026 08:00:00 GMT"},
		{"rfc3339", "2026-11-02T08:00:00Z"},
		{"rfc850", "Monday, 02-Nov-26 08:00:00 GMT"},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ParseDate(c.s); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
