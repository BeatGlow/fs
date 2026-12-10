package webdav

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pfs "github.com/BeatGlow/fs"
)

// The canned server replies from prebuilt bodies and does no per-request
// work besides net/http itself, so these benchmarks attribute time and
// allocations to the client. The davtest benchmarks in bench_test.go also
// charge the fake server's tree walk, hashing and body copies to each op.

const benchFileSize = 4 << 20

// benchListing is a Depth 1 PROPFIND reply of n members, Apache-shaped.
func benchListing(n int) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\" xmlns:ns0=\"DAV:\">\n")
	b.WriteString("<D:response xmlns:lp1=\"DAV:\"><D:href>/dav/many/</D:href><D:propstat><D:prop><lp1:resourcetype><D:collection/></lp1:resourcetype>" +
		"<lp1:getlastmodified>Mon, 02 Nov 2026 08:00:00 GMT</lp1:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\n")
	for i := range n {
		fmt.Fprintf(&b, "<D:response xmlns:lp1=\"DAV:\" xmlns:lp2=\"http://apache.org/dav/props/\">\n"+
			"<D:href>/dav/many/Bj%%C3%%B6rk%%20-%%20track%%20%04d.flac</D:href>\n<D:propstat>\n<D:prop>\n<lp1:resourcetype/>\n"+
			"<lp1:getcontentlength>%d</lp1:getcontentlength>\n<lp1:getlastmodified>Mon, 02 Nov 2026 08:00:%02d GMT</lp1:getlastmodified>\n"+
			"<lp1:getetag>\"1e00000-5f3c29f0a1b%02x\"</lp1:getetag>\n<lp2:executable>F</lp2:executable>\n"+
			"<D:getcontenttype>audio/flac</D:getcontenttype>\n</D:prop>\n<D:status>HTTP/1.1 200 OK</D:status>\n</D:propstat>\n"+
			"<D:propstat>\n<D:prop>\n<D:displayname/>\n</D:prop>\n<D:status>HTTP/1.1 404 Not Found</D:status>\n</D:propstat>\n</D:response>\n",
			i, 31457280+i, i%60, i%256)
	}
	b.WriteString("</D:multistatus>\n")
	return b.Bytes()
}

// benchSyncBody is a full sync-collection reply of n members.
func benchSyncBody(n int) []byte {
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<D:multistatus xmlns:D=\"DAV:\">\n")
	for i := range n {
		fmt.Fprintf(&b, "  <D:response>\n    <D:href>/dav/sync/f%04d.txt</D:href>\n    <D:propstat>\n      <D:prop><D:getetag>\"%05d-abcd1\"</D:getetag>"+
			"<D:getcontentlength>4</D:getcontentlength><D:getlastmodified>Mon, 02 Nov 2026 08:00:00 GMT</D:getlastmodified><D:resourcetype/></D:prop>\n"+
			"      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n  </D:response>\n", i, i)
	}
	b.WriteString("  <D:sync-token>urn:canned:sync:1</D:sync-token>\n</D:multistatus>\n")
	return b.Bytes()
}

const benchReportSet = `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/sync/</D:href><D:propstat><D:prop><D:supported-report-set>` +
	`<D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report></D:supported-report-set></D:prop>` +
	`<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`

const benchFileProps = `<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/big.bin</D:href><D:propstat><D:prop><D:resourcetype/>` +
	`<D:getcontentlength>4194304</D:getcontentlength><D:getlastmodified>Mon, 02 Nov 2026 08:00:00 GMT</D:getlastmodified>` +
	`<D:getetag>"big-1"</D:getetag><D:getcontenttype>application/octet-stream</D:getcontenttype></D:prop>` +
	`<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`

// benchCannedFS dials a canned server for the tree the benchmarks above use.
func benchCannedFS(b *testing.B, opts ...pfs.OpenOption) *FS {
	b.Helper()
	listing := benchListing(1500)
	syncBody := benchSyncBody(1000)
	data := bytes.Repeat([]byte("0123456789abcdef"), benchFileSize/16)
	mod := time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)
	xml := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = io.WriteString(w, body)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodOptions:
			w.Header().Set("DAV", "1, 2")
			w.Header().Set("Allow", "OPTIONS, GET, HEAD, PROPFIND, REPORT")
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet:
			w.Header().Set("ETag", `"big-1"`)
			http.ServeContent(w, r, "big.bin", mod, bytes.NewReader(data))
		case r.Method == "REPORT":
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = w.Write(syncBody)
		case r.Method == "PROPFIND" && strings.HasSuffix(r.URL.Path, "/many/"):
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = w.Write(listing)
		case r.Method == "PROPFIND" && strings.HasSuffix(r.URL.Path, "/sync/"):
			xml(w, benchReportSet)
		case r.Method == "PROPFIND":
			xml(w, benchFileProps)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	b.Cleanup(srv.Close)
	f, err := Dial(context.Background(), srv.URL+"/dav/", opts...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = f.Close() })
	return f
}

func BenchmarkCannedStat(b *testing.B) {
	f := benchCannedFS(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := f.Stat("big.bin"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCannedReadDir1500(b *testing.B) {
	f := benchCannedFS(b)
	b.ReportAllocs()
	for b.Loop() {
		ents, err := f.ReadDir("many")
		if err != nil || len(ents) != 1500 {
			b.Fatal(len(ents), err)
		}
	}
}

func BenchmarkCannedReadAt1MiB(b *testing.B) {
	f := benchCannedFS(b)
	file, err := f.Open("big.bin")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	ra := file.(io.ReaderAt)
	p := make([]byte, 1<<20)
	b.ReportAllocs()
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		if n, err := ra.ReadAt(p, 0); n != len(p) {
			b.Fatal(n, err)
		}
	}
}

func BenchmarkCannedReadSequential(b *testing.B) {
	f := benchCannedFS(b)
	buf := make([]byte, 32<<10)
	b.ReportAllocs()
	b.SetBytes(benchFileSize)
	for b.Loop() {
		file, err := f.Open("big.bin")
		if err != nil {
			b.Fatal(err)
		}
		n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{file}, buf)
		_ = file.Close()
		if err != nil || n != benchFileSize {
			b.Fatal(n, err)
		}
	}
}

func BenchmarkCannedChanges1000(b *testing.B) {
	f := benchCannedFS(b)
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		cs, err := f.Changes(ctx, "sync", "")
		if err != nil || len(cs.Changed) != 1000 {
			b.Fatal(err)
		}
	}
}
