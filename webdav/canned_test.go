package webdav

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const msHead = `<?xml version="1.0"?><D:multistatus xmlns:D="DAV:">`
const msTail = `</D:multistatus>`

func entry(href, props string) string {
	return `<D:response><D:href>` + href + `</D:href><D:propstat><D:prop>` + props + `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`
}

const dirProps = `<D:resourcetype><D:collection/></D:resourcetype>`

func fileProps(size string) string {
	return `<D:resourcetype/><D:getcontentlength>` + size + `</D:getcontentlength><D:getetag>"e"</D:getetag><D:getlastmodified>Mon, 02 Nov 2026 08:00:00 GMT</D:getlastmodified>`
}

// cannedFS serves OPTIONS itself and the given multistatus for PROPFIND.
func cannedFS(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *FS {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("DAV", "1")
			return
		}
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	f, err := Dial(context.Background(), srv.URL+"/dav/", use(&Options{RetryTimeout: -1}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func multistatus(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = w.Write([]byte(body))
}

func TestListingFiltersHostileEntries(t *testing.T) {
	t.Parallel()
	f := cannedFS(t, func(w http.ResponseWriter, _ *http.Request) {
		multistatus(w, msHead+
			entry("/dav/", dirProps)+
			entry("/dav/b.txt", fileProps("5"))+
			entry("/dav/a.txt", fileProps("7"))+
			entry("/dav/a.txt", fileProps("99"))+ // duplicate: first wins
			entry("/dav/sub/", dirProps)+
			entry("/dav/sub/deep.txt", fileProps("1"))+ // deeper than Depth 1
			entry("/elsewhere/x.txt", fileProps("1"))+ // outside the collection
			entry("/dav/%2e%2e/x", fileProps("1"))+ // traversal
			entry("http://internal.example:8080/dav/c.txt", fileProps("3"))+ // host is ignored
			entry("/dav/bad.txt", fileProps("-4"))+ // invalid length
			msTail)
	})
	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if got := strings.Join(names, "|"); got != "a.txt|b.txt|bad.txt|c.txt|sub" {
		t.Fatalf("names = %s", got)
	}
	if fi, _ := ents[0].Info(); fi.Size() != 7 {
		t.Errorf("duplicate did not keep the first: size %d", fi.Size())
	}
	if _, err := ents[2].Info(); err == nil {
		t.Error("entry with a negative length reports no error")
	}
	if !ents[4].IsDir() {
		t.Error("sub is not a directory")
	}
}

func TestListingWithoutResourceTypeUsesSlash(t *testing.T) {
	t.Parallel()
	f := cannedFS(t, func(w http.ResponseWriter, _ *http.Request) {
		multistatus(w, msHead+entry("/dav/", "")+entry("/dav/d/", `<D:getlastmodified>Mon, 02 Nov 2026 08:00:00 GMT</D:getlastmodified>`)+entry("/dav/f", `<D:getcontentlength>2</D:getcontentlength>`)+msTail)
	})
	ents, err := f.ReadDir(".")
	if err != nil || len(ents) != 2 || !ents[0].IsDir() || ents[1].IsDir() {
		t.Fatalf("ents = %v %v", ents, err)
	}
	if fi, _ := ents[1].Info(); fi.Size() != 2 {
		t.Errorf("size = %d", fi.Size())
	}
}

func TestStatEdgeCases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		reply   func(w http.ResponseWriter)
		wantErr string
		is      error
	}{
		{"response-level 404", func(w http.ResponseWriter) {
			multistatus(w, msHead+`<D:response><D:href>/dav/x</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>`+msTail)
		}, "404", fs.ErrNotExist},
		{"no matching entry", func(w http.ResponseWriter) {
			multistatus(w, msHead+entry("/dav/other", fileProps("1"))+msTail)
		}, "no entry", nil},
		{"empty multistatus", func(w http.ResponseWriter) { multistatus(w, msHead+msTail) }, "no entry", nil},
		{"not XML", func(w http.ResponseWriter) { multistatus(w, "<html>hi</html>") }, "multistatus", nil},
		{"negative length", func(w http.ResponseWriter) { multistatus(w, msHead+entry("/dav/x", fileProps("-1"))+msTail) }, "", nil},
		{"403 with precondition", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>`))
		}, "propfind-finite-depth", fs.ErrPermission},
		{"200 instead of 207", func(w http.ResponseWriter) { w.WriteHeader(200) }, "200", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := cannedFS(t, func(w http.ResponseWriter, _ *http.Request) { tc.reply(w) })
			_, err := f.Stat("x")
			if tc.name == "negative length" {
				if err == nil {
					t.Error("negative length accepted")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("err = %v, want Is %v", err, tc.is)
			}
		})
	}
}

func TestStatFollowsCollectionRedirect(t *testing.T) {
	t.Parallel()
	var methods []string
	f := cannedFS(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path+" depth="+r.Header.Get("Depth"))
		if r.URL.Path == "/dav/col" {
			http.Redirect(w, r, "/dav/col/", http.StatusMovedPermanently)
			return
		}
		multistatus(w, msHead+entry("/dav/col/", dirProps)+msTail)
	})
	fi, err := f.Stat("col")
	if err != nil || !fi.IsDir() || fi.Name() != "col" {
		t.Fatalf("Stat = %v %v", fi, err)
	}
	if got := strings.Join(methods, ","); got != "PROPFIND /dav/col depth=0,PROPFIND /dav/col/ depth=0" {
		t.Errorf("requests = %s", got)
	}
}

func TestListingLimits(t *testing.T) {
	t.Parallel()
	var sb strings.Builder
	sb.WriteString(msHead + entry("/dav/", dirProps))
	for i := 0; i < 50; i++ {
		sb.WriteString(entry("/dav/f"+strings.Repeat("x", i), fileProps("1")))
	}
	sb.WriteString(msTail)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("DAV", "1")
			return
		}
		multistatus(w, sb.String())
	}))
	defer srv.Close()
	f, err := Dial(context.Background(), srv.URL+"/dav/", use(&Options{MaxEntries: 10}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.ReadDir("."); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("err = %v", err)
	}
	if got := clipHref(strings.Repeat("a", 300)); len(got) != 203 {
		t.Errorf("clipHref length %d", len(got))
	}
	if got := clipHref("short"); got != "short" {
		t.Errorf("clipHref = %q", got)
	}
}

// TestListingEntryLimit checks that MaxEntries counts the members of a
// listing and not the collection's own response.
func TestListingEntryLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		self    bool
		members int
		wantErr bool
	}{
		{name: "exactly the limit with self", self: true, members: 10},
		{name: "exactly the limit without self", members: 10},
		{name: "one over with self", self: true, members: 11, wantErr: true},
		{name: "one over without self", members: 11, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sb strings.Builder
			sb.WriteString(msHead)
			if tc.self {
				sb.WriteString(entry("/dav/", dirProps))
			}
			for i := range tc.members {
				sb.WriteString(entry(fmt.Sprintf("/dav/f%02d", i), fileProps("1")))
			}
			sb.WriteString(msTail)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodOptions {
					w.Header().Set("DAV", "1")
					return
				}
				multistatus(w, sb.String())
			}))
			defer srv.Close()
			f, err := Dial(t.Context(), srv.URL+"/dav/", use(&Options{MaxEntries: 10}))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			entries, err := f.ReadDir(".")
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "too many") {
					t.Errorf("ReadDir error = %v, want too many", err)
				}
				return
			}
			if err != nil || len(entries) != tc.members {
				t.Errorf("ReadDir = %d entries, %v; want %d", len(entries), err, tc.members)
			}
		})
	}
}
