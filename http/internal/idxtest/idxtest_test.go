package idxtest_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/beatglow/fs/http/internal/idxtest"
	"github.com/beatglow/fs/http/internal/index"
)

var mod = time.Date(2024, 1, 3, 10, 1, 0, 0, time.UTC)

func tree() fstest.MapFS {
	return fstest.MapFS{
		"docs/readme.txt":    {Data: []byte("hello"), ModTime: mod},
		"a b.txt":            {Data: []byte("twelve bytes"), ModTime: mod},
		"résumé & co #1.pdf": {Data: []byte("x"), ModTime: mod},
		"c:d.txt":            {Data: []byte("colon"), ModTime: mod},
		"empty/.keep":        {Data: nil, ModTime: mod},
	}
}

func get(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

// TestFlavorsRoundTrip checks that every flavor the fake emits is read back
// by the matching parser, names included.
func TestFlavorsRoundTrip(t *testing.T) {
	t.Parallel()
	flavors := []struct {
		name string
		f    idxtest.Flavor
	}{
		{"nginx json", idxtest.NginxJSON}, {"nginx xml", idxtest.NginxXML},
		{"nginx html", idxtest.NginxHTML}, {"nginx html rounded", idxtest.NginxHTMLRounded},
		{"apache table", idxtest.ApacheTable}, {"apache pre", idxtest.ApachePre},
		{"lighttpd", idxtest.Lighttpd}, {"generic", idxtest.Generic},
	}
	want := []string{"docs", "empty", "a b.txt", "c:d.txt", "résumé & co #1.pdf"}
	for _, tc := range flavors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := idxtest.New(tree(), idxtest.Options{Flavor: tc.f})
			defer srv.Close()
			resp, body := get(t, srv.URL+"/")
			kind := index.Detect(resp.Header.Get("Content-Type"), body)
			var es []index.Entry
			var err error
			switch kind {
			case index.KindJSON:
				es, err = index.ParseJSON(bytesReader(body), index.Limits{})
			case index.KindXML:
				es, err = index.ParseXML(bytesReader(body), index.Limits{})
			default:
				es, _, err = index.ParseHTML(bytesReader(body), "/", nil, index.Limits{})
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, e := range es {
				got = append(got, e.Name)
			}
			if len(got) != len(want) {
				t.Fatalf("names = %q, want %q", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("names = %q, want %q", got, want)
				}
			}
			for _, e := range es {
				if e.Name == "a b.txt" && tc.f != idxtest.Generic && e.ModTimeKnown && !e.ModTime.Equal(mod) {
					t.Errorf("mtime = %v, want %v", e.ModTime, mod)
				}
			}
		})
	}
}

func TestFileHeadersAndRange(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{})
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/a%20b.txt", nil)
	req.Header.Set("Range", "bytes=2-4")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusPartialContent || string(b) != "elv" {
		t.Fatalf("status %d body %q", resp.StatusCode, b)
	}
	if resp.Header.Get("ETag") == "" || resp.Header.Get("Last-Modified") == "" {
		t.Errorf("missing validators: %v", resp.Header)
	}
}

func TestIgnoreRangeAndNoListing(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{IgnoreRange: true, NoETag: true})
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/a%20b.txt", nil)
	req.Header.Set("Range", "bytes=2-4")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "twelve bytes" || resp.Header.Get("ETag") != "" {
		t.Fatalf("status %d body %q etag %q", resp.StatusCode, b, resp.Header.Get("ETag"))
	}

	denied := idxtest.New(tree(), idxtest.Options{Flavor: idxtest.NoListing})
	defer denied.Close()
	if r, _ := get(t, denied.URL+"/"); r.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", r.StatusCode)
	}
}

func TestRedirectAndIntercept(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{Intercept: func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/boom" {
			http.Error(w, "boom", http.StatusInternalServerError)
			return true
		}
		return false
	}})
	defer srv.Close()
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(srv.URL + "/docs")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/docs/" {
		t.Errorf("status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if r, _ := get(t, srv.URL+"/boom"); r.StatusCode != 500 {
		t.Errorf("intercept status = %d", r.StatusCode)
	}
	if r, _ := get(t, srv.URL+"/nope"); r.StatusCode != 404 {
		t.Errorf("missing status = %d", r.StatusCode)
	}
	if srv.Count("GET /docs") != 1 {
		t.Errorf("Requests = %v", srv.Requests())
	}
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

func TestDigestChallenge(t *testing.T) {
	t.Parallel()
	srv := idxtest.New(tree(), idxtest.Options{Digest: &idxtest.Digest{User: "u", Password: "p", Realm: "r"}})
	defer srv.Close()
	for _, auth := range []string{"", "Basic dTpw", "Digest username=", `Digest username="u", realm="r`, `Digest username="u", realm="r", nonce="x", qop=auth, response="00"`} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), `Digest realm="r"`) {
			t.Errorf("Authorization %q: status %d, challenge %q", auth, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
}
