package davtest_test

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // Digest client for the test server
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs/internal/httpx/memnet"
	"github.com/BeatGlow/fs/webdav/internal/dav"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

var modTime = time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC)

func tree() fstest.MapFS {
	return fstest.MapFS{
		"a.txt":                {Data: []byte("0123456789"), ModTime: modTime},
		"music/Björk #1.flac":  {Data: []byte("flacdata"), ModTime: modTime},
		"music/sub/deep.mp3":   {Data: []byte("mp3"), ModTime: modTime},
		"music/empty/.keep":    {Data: nil, ModTime: modTime},
		"has space/file 2.bin": {Data: []byte("bin"), ModTime: modTime},
	}
}

var client = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport:     &http.Transport{DisableCompression: true},
	Timeout:       10 * time.Second,
}

func send(t testing.TB, method, url string, hdr map[string]string, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest(%s %s): %v", method, url, err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: reading body: %v", method, url, err)
	}
	return resp, b
}

// propfind sends PROPFIND and decodes the multistatus into name -> props.
func propfind(t testing.TB, base, path string, depth string, body string) map[string]dav.Props {
	t.Helper()
	hdr := map[string]string{"Depth": depth}
	if body == "" {
		b, err := dav.PropfindBody(dav.PropName{Space: "http://owncloud.org/ns", Local: "fileid"})
		if err != nil {
			t.Fatal(err)
		}
		body = string(b)
	}
	resp, b := send(t, "PROPFIND", base+path, hdr, body)
	if resp.StatusCode != http.StatusMultiStatus {
		t.Fatalf("PROPFIND %s Depth %s = %d, want 207\n%s", path, depth, resp.StatusCode, b)
	}
	return decodeMulti(t, base+path, b)
}

func decodeMulti(t testing.TB, reqURL string, b []byte) map[string]dav.Props {
	t.Helper()
	u, err := url.Parse(reqURL)
	if err != nil {
		t.Fatal(err)
	}
	base, err := dav.NewBase(u)
	if err != nil {
		t.Fatal(err)
	}
	d := dav.NewDecoder(bytes.NewReader(b), dav.Config{Extra: []dav.PropName{{Space: "http://owncloud.org/ns", Local: "fileid"}}})
	out := map[string]dav.Props{}
	for {
		r, err := d.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("decoding multistatus: %v\n%s", err, b)
		}
		ref, err := base.Resolve(r.Href)
		if err != nil {
			t.Fatalf("href %q: %v", r.Href, err)
		}
		p, _ := r.Props()
		out[ref.Name] = p
	}
}

func TestOptions(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	resp, _ := send(t, http.MethodOptions, s.URL(), nil, "")
	if resp.StatusCode != 200 || resp.Header.Get("DAV") != "1, 2" {
		t.Errorf("OPTIONS = %d, DAV %q; want 200, \"1, 2\"", resp.StatusCode, resp.Header.Get("DAV"))
	}
	if allow := resp.Header.Get("Allow"); !strings.Contains(allow, "PROPFIND") || strings.Contains(allow, "PUT") {
		t.Errorf("Allow = %q", allow)
	}
}

func TestPropfindDepths(t *testing.T) {
	t.Parallel()
	fsys := tree()
	s := davtest.NewServer(t, fsys, nil)

	got := propfind(t, s.URL(), "music/", "1", "")
	if want := []string{".", "Björk #1.flac", "empty", "sub"}; !slices.Equal(keys(got), want) {
		t.Errorf("Depth 1 on music/ returned %q, want %q", keys(got), want)
	}
	flac := got["Björk #1.flac"]
	if flac.IsCollection || flac.Size != 8 || !flac.ModTime.Equal(modTime) || !dav.StrongETag(flac.ETag) ||
		flac.DisplayName != "Björk #1.flac" || flac.ContentType == "" {
		t.Errorf("flac props = %+v", flac)
	}
	if !got["sub"].IsCollection || got["sub"].HasSize {
		t.Errorf("sub props = %+v, want collection without size", got["sub"])
	}

	got = propfind(t, s.URL(), "music/", "0", "")
	if len(got) != 1 || !got["."].IsCollection {
		t.Errorf("Depth 0 on music/ = %v", keys(got))
	}
	got = propfind(t, s.URL(), "a.txt", "0", "")
	if len(got) != 1 || got["."].Size != 10 {
		t.Errorf("Depth 0 on a.txt = %+v", got)
	}
	got = propfind(t, s.URL(), "has%20space/", "1", "")
	if _, ok := got["file 2.bin"]; !ok {
		t.Errorf("escaped names: got %q", keys(got))
	}

	// A directory ETag changes when a child changes.
	before := propfind(t, s.URL(), "music/", "0", "")["."].ETag
	s.Update(func() { fsys["music/new.mp3"] = &fstest.MapFile{Data: []byte("x"), ModTime: modTime} })
	after := propfind(t, s.URL(), "music/", "0", "")["."].ETag
	if before == after {
		t.Errorf("collection ETag %s did not change after adding a child", before)
	}
}

func TestPropfindErrors(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	const body = `<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`
	tests := []struct {
		name   string
		path   string
		depth  string
		body   string
		want   int
		wantIn string
	}{
		{name: "infinity", path: "", depth: "infinity", body: body, want: 403, wantIn: "propfind-finite-depth"},
		{name: "missing depth", path: "", depth: "", body: body, want: 403, wantIn: "propfind-finite-depth"},
		{name: "bad depth", path: "", depth: "2", body: body, want: 400},
		{name: "not found", path: "nope", depth: "0", body: body, want: 404},
		{name: "bad xml", path: "", depth: "0", body: "<a", want: 400},
		{name: "wrong root", path: "", depth: "0", body: `<x/>`, want: 400},
		{name: "unbalanced", path: "", depth: "0", body: `<D:propfind xmlns:D="DAV:">`, want: 400},
	}
	for _, tc := range tests {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			hdr := map[string]string{}
			if tc.depth != "" {
				hdr["Depth"] = tc.depth
			}
			resp, b := send(t, "PROPFIND", s.URL()+tc.path, hdr, tc.body)
			if resp.StatusCode != tc.want || !strings.Contains(string(b), tc.wantIn) {
				t.Errorf("PROPFIND = %d %q, want %d containing %q", resp.StatusCode, b, tc.want, tc.wantIn)
			}
			if tc.wantIn != "" {
				conds, err := dav.ReadError(bytes.NewReader(b), dav.Config{})
				if err != nil || len(conds) != 1 || conds[0] != dav.ErrCondFiniteDepth {
					t.Errorf("ReadError = %v, %v", conds, err)
				}
			}
		})
	}
}

func TestPropfindModes(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	hdr := map[string]string{"Depth": "0"}
	url := s.URL() + "a.txt"

	t.Run("propname", func(t *testing.T) {
		t.Parallel()
		resp, b := send(t, "PROPFIND", url, hdr, `<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>`)
		if resp.StatusCode != 207 || !strings.Contains(string(b), "<D:getetag/>") || strings.Contains(string(b), "<D:getetag>") {
			t.Errorf("propname = %d %s", resp.StatusCode, b)
		}
	})
	t.Run("empty body is allprop", func(t *testing.T) {
		t.Parallel()
		got := decodeMulti(t, url, mustBody(send(t, "PROPFIND", url, hdr, "")))
		if got["."].Size != 10 {
			t.Errorf("allprop props = %+v", got["."])
		}
	})
	t.Run("unknown prop gets 404 propstat", func(t *testing.T) {
		t.Parallel()
		const req = `<D:propfind xmlns:D="DAV:" xmlns:Z="urn:z"><D:prop><D:getetag/><Z:thing/><D:getcontentlength/><D:creationdate/></D:prop></D:propfind>`
		_, b := send(t, "PROPFIND", url, hdr, req)
		if !strings.Contains(string(b), "404 Not Found") || !strings.Contains(string(b), `xmlns:x="urn:z"`) {
			t.Errorf("body lacks the 404 propstat:\n%s", b)
		}
		resp, b := send(t, "PROPFIND", url, map[string]string{"Depth": "0", "Prefer": "return=minimal"}, req)
		if strings.Contains(string(b), "404 Not Found") || resp.Header.Get("Preference-Applied") != "return=minimal" {
			t.Errorf("return=minimal still sent 404 propstat:\n%s", b)
		}
	})
	t.Run("oc props off by default", func(t *testing.T) {
		t.Parallel()
		got := propfind(t, s.URL(), "a.txt", "0", "")
		if _, ok := got["."].Extra[dav.PropName{Space: "http://owncloud.org/ns", Local: "fileid"}]; ok {
			t.Error("oc:fileid returned without Options.OC")
		}
	})
}

func mustBody(_ *http.Response, b []byte) []byte { return b }

func TestOCProps(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), &davtest.Options{OC: true})
	got := propfind(t, s.URL(), "a.txt", "0", "")
	fileid := dav.PropName{Space: "http://owncloud.org/ns", Local: "fileid"}
	if len(got["."].Extra[fileid]) != 16 {
		t.Errorf("oc:fileid = %q, want 16 hex digits", got["."].Extra[fileid])
	}
	if _, err := dav.PropfindPropsBody(fileid); err != nil {
		t.Fatal(err)
	}
	b, _ := dav.PropfindPropsBody(dav.PropName{Space: "http://owncloud.org/ns", Local: "size"})
	_, body := send(t, "PROPFIND", s.URL()+"a.txt", map[string]string{"Depth": "0"}, string(b))
	if !strings.Contains(string(body), "<oc:size>10</oc:size>") {
		t.Errorf("oc:size missing:\n%s", body)
	}
}

func TestPrefixAndRedirect(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), &davtest.Options{Prefix: "/dav/files"})
	if !strings.HasSuffix(s.URL(), "/dav/files/") || s.Addr() == "" {
		t.Fatalf("URL() = %q, Addr() = %q", s.URL(), s.Addr())
	}
	got := propfind(t, s.URL(), "music/", "1", "")
	if len(got) != 4 {
		t.Errorf("under a prefix: got %q", keys(got))
	}
	for _, tc := range []struct{ method, path, want string }{
		{"PROPFIND", "music", "/dav/files/music/"},
		{"GET", "music", "/dav/files/music/"},
		{"REPORT", "music", "/dav/files/music/"},
		{"PROPFIND", "has%20space", "/dav/files/has%20space/"},
	} {
		resp, _ := send(t, tc.method, s.URL()+tc.path, map[string]string{"Depth": "0"}, "")
		if resp.StatusCode != 301 || resp.Header.Get("Location") != tc.want {
			t.Errorf("%s %s = %d Location %q, want 301 %q", tc.method, tc.path, resp.StatusCode, resp.Header.Get("Location"), tc.want)
		}
	}
	// The mount point itself is a collection and redirects too.
	if resp, _ := send(t, "PROPFIND", strings.TrimSuffix(s.URL(), "/"), map[string]string{"Depth": "0"}, ""); resp.StatusCode != 301 {
		t.Errorf("PROPFIND on the prefix without slash = %d, want 301", resp.StatusCode)
	}
	other := strings.Replace(s.URL(), "/dav/files/", "/elsewhere/", 1)
	if resp, _ := send(t, "GET", other+"a.txt", nil, ""); resp.StatusCode != 404 {
		t.Errorf("GET outside prefix = %d, want 404", resp.StatusCode)
	}
	if resp, _ := send(t, "GET", s.URL()+"music/", nil, ""); resp.StatusCode != 405 {
		t.Errorf("GET on a collection = %d, want 405", resp.StatusCode)
	}
}

func TestGetRange(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	url := s.URL() + "a.txt"
	resp, body := send(t, "GET", url, nil, "")
	etag := resp.Header.Get("ETag")
	if resp.StatusCode != 200 || string(body) != "0123456789" || !dav.StrongETag(etag) ||
		resp.Header.Get("Accept-Ranges") != "bytes" || resp.Header.Get("Last-Modified") == "" {
		t.Fatalf("GET = %d %q ETag %q headers %v", resp.StatusCode, body, etag, resp.Header)
	}
	tests := []struct {
		name      string
		method    string
		hdr       map[string]string
		want      int
		wantBody  string
		wantRange string
	}{
		{name: "range", hdr: map[string]string{"Range": "bytes=2-4"}, want: 206, wantBody: "234", wantRange: "bytes 2-4/10"},
		{name: "open ended", hdr: map[string]string{"Range": "bytes=7-"}, want: 206, wantBody: "789", wantRange: "bytes 7-9/10"},
		{name: "suffix", hdr: map[string]string{"Range": "bytes=-3"}, want: 206, wantBody: "789", wantRange: "bytes 7-9/10"},
		{name: "past end clipped", hdr: map[string]string{"Range": "bytes=8-99"}, want: 206, wantBody: "89", wantRange: "bytes 8-9/10"},
		{name: "unsatisfiable", hdr: map[string]string{"Range": "bytes=10-"}, want: 416, wantBody: "invalid range: failed to overlap\n", wantRange: "bytes */10"},
		{name: "match range", hdr: map[string]string{"Range": "bytes=0-1", "If-Match": etag}, want: 206, wantBody: "01", wantRange: "bytes 0-1/10"},
		{name: "if-match fails", hdr: map[string]string{"If-Match": `"other"`}, want: 412},
		{name: "if-match weak fails", hdr: map[string]string{"If-Match": "W/" + etag}, want: 412},
		{name: "if-none-match", hdr: map[string]string{"If-None-Match": etag}, want: 304},
		{name: "if-range matches", hdr: map[string]string{"Range": "bytes=0-1", "If-Range": etag}, want: 206, wantBody: "01", wantRange: "bytes 0-1/10"},
		{name: "if-range differs", hdr: map[string]string{"Range": "bytes=0-1", "If-Range": `"other"`}, want: 200, wantBody: "0123456789"},
		{name: "head", method: "HEAD", want: 200},
		{name: "head range", method: "HEAD", hdr: map[string]string{"Range": "bytes=1-2"}, want: 206, wantRange: "bytes 1-2/10"},
	}
	for _, tc := range tests {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			method := cmpOr(tc.method, "GET")
			resp, body := send(t, method, url, tc.hdr, "")
			if resp.StatusCode != tc.want || string(body) != tc.wantBody || resp.Header.Get("Content-Range") != tc.wantRange {
				t.Errorf("%s %v = %d %q Content-Range %q; want %d %q %q", method, tc.hdr,
					resp.StatusCode, body, resp.Header.Get("Content-Range"), tc.want, tc.wantBody, tc.wantRange)
			}
		})
	}
	if resp, _ := send(t, "GET", s.URL()+"missing", nil, ""); resp.StatusCode != 404 {
		t.Errorf("GET missing = %d, want 404", resp.StatusCode)
	}
	if resp, _ := send(t, "GET", s.URL()+"a%2e%2e/../x", nil, ""); resp.StatusCode != 404 {
		t.Errorf("GET traversal = %d, want 404", resp.StatusCode)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func TestWeakETags(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), &davtest.Options{WeakETags: true})
	resp, _ := send(t, "GET", s.URL()+"a.txt", nil, "")
	if etag := resp.Header.Get("ETag"); !strings.HasPrefix(etag, `W/"`) {
		t.Errorf("ETag = %q, want weak", etag)
	}
}

func TestETagTracksContent(t *testing.T) {
	t.Parallel()
	fsys := tree()
	s := davtest.NewServer(t, fsys, nil)
	etag := func() string {
		resp, _ := send(t, "HEAD", s.URL()+"a.txt", nil, "")
		return resp.Header.Get("ETag")
	}
	first := etag()
	if again := etag(); again != first {
		t.Errorf("ETag changed without an update: %q then %q", first, again)
	}
	s.Update(func() { fsys["a.txt"] = &fstest.MapFile{Data: []byte("0123456780"), ModTime: modTime} })
	if second := etag(); second == first {
		t.Errorf("ETag %q did not change when the content changed", first)
	}
}

func TestMethodsAndStats(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	for _, m := range []string{"PUT", "DELETE", "MKCOL", "PROPPATCH", "LOCK", "POST", "COPY"} {
		resp, _ := send(t, m, s.URL()+"a.txt", nil, "x")
		if resp.StatusCode != 405 || !strings.Contains(resp.Header.Get("Allow"), "PROPFIND") {
			t.Errorf("%s = %d Allow %q, want 405", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	send(t, "GET", s.URL()+"a.txt", nil, "")
	st := s.Stats()
	if st.Requests != 8 || st.Methods["PUT"] != 1 || st.Methods["GET"] != 1 || len(st.Log) != 8 || st.Log[7] != "GET /a.txt" {
		t.Errorf("Stats() = %+v", st)
	}
	st.Methods["GET"] = 99 // a copy: must not change the server's counters
	if s.Stats().Methods["GET"] != 1 {
		t.Error("Stats() returned a live map")
	}
}

func TestSyncCollection(t *testing.T) {
	t.Parallel()
	fsys := tree()
	s := davtest.NewServer(t, fsys, nil)
	url := s.URL() + "music/"

	report := func(token string) (int, map[string]dav.Props, []string, string) {
		t.Helper()
		body, err := dav.SyncCollectionBody(token)
		if err != nil {
			t.Fatal(err)
		}
		resp, b := send(t, "REPORT", url, map[string]string{"Depth": "0"}, string(body))
		if resp.StatusCode != 207 {
			return resp.StatusCode, nil, nil, string(b)
		}
		u, _ := neturl(url)
		base, _ := dav.NewBase(u)
		d := dav.NewDecoder(bytes.NewReader(b), dav.Config{})
		props := map[string]dav.Props{}
		var removed []string
		for {
			r, err := d.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("decoding sync report: %v\n%s", err, b)
			}
			ref, err := base.Resolve(r.Href)
			if err != nil {
				t.Fatal(err)
			}
			if r.Removed() {
				removed = append(removed, ref.Name)
				continue
			}
			p, _ := r.Props()
			props[ref.Name] = p
		}
		return 207, props, removed, d.SyncToken()
	}

	code, props, removed, token := report("")
	if code != 207 || !slices.Equal(keys(props), []string{"Björk #1.flac", "empty", "sub"}) || len(removed) != 0 || token == "" {
		t.Fatalf("initial sync = %d %q removed %q token %q", code, keys(props), removed, token)
	}
	if props["Björk #1.flac"].Size != 8 {
		t.Errorf("initial sync props = %+v", props["Björk #1.flac"])
	}

	// Nothing changed: an empty report with the same token.
	code, props, removed, token2 := report(token)
	if code != 207 || len(props) != 0 || len(removed) != 0 || token2 != token {
		t.Errorf("unchanged sync = %d %v %v %q (token %q)", code, keys(props), removed, token2, token)
	}

	s.Update(func() {
		fsys["music/new.flac"] = &fstest.MapFile{Data: []byte("new"), ModTime: modTime}
		fsys["music/Björk #1.flac"] = &fstest.MapFile{Data: []byte("flacdata2"), ModTime: modTime}
		delete(fsys, "music/sub/deep.mp3")
		fsys["other/x"] = &fstest.MapFile{Data: []byte("x")}
	})
	code, props, removed, token3 := report(token)
	if code != 207 || !slices.Equal(keys(props), []string{"Björk #1.flac", "new.flac", "sub"}) && !slices.Equal(keys(props), []string{"Björk #1.flac", "new.flac"}) {
		t.Fatalf("incremental sync = %d %q removed %q", code, keys(props), removed)
	}
	if props["Björk #1.flac"].Size != 9 || token3 == token {
		t.Errorf("modified file size = %d, token %q -> %q", props["Björk #1.flac"].Size, token, token3)
	}

	s.Update(func() { delete(fsys, "music/new.flac") })
	code, props, removed, _ = report(token3)
	if code != 207 || len(props) != 0 || !slices.Equal(removed, []string{"new.flac"}) {
		t.Errorf("removal sync = %d %q removed %q", code, keys(props), removed)
	}

	for _, bad := range []string{"urn:davtest:sync:999", "junk", "urn:davtest:sync:-1"} {
		code, _, _, body := report(bad)
		if code != 403 || !strings.Contains(body, "valid-sync-token") {
			t.Errorf("report(%q) = %d %q, want 403 valid-sync-token", bad, code, body)
		}
	}
}

func neturl(s string) (*url.URL, error) { return url.Parse(s) }

func TestSyncProperties(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	_, b := send(t, "PROPFIND", s.URL(), map[string]string{"Depth": "0"}, string(dav.SupportedReportSetBody()))
	d := dav.NewDecoder(bytes.NewReader(b), dav.Config{})
	r, err := d.Next()
	if err != nil {
		t.Fatalf("decoding: %v\n%s", err, b)
	}
	if p, _ := r.Props(); !p.SupportsReport(dav.ReportSyncCollection) {
		t.Errorf("supported reports = %v, want sync-collection", p.Reports)
	}
	b2, _ := dav.PropfindPropsBody(dav.PropSyncToken)
	_, b = send(t, "PROPFIND", s.URL(), map[string]string{"Depth": "0"}, string(b2))
	r, _ = dav.NewDecoder(bytes.NewReader(b), dav.Config{}).Next()
	if p, _ := r.Props(); !strings.HasPrefix(p.SyncToken, "urn:davtest:sync:") {
		t.Errorf("sync-token property = %q", p.SyncToken)
	}

	ns := davtest.NewServer(t, tree(), &davtest.Options{NoSync: true})
	_, b = send(t, "PROPFIND", ns.URL(), map[string]string{"Depth": "0"}, string(dav.SupportedReportSetBody()))
	r, _ = dav.NewDecoder(bytes.NewReader(b), dav.Config{}).Next()
	if p, _ := r.Props(); p.SupportsReport(dav.ReportSyncCollection) {
		t.Error("NoSync server advertises sync-collection")
	}
	body, _ := dav.SyncCollectionBody("")
	resp, b := send(t, "REPORT", ns.URL(), map[string]string{"Depth": "0"}, string(body))
	if resp.StatusCode != 403 || !strings.Contains(string(b), "supported-report") {
		t.Errorf("REPORT on NoSync server = %d %s", resp.StatusCode, b)
	}
}

func TestReportErrors(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	tests := []struct {
		name string
		path string
		body string
		want int
		in   string
	}{
		{name: "other report", path: "", body: `<D:version-tree xmlns:D="DAV:"/>`, want: 403, in: "supported-report"},
		{name: "infinite level", path: "", body: `<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>infinite</D:sync-level><D:prop/></D:sync-collection>`, want: 403, in: "sync-traversal-supported"},
		{name: "on a file", path: "a.txt", body: `<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop/></D:sync-collection>`, want: 403},
		{name: "bad xml", path: "", body: `<D:sync-collection`, want: 400},
		{name: "not found", path: "zzz", body: `<D:sync-collection xmlns:D="DAV:"/>`, want: 404},
	}
	for _, tc := range tests {
		resp, b := send(t, "REPORT", s.URL()+tc.path, map[string]string{"Depth": "0"}, tc.body)
		if resp.StatusCode != tc.want || !strings.Contains(string(b), tc.in) {
			t.Errorf("%s: REPORT = %d %q, want %d containing %q", tc.name, resp.StatusCode, b, tc.want, tc.in)
		}
	}
}

func TestSyncTruncation(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{}
	for i := range 5 {
		fsys[fmt.Sprintf("f%d", i)] = &fstest.MapFile{Data: []byte("x"), ModTime: modTime}
	}
	s := davtest.NewServer(t, fsys, &davtest.Options{SyncLimit: 2})
	seen := map[string]bool{}
	token, pages := "", 0
	for {
		body, _ := dav.SyncCollectionBody(token)
		_, b := send(t, "REPORT", s.URL(), map[string]string{"Depth": "0"}, string(body))
		d := dav.NewDecoder(bytes.NewReader(b), dav.Config{})
		truncated := false
		for {
			r, err := d.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("decoding: %v\n%s", err, b)
			}
			if r.Truncated() {
				truncated = true
				continue
			}
			seen[r.Href] = true
		}
		token = d.SyncToken()
		if pages++; !truncated {
			break
		}
		if pages > 10 {
			t.Fatal("truncation never ended")
		}
	}
	if len(seen) != 5 || pages != 3 {
		t.Errorf("collected %d members in %d pages, want 5 in 3", len(seen), pages)
	}
}

func TestFaultsStatus(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	s.Faults().Status(503, 2)
	for i, want := range []int{503, 503, 200} {
		resp, _ := send(t, "HEAD", s.URL()+"a.txt", nil, "")
		if resp.StatusCode != want {
			t.Errorf("request %d = %d, want %d", i+1, resp.StatusCode, want)
		}
	}
	s.Faults().Clear()
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultStatus, Status: 429, RetryAfter: "7", Method: "PROPFIND", Path: "/a.txt", Skip: 1, Count: -1})
	if resp, _ := send(t, "PROPFIND", s.URL()+"a.txt", map[string]string{"Depth": "0"}, ""); resp.StatusCode != 207 {
		t.Errorf("skipped request = %d, want 207", resp.StatusCode)
	}
	for range 3 {
		resp, _ := send(t, "PROPFIND", s.URL()+"a.txt", map[string]string{"Depth": "0"}, "")
		if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "7" {
			t.Errorf("faulted request = %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
		}
	}
	if resp, _ := send(t, "GET", s.URL()+"a.txt", nil, ""); resp.StatusCode != 200 {
		t.Errorf("other method = %d, want 200", resp.StatusCode)
	}
}

func TestFaultDrop(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultDrop})
	if _, err := client.Get(s.URL() + "a.txt"); err == nil {
		t.Error("GET succeeded, want a dropped connection")
	}
	if resp, _ := send(t, "GET", s.URL()+"a.txt", nil, ""); resp.StatusCode != 200 {
		t.Errorf("next GET = %d, want 200", resp.StatusCode)
	}
}

func TestFaultTruncate(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	for _, after := range []int{0, 3} {
		s.Faults().Clear()
		s.Faults().Add(davtest.Fault{Kind: davtest.FaultTruncate, After: after, Method: "GET"})
		resp, err := client.Get(s.URL() + "a.txt")
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := after
		if want == 0 {
			want = 5
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) || len(b) != want {
			t.Errorf("After=%d: read %d bytes, error %v; want %d bytes and unexpected EOF", after, len(b), err, want)
		}
	}
	// A truncated multistatus decodes up to the cut and then fails.
	s.Faults().Clear()
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultTruncate, Method: "PROPFIND"})
	resp, err := client.Do(mustReq(t, "PROPFIND", s.URL()+"music/", map[string]string{"Depth": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	d := dav.NewDecoder(resp.Body, dav.Config{})
	var derr error
	for derr == nil {
		_, derr = d.Next()
	}
	if errors.Is(derr, io.EOF) || derr == nil {
		t.Errorf("decoding a truncated multistatus ended with %v, want an error", derr)
	}
}

func mustReq(t testing.TB, method, url string, hdr map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return req
}

func TestFaultStall(t *testing.T) {
	t.Parallel()
	// A bubble's clock makes the one-second cancel exact, and the bubble
	// reports a handler the server leaves stalled after Close.
	synctest.Test(t, func(t *testing.T) {
		ln := memnet.NewListener()
		s := davtest.NewServer(t, tree(), &davtest.Options{Listener: ln})
		s.Faults().Add(davtest.Fault{Kind: davtest.FaultStall, After: 4})
		c := &http.Client{Transport: ln.Transport()}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL()+"a.txt", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("headers should arrive before the stall: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		start := time.Now()
		time.AfterFunc(time.Second, cancel)
		b, err := io.ReadAll(resp.Body)
		if err == nil || string(b) != "0123" {
			t.Errorf("read %q, error %v; want the first 4 bytes and a timeout", b, err)
		}
		if d := time.Since(start); d != time.Second {
			t.Errorf("read ended after %v, want the 1s cancel", d)
		}
		s.Close()
		s.Close() // idempotent
	})
}

func TestFaultOversize(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultOversize, Size: 1000, Method: "GET"})
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultOversize, Size: 5000, Method: "PROPFIND"})
	_, b := send(t, "GET", s.URL()+"a.txt", nil, "")
	if len(b) != 1010 {
		t.Errorf("oversized GET = %d bytes, want 1010", len(b))
	}
	_, b = send(t, "PROPFIND", s.URL(), map[string]string{"Depth": "0"}, "")
	if len(b) < 5000 {
		t.Errorf("oversized PROPFIND = %d bytes, want at least 5000", len(b))
	}
	d := dav.NewDecoder(bytes.NewReader(b), dav.Config{MaxBytes: 2000})
	var err error
	for err == nil {
		_, err = d.Next()
	}
	if !errors.Is(err, dav.ErrTooLarge) {
		t.Errorf("decoder error = %v, want ErrTooLarge", err)
	}
	// Non-multistatus bodies are padded with spaces.
	s.Faults().Clear()
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultOversize, Size: 100})
	_, b = send(t, "OPTIONS", s.URL(), nil, "")
	if len(b) != 100 {
		t.Errorf("oversized OPTIONS = %d bytes, want 100", len(b))
	}
}

func TestFaultBadContentRange(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultBadContentRange})
	resp, _ := send(t, "GET", s.URL()+"a.txt", map[string]string{"Range": "bytes=2-4"}, "")
	if resp.StatusCode != 206 || resp.Header.Get("Content-Range") != "bytes 3-5/10" {
		t.Errorf("GET = %d Content-Range %q, want 206 bytes 3-5/10", resp.StatusCode, resp.Header.Get("Content-Range"))
	}
}

func TestFaultETagChange(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultETagChange, Method: "GET", Skip: 1})
	resp, _ := send(t, "GET", s.URL()+"a.txt", map[string]string{"Range": "bytes=0-1"}, "")
	etag := resp.Header.Get("ETag")
	if resp.StatusCode != 206 {
		t.Fatalf("first GET = %d", resp.StatusCode)
	}
	resp, _ = send(t, "GET", s.URL()+"a.txt", map[string]string{"Range": "bytes=2-3", "If-Match": etag}, "")
	if resp.StatusCode != 412 {
		t.Errorf("GET after the change = %d, want 412", resp.StatusCode)
	}
	if resp, _ := send(t, "GET", s.URL()+"a.txt", nil, ""); resp.Header.Get("ETag") == etag {
		t.Error("ETag still the old value")
	}
}

func TestFaultExpireSyncToken(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), nil)
	s.Faults().Add(davtest.Fault{Kind: davtest.FaultExpireSyncToken, Count: 2})
	body, _ := dav.SyncCollectionBody("urn:davtest:sync:0")
	for range 2 {
		resp, b := send(t, "REPORT", s.URL(), map[string]string{"Depth": "0"}, string(body))
		if resp.StatusCode != 403 || !strings.Contains(string(b), "valid-sync-token") {
			t.Errorf("faulted REPORT = %d %s", resp.StatusCode, b)
		}
	}
	if resp, _ := send(t, "GET", s.URL()+"a.txt", nil, ""); resp.StatusCode != 200 {
		t.Errorf("GET = %d: the fault must only affect REPORT", resp.StatusCode)
	}
	if resp, _ := send(t, "REPORT", s.URL(), map[string]string{"Depth": "0"}, string(body)); resp.StatusCode != 207 {
		t.Errorf("REPORT after the fault = %d, want 207", resp.StatusCode)
	}
}

func TestBasicAuth(t *testing.T) {
	t.Parallel()
	s := davtest.NewServer(t, tree(), &davtest.Options{Auth: davtest.AuthBasic, User: "al", Password: "pw", Realm: "music"})
	resp, _ := send(t, "GET", s.URL()+"a.txt", nil, "")
	if resp.StatusCode != 401 || !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), `Basic realm="music"`) {
		t.Errorf("anonymous GET = %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
	req := mustReq(t, "GET", s.URL()+"a.txt", nil)
	req.SetBasicAuth("al", "wrong")
	if r, _ := client.Do(req); r.StatusCode != 401 {
		t.Errorf("wrong password = %d", r.StatusCode)
	}
	req = mustReq(t, "GET", s.URL()+"a.txt", nil)
	req.SetBasicAuth("al", "pw")
	r, err := client.Do(req)
	if err != nil || r.StatusCode != 200 {
		t.Errorf("good credentials: %v %v", r, err)
	}
	if s.Stats().Unauthorized != 2 {
		t.Errorf("Unauthorized = %d, want 2", s.Stats().Unauthorized)
	}
}

// digestHeader answers a Digest challenge.
func digestHeader(t testing.TB, challenge, method, uri, user, pass string, nc int) string {
	t.Helper()
	rest, ok := strings.CutPrefix(challenge, "Digest ")
	if !ok {
		t.Fatalf("challenge %q is not Digest", challenge)
	}
	params := map[string]string{}
	for _, part := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		params[k] = strings.Trim(v, `"`)
	}
	var h func() hash.Hash
	if params["algorithm"] == "SHA-256" {
		h = sha256.New
	} else {
		h = md5.New //nolint:gosec // test client
	}
	sum := func(s string) string {
		x := h()
		x.Write([]byte(s))
		return hex.EncodeToString(x.Sum(nil))
	}
	ncs, cnonce := fmt.Sprintf("%08x", nc), "abcdef"
	ha1 := sum(user + ":" + params["realm"] + ":" + pass)
	ha2 := sum(method + ":" + uri)
	resp := sum(strings.Join([]string{ha1, params["nonce"], ncs, cnonce, "auth", ha2}, ":"))
	return fmt.Sprintf(`Digest username=%q, realm=%q, nonce=%q, uri=%q, algorithm=%s, qop=auth, nc=%s, cnonce=%q, response=%q, opaque="davtest"`,
		user, params["realm"], params["nonce"], uri, params["algorithm"], ncs, cnonce, resp)
}

func TestDigestAuth(t *testing.T) {
	t.Parallel()
	for _, alg := range []string{"MD5", "SHA-256"} {
		t.Run(alg, func(t *testing.T) {
			t.Parallel()
			s := davtest.NewServer(t, tree(), &davtest.Options{Auth: davtest.AuthDigest, DigestAlgorithm: alg})
			u := s.URL() + "a.txt"
			resp, _ := send(t, "GET", u, nil, "")
			ch := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != 401 || !strings.Contains(ch, "algorithm="+alg) || !strings.Contains(ch, `qop="auth"`) {
				t.Fatalf("challenge = %d %q", resp.StatusCode, ch)
			}
			get := func(method string, h string) *http.Response {
				r, _ := send(t, method, u, map[string]string{"Authorization": h}, "")
				return r
			}
			if r := get("GET", digestHeader(t, ch, "GET", "/a.txt", "user", "secret", 1)); r.StatusCode != 200 {
				t.Errorf("valid digest = %d", r.StatusCode)
			}
			// Replaying the nonce count is stale; a fresh count works.
			r := get("GET", digestHeader(t, ch, "GET", "/a.txt", "user", "secret", 1))
			if r.StatusCode != 401 || !strings.Contains(r.Header.Get("WWW-Authenticate"), "stale=true") {
				t.Errorf("replayed nc = %d %q, want 401 stale", r.StatusCode, r.Header.Get("WWW-Authenticate"))
			}
			if r := get("GET", digestHeader(t, ch, "GET", "/a.txt", "user", "secret", 2)); r.StatusCode != 200 {
				t.Errorf("nc 2 = %d, want 200", r.StatusCode)
			}
			for name, h := range map[string]string{
				"wrong password": digestHeader(t, ch, "GET", "/a.txt", "user", "nope", 3),
				"wrong uri":      digestHeader(t, ch, "GET", "/b.txt", "user", "secret", 4),
				"wrong user":     digestHeader(t, ch, "GET", "/a.txt", "eve", "secret", 5),
				"basic":          "Basic dXNlcjpzZWNyZXQ=",
				"garbage":        "Digest nc=zz, noequals",
			} {
				if r := get("GET", h); r.StatusCode != 401 {
					t.Errorf("%s = %d, want 401", name, r.StatusCode)
				}
			}
			// Unknown nonce: stale. The fault invalidates a good one.
			s.Faults().Add(davtest.Fault{Kind: davtest.FaultStaleNonce})
			r = get("GET", digestHeader(t, ch, "GET", "/a.txt", "user", "secret", 9))
			if r.StatusCode != 401 || !strings.Contains(r.Header.Get("WWW-Authenticate"), "stale=true") {
				t.Errorf("after FaultStaleNonce = %d %q", r.StatusCode, r.Header.Get("WWW-Authenticate"))
			}
			// The fresh challenge works.
			ch2 := r.Header.Get("WWW-Authenticate")
			if r := get("GET", digestHeader(t, ch2, "GET", "/a.txt", "user", "secret", 1)); r.StatusCode != 200 {
				t.Errorf("fresh nonce = %d, want 200", r.StatusCode)
			}
		})
	}
}

func TestConcurrentUpdateAndRequests(t *testing.T) {
	t.Parallel()
	fsys := tree()
	s := davtest.NewServer(t, fsys, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 20 {
			s.Update(func() {
				fsys[fmt.Sprintf("n%d", i)] = &fstest.MapFile{Data: []byte("x"), ModTime: modTime}
			})
		}
	}()
	for range 20 {
		propfind(t, s.URL(), "", "1", "")
	}
	<-done
	if got := propfind(t, s.URL(), "", "1", ""); len(got) < 21 {
		t.Errorf("after updates: %d entries", len(got))
	}
}
func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
