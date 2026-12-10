package webdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	gofs "io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/webdav/internal/davtest"
)

// syncFS serves a mutable tree through davtest.
func syncFS(t *testing.T, so *davtest.Options, opts ...fs.OpenOption) (*FS, *davtest.Server, fstest.MapFS) {
	t.Helper()
	tree := fakeTree()
	if so == nil {
		so = &davtest.Options{}
	}
	so.Prefix = "/dav"
	srv := davtest.NewServer(t, tree, so)
	f, err := Dial(context.Background(), srv.URL(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, srv, tree
}

func names(ents []gofs.DirEntry) []string {
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestChangesDelta(t *testing.T) {
	t.Parallel()
	f, srv, tree := syncFS(t, nil)
	ctx := context.Background()
	full, err := f.Changes(ctx, ".", "")
	if err != nil {
		t.Fatal(err)
	}
	if !full.Full || full.Token == "" || len(full.Removed) != 0 {
		t.Fatalf("initial = %+v", full)
	}
	if got := strings.Join(names(full.Changed), "|"); got != "a.txt|big.bin|has space|music|plus+and%pct.txt" {
		t.Errorf("initial members = %s", got)
	}
	if fi, _ := full.Changed[0].Info(); fi.Size() != 10 || fs.Version(fi) == "" {
		t.Errorf("entry info = %v", fi)
	}

	same, err := f.Changes(ctx, ".", full.Token)
	if err != nil || same.Full || len(same.Changed) != 0 || len(same.Removed) != 0 || same.Token != full.Token {
		t.Errorf("no change = %+v %v", same, err)
	}

	srv.Update(func() {
		tree["new.txt"] = &fstest.MapFile{Data: []byte("new"), ModTime: fakeMod}
		tree["a.txt"] = &fstest.MapFile{Data: []byte("changed!"), ModTime: fakeMod}
		delete(tree, "plus+and%pct.txt")
	})
	d, err := f.Changes(ctx, ".", full.Token)
	if err != nil {
		t.Fatal(err)
	}
	if d.Full || d.Token == full.Token {
		t.Errorf("delta = %+v", d)
	}
	if got := strings.Join(names(d.Changed), "|"); got != "a.txt|new.txt" {
		t.Errorf("changed = %s", got)
	}
	if fi, _ := d.Changed[0].Info(); fi.Size() != 8 {
		t.Errorf("a.txt size = %d", fi.Size())
	}
	if !slices.Equal(d.Removed, []string{"plus+and%pct.txt"}) {
		t.Errorf("removed = %v", d.Removed)
	}
}

func TestChangesSubdirectoryNames(t *testing.T) {
	t.Parallel()
	f, srv, tree := syncFS(t, nil)
	full, err := f.Changes(context.Background(), "music", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names(full.Changed), "|"); got != "Björk #1.flac|empty|sub" {
		t.Errorf("members = %s", got)
	}
	srv.Update(func() { delete(tree, "music/Björk #1.flac") })
	d, err := f.Changes(context.Background(), "music", full.Token)
	if err != nil || !slices.Equal(d.Removed, []string{"Björk #1.flac"}) || len(d.Changed) != 0 {
		t.Errorf("delta = %+v %v", d, err)
	}
}

func TestChangesProbeIsCached(t *testing.T) {
	t.Parallel()
	f, srv, _ := syncFS(t, nil)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := f.Changes(ctx, ".", ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.Changes(ctx, "music", ""); err != nil {
		t.Fatal(err)
	}
	st := srv.Stats()
	// Dial sends OPTIONS only. One probe for the root, one for music.
	if st.Methods["PROPFIND"] != 2 || st.Methods["REPORT"] != 4 {
		t.Errorf("methods = %v", st.Methods)
	}
}

func TestChangesUnsupported(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		so   *davtest.Options
		opts []fs.OpenOption
		want int // PROPFIND requests expected
	}{
		{"server without the report", &davtest.Options{NoSync: true}, nil, 1},
		{"disabled by option", nil, []fs.OpenOption{WithNoSync()}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, srv, _ := syncFS(t, tc.so, tc.opts...)
			_, err := f.Changes(context.Background(), ".", "")
			if !errors.Is(err, ErrSyncUnsupported) || !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("err = %v", err)
			}
			st := srv.Stats()
			if st.Methods["REPORT"] != 0 || st.Methods["PROPFIND"] != tc.want {
				t.Errorf("methods = %v", st.Methods)
			}
		})
	}
}

func TestChangesExpiredTokenFallsBackToFull(t *testing.T) {
	t.Parallel()
	f, srv, _ := syncFS(t, nil)
	ctx := context.Background()
	first, err := f.Changes(ctx, ".", "")
	if err != nil {
		t.Fatal(err)
	}
	// The next REPORT, the one with the old token, is rejected once.
	srv.Faults().Add(davtest.Fault{Kind: davtest.FaultExpireSyncToken, Count: 1})
	cs, err := f.Changes(ctx, ".", first.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !cs.Full || len(cs.Changed) != 5 || cs.Token == "" {
		t.Errorf("fallback = %+v", cs)
	}
	// A token the server never issued behaves the same way.
	cs, err = f.Changes(ctx, ".", "urn:davtest:sync:99999")
	if err != nil || !cs.Full {
		t.Errorf("bogus token = %+v %v", cs, err)
	}
	// The probe ran again before starting over.
	if n := srv.Stats().Methods["PROPFIND"]; n != 3 {
		t.Errorf("PROPFINDs = %d, want 3 (initial probe, two re-probes)", n)
	}
}

func TestChangesExpiredEverywhereFails(t *testing.T) {
	t.Parallel()
	f, srv, _ := syncFS(t, nil)
	srv.Faults().Add(davtest.Fault{Kind: davtest.FaultExpireSyncToken, Count: -1})
	if _, err := f.Changes(context.Background(), ".", "urn:davtest:sync:1"); err == nil {
		t.Error("want an error when even a full sync is refused")
	}
}

func TestChangesTruncatedReplyIsRepeated(t *testing.T) {
	t.Parallel()
	f, srv, tree := syncFS(t, &davtest.Options{SyncLimit: 2})
	ctx := context.Background()
	full, err := f.Changes(ctx, ".", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Changed) != 5 || !full.Full {
		t.Fatalf("full = %d members, Full=%v", len(full.Changed), full.Full)
	}
	if n := srv.Stats().Methods["REPORT"]; n != 3 {
		t.Errorf("REPORTs = %d, want 3 for 5 members at 2 per reply", n)
	}
	srv.Update(func() {
		for i := 0; i < 5; i++ {
			tree[fmt.Sprintf("n%d.txt", i)] = &fstest.MapFile{Data: []byte("x"), ModTime: fakeMod}
		}
		delete(tree, "a.txt")
	})
	d, err := f.Changes(ctx, ".", full.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names(d.Changed), "|"); got != "n0.txt|n1.txt|n2.txt|n3.txt|n4.txt" || !slices.Equal(d.Removed, []string{"a.txt"}) {
		t.Errorf("delta = %v removed %v", got, d.Removed)
	}
}

func TestChangesOCFileID(t *testing.T) {
	t.Parallel()
	f, _, _ := syncFS(t, &davtest.Options{OC: true}, WithExtensions("oc"))
	cs, err := f.Changes(context.Background(), ".", "")
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := cs.Changed[0].Info()
	if id, ok := fs.FileID(fi); !ok || id == "" {
		t.Errorf("FileID = %q %v", id, ok)
	}
	plain, _, _ := syncFS(t, &davtest.Options{OC: true})
	cs, _ = plain.Changes(context.Background(), ".", "")
	fi, _ = cs.Changed[0].Info()
	if _, ok := fs.FileID(fi); ok {
		t.Error("FileID without the extension")
	}
}

func TestChangesErrors(t *testing.T) {
	t.Parallel()
	f, srv, _ := syncFS(t, nil)
	ctx := context.Background()
	for _, name := range []string{"/x", "a/../b", ""} {
		if _, err := f.Changes(ctx, name, ""); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("Changes(%q) = %v", name, err)
		}
	}
	if _, err := f.Changes(ctx, "nope", ""); !errors.Is(err, gofs.ErrNotExist) {
		t.Errorf("missing dir: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.Changes(canceled, ".", ""); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	if _, err := f.Changes(ctx, "a.txt", ""); err == nil {
		t.Error("Changes on a file succeeded")
	}
	srv.Faults().Add(davtest.Fault{Kind: davtest.FaultStatus, Method: "REPORT", Status: 500, Count: -1})
	if _, err := f.Changes(ctx, ".", ""); err == nil {
		t.Error("500 accepted")
	}
	_ = f.Close()
	if _, err := f.Changes(ctx, ".", ""); !errors.Is(err, gofs.ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
}

// report serves a canned answer to sync-collection and supported-report-set.
func reportServer(t *testing.T, reply func(w http.ResponseWriter, n int)) *FS {
	t.Helper()
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("DAV", "1")
		case "PROPFIND":
			multistatus(w, msHead+entry("/dav/", `<D:supported-report-set><D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report></D:supported-report-set>`)+msTail)
		case "REPORT":
			n++
			reply(w, n)
		}
	}))
	t.Cleanup(srv.Close)
	f, err := Dial(context.Background(), srv.URL+"/dav/", WithRetryTimeout(-1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestChangesHostileReplies(t *testing.T) {
	t.Parallel()
	removed := func(href string) string {
		return `<D:response><D:href>` + href + `</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>`
	}
	tests := []struct {
		name    string
		reply   func(w http.ResponseWriter, n int)
		wantErr string
		check   func(t *testing.T, cs *ChangeSet)
	}{
		{"no token", func(w http.ResponseWriter, _ int) { multistatus(w, msHead+msTail) }, "no sync-token", nil},
		{"truncated without progress", func(w http.ResponseWriter, _ int) {
			multistatus(w, msHead+`<D:response><D:href>/dav/</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response><D:sync-token>t1</D:sync-token>`+msTail)
		}, "", nil},
		{"filters odd hrefs", func(w http.ResponseWriter, _ int) {
			multistatus(w, msHead+entry("/dav/", dirProps)+entry("/dav/ok.txt", fileProps("1"))+entry("/dav/deep/x.txt", fileProps("1"))+
				entry("/elsewhere/x", fileProps("1"))+removed("/dav/gone.txt")+removed("/dav/a/b")+`<D:sync-token>t9</D:sync-token>`+msTail)
		}, "", func(t *testing.T, cs *ChangeSet) {
			if cs.Token != "t9" || len(cs.Changed) != 1 || cs.Changed[0].Name() != "ok.txt" || !slices.Equal(cs.Removed, []string{"gone.txt"}) {
				t.Errorf("cs = %+v", cs)
			}
		}},
		{"changed after removed in a later round wins", func(w http.ResponseWriter, n int) {
			switch n {
			case 1:
				multistatus(w, msHead+removed("/dav/x")+`<D:response><D:href>/dav/</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response><D:sync-token>t1</D:sync-token>`+msTail)
			default:
				multistatus(w, msHead+entry("/dav/x", fileProps("2"))+`<D:sync-token>t2</D:sync-token>`+msTail)
			}
		}, "", func(t *testing.T, cs *ChangeSet) {
			if cs.Token != "t2" || len(cs.Changed) != 1 || len(cs.Removed) != 0 {
				t.Errorf("cs = %+v", cs)
			}
		}},
		{"unsupported-report precondition", func(w http.ResponseWriter, _ int) {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`<D:error xmlns:D="DAV:"><D:supported-report/></D:error>`))
		}, "unsupported", nil},
		{"malformed", func(w http.ResponseWriter, _ int) { multistatus(w, "<nope>") }, "multistatus", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := reportServer(t, tc.reply)
			cs, err := f.Changes(context.Background(), ".", "")
			if tc.name == "truncated without progress" {
				if err == nil || !strings.Contains(err.Error(), "no progress") {
					t.Errorf("err = %v", err)
				}
				return
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			tc.check(t, cs)
		})
	}
}

func TestChangesNeverEndingTruncation(t *testing.T) {
	t.Parallel()
	f := reportServer(t, func(w http.ResponseWriter, n int) {
		multistatus(w, msHead+`<D:response><D:href>/dav/</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response><D:sync-token>t`+fmt.Sprint(n)+`</D:sync-token>`+msTail)
	})
	if _, err := f.Changes(context.Background(), ".", ""); err == nil || !strings.Contains(err.Error(), "still truncated") {
		t.Errorf("err = %v", err)
	}
}

func TestChangesProbeFailure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			w.Header().Set("DAV", "1")
			return
		}
		w.WriteHeader(403)
	}))
	defer srv.Close()
	f, err := Dial(context.Background(), srv.URL+"/dav/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Changes(context.Background(), ".", ""); !errors.Is(err, gofs.ErrPermission) {
		t.Errorf("err = %v", err)
	}
}

// rawSyncServer answers the probe like a sync-capable server and passes
// each REPORT to report, which returns the multistatus body. It returns the
// collection URL and the REPORT counter.
func rawSyncServer(t *testing.T, report func(n int) string) (string, *atomic.Int32) {
	t.Helper()
	var reports atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		switch r.Method {
		case "OPTIONS":
			w.Header().Set("DAV", "1")
		case "PROPFIND":
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = io.WriteString(w, `<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/</D:href><D:propstat><D:prop>`+
				`<D:supported-report-set><D:supported-report><D:report><D:sync-collection/></D:report></D:supported-report></D:supported-report-set>`+
				`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>`)
		case "REPORT":
			n := int(reports.Add(1))
			w.WriteHeader(http.StatusMultiStatus)
			_, _ = io.WriteString(w, report(n))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/dav/", &reports
}

// truncatedReply is a multistatus cut short by a 507 marker, with token tok
// and pad bytes of XML comment that the decoder skips.
func truncatedReply(tok string, pad int) string {
	return `<D:multistatus xmlns:D="DAV:"><!--` + strings.Repeat("x", pad) + `-->` +
		`<D:response><D:href>/dav/</D:href><D:status>HTTP/1.1 507 Insufficient Storage</D:status></D:response>` +
		`<D:sync-token>` + tok + `</D:sync-token></D:multistatus>`
}

func dialRaw(t *testing.T, url string, opts ...fs.OpenOption) *FS {
	t.Helper()
	f, err := Dial(context.Background(), url, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// TestChangesTotalMembersBounded is the M4 regression: MaxEntries limits what
// Changes collects over all rounds, not only one reply.
func TestChangesTotalMembersBounded(t *testing.T) {
	t.Parallel()
	f, _, _ := syncFS(t, &davtest.Options{SyncLimit: 1}, WithListingLimits(0, 3, 0))
	_, err := f.Changes(context.Background(), ".", "")
	if !errors.Is(err, errSyncTooLarge) {
		t.Fatalf("err = %v, want errSyncTooLarge for 5 members with MaxEntries 3", err)
	}
}

// TestChangesTotalBytesBounded: replies that each fit MaxResponseBytes but
// never end stop at 4x that budget, long before 64 rounds.
func TestChangesTotalBytesBounded(t *testing.T) {
	t.Parallel()
	const maxResp = 64 << 10
	url, reports := rawSyncServer(t, func(n int) string { return truncatedReply(fmt.Sprintf("t%d", n), maxResp/2) })
	f := dialRaw(t, url, WithListingLimits(maxResp, 0, 0))
	_, err := f.Changes(context.Background(), ".", "")
	if !errors.Is(err, errSyncTooLarge) {
		t.Fatalf("err = %v, want errSyncTooLarge", err)
	}
	if n := reports.Load(); n > 9 {
		t.Errorf("REPORTs = %d, want at most 9 (budget 4 x %d, replies of %d)", n, maxResp, maxResp/2)
	}
}

// TestChangesTokenCycle: a server that moves between two tokens forever is
// refused at the first repeat.
func TestChangesTokenCycle(t *testing.T) {
	t.Parallel()
	url, reports := rawSyncServer(t, func(n int) string { return truncatedReply([]string{"A", "B"}[n%2], 0) })
	f := dialRaw(t, url)
	_, err := f.Changes(context.Background(), ".", "")
	if err == nil || !strings.Contains(err.Error(), "no progress") {
		t.Fatalf("err = %v, want a no-progress error", err)
	}
	if n := reports.Load(); n > 3 {
		t.Errorf("REPORTs = %d, want at most 3", n)
	}
}
