package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/httpx/statetest"
	"github.com/BeatGlow/fs/internal/statex"
)

// stateClient returns a client that reports to the returned recorder.
func stateClient(t *testing.T, cfg Config) (*Client, *statetest.Recorder) {
	t.Helper()
	c := newTestClient(t, cfg)
	rec := statetest.NewRecorder()
	r := statex.New(rec.Record)
	c.SetState(r)
	t.Cleanup(r.Close)
	return c, rec
}

func TestClientStateOutcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status int
		want   []fs.State
	}{
		{"ok", http.StatusOK, []fs.State{fs.StateConnected}},
		{"not found", http.StatusNotFound, []fs.State{fs.StateConnected}},
		{"forbidden", http.StatusForbidden, []fs.State{fs.StateConnected}},
		{"unauthorized without credentials", http.StatusUnauthorized, []fs.State{fs.StateAuthRequired}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tt.status) }))
			t.Cleanup(srv.Close)
			c, rec := stateClient(t, Config{})
			if _, _, err := do(t, c, newReq(t, http.MethodGet, srv.URL, "")); err != nil {
				t.Fatal(err)
			}
			rec.Settled(t, tt.want...)
		})
	}
}

func TestClientStateServerStops(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	fl := &statetest.Flaky{}
	c, rec := stateClient(t, Config{Transport: fl, RetryTimeout: -1})
	get := func() error {
		_, _, err := do(t, c, newReq(t, http.MethodGet, srv.URL, ""))
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	fl.Down.Store(true)
	if err := get(); err == nil {
		t.Fatal("request to a stopped server succeeded")
	}
	rec.Settled(t, fs.StateConnected, fs.StateUnreachable)
	fl.Down.Store(false)
	if err := get(); err != nil {
		t.Fatal(err)
	}
	rec.Settled(t, fs.StateConnected, fs.StateUnreachable, fs.StateConnected)
}

func TestClientStateRetryReportsOnce(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	fl := &statetest.Flaky{}
	fl.Reset.Store(2)
	c, rec := stateClient(t, Config{Transport: fl})
	if _, _, err := do(t, c, newReq(t, http.MethodGet, srv.URL, "")); err != nil {
		t.Fatal(err)
	}
	if got := fl.Calls.Load(); got != 3 {
		t.Fatalf("%d attempts, want 3", got)
	}
	// Two failed attempts then a success: only the outcome is reported.
	rec.Settled(t, fs.StateConnected)
}

func TestClientStateRetriesGiveUp(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	fl := &statetest.Flaky{}
	fl.Reset.Store(1000)
	c, rec := stateClient(t, Config{Transport: fl, RetryTimeout: 300 * time.Millisecond})
	if _, _, err := do(t, c, newReq(t, http.MethodGet, srv.URL, "")); err == nil {
		t.Fatal("request succeeded")
	}
	rec.Settled(t, fs.StateUnreachable)
}

func TestClientStateCancelledReportsNothing(t *testing.T) {
	t.Parallel()
	fl := &statetest.Flaky{}
	fl.Hang.Store(true)
	c, rec := stateClient(t, Config{Transport: fl})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		for fl.Calls.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	req := newReq(t, http.MethodGet, "http://example.invalid/", "")
	if _, err := c.Do(ctx, req); err == nil {
		t.Fatal("Do succeeded")
	}
	rec.Settled(t)
}

func TestClientStateTrust(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	c, rec := stateClient(t, Config{RetryTimeout: -1})
	_, _, err := do(t, c, newReq(t, http.MethodGet, srv.URL, ""))
	if fs.Classify(err) != fs.ClassTrust {
		t.Fatalf("err = %v", err)
	}
	rec.Settled(t, fs.StateTrustRequired)
}

func TestClientStateRefusedLogin(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	creds := fs.CredentialsFunc(func(context.Context, fs.CredentialRequest) (fs.Credentials, error) {
		return fs.Credentials{Username: "u", Password: "wrong"}, nil
	})
	u, _ := url.Parse(srv.URL)
	c, rec := stateClient(t, Config{Auth: &Auth{URL: u, Credentials: creds, AllowInsecureAuth: true}})
	_, _, err := do(t, c, newReq(t, http.MethodGet, srv.URL, ""))
	if !errors.Is(err, fs.ErrAuth) {
		t.Fatalf("err = %v", err)
	}
	rec.Settled(t, fs.StateAuthRequired)
}

func TestClientPing(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	fl := &statetest.Flaky{}
	c, rec := stateClient(t, Config{Transport: fl, RetryTimeout: -1})
	ping := func(path string, timeout time.Duration) error {
		u, _ := url.Parse(srv.URL + path)
		return c.Ping(nil, http.MethodHead, u, timeout) //nolint:staticcheck // nil ctx is valid
	}
	if err := ping("/", time.Second); err != nil {
		t.Fatalf("405 is an answer: %v", err)
	}
	if err := ping("/denied", time.Second); !errors.Is(err, fs.ErrAuth) {
		t.Fatalf("401: err = %v", err)
	}
	fl.Hang.Store(true)
	start := time.Now()
	if err := ping("/", 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hung server: err = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Ping took %v", d)
	}
	rec.Settled(t, fs.StateConnected, fs.StateAuthRequired, fs.StateUnreachable)
}

func TestRangeReaderStateCut(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		steps []step
		want  []fs.State
	}{
		{"recovers", []step{{cut: true, after: 100}}, []fs.State{fs.StateConnected}},
		{"cut twice", []step{{cut: true, after: 100}, {cut: true, after: 20}}, []fs.State{fs.StateConnected, fs.StateUnreachable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				base, tr := memServer(t, &stepServer{steps: tt.steps})
				c, rec := stateClient(t, Config{Transport: tr})
				u, _ := url.Parse(base + "/file")
				r := NewRangeReader(c, u, int64(len(rangeData)), Validator{ETag: `"v1"`})
				_, err := r.ReadAt(make([]byte, 1000), 0)
				if (err != nil) != (len(tt.want) == 2) {
					t.Fatalf("err = %v", err)
				}
				synctest.Wait()
				if got := rec.Snapshot(); !slices.Equal(got, tt.want) {
					t.Errorf("states = %v, want %v", got, tt.want)
				}
			})
		})
	}
}

func TestFailState(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  error
		want fs.State
	}{
		{fs.ErrAuth, fs.StateAuthRequired},
		{fs.ErrUntrusted, fs.StateTrustRequired},
		{io.ErrUnexpectedEOF, fs.StateUnreachable},
		{fs.ErrNotExist, fs.StateUnreachable},
	}
	for _, tt := range tests {
		if got := FailState(tt.err); got != tt.want {
			t.Errorf("FailState(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}
