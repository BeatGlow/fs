package nfs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"

	pfs "personal/fs"
	"personal/fs/nfs/internal/proto"
)

func TestWithOptionsSetFields(t *testing.T) {
	t.Parallel()
	dialer := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tests := []struct {
		name string
		opt  Option
		want Options
	}{
		{"versions", WithVersions("4.1", "4.0"), Options{Versions: []string{"4.1", "4.0"}}},
		{"identity", WithIdentity(1, 2, 3, 4), Options{UID: 1, GID: 2, GIDs: []uint32{3, 4}}},
		{"identity without groups", WithIdentity(1, 2), Options{UID: 1, GID: 2}},
		{"anonymous", WithAnonymous(), Options{Anonymous: true}},
		{"timeouts", WithTimeouts(time.Second, 2*time.Second, 3*time.Second),
			Options{DialTimeout: time.Second, CallTimeout: 2 * time.Second, RetryTimeout: 3 * time.Second}},
		{"limits", WithLimits(5, 6), Options{MaxOpenFiles: 5, MaxInFlight: 6}},
		{"sizes", WithSizes(7, 8), Options{MaxReadSize: 7, MaxRecordSize: 8}},
		{"max read file", WithMaxReadFile(9), Options{MaxReadFile: 9}},
		{"read-ahead", WithReadAhead(-1), Options{ReadAhead: -1}},
		{"dialer", WithDialer(dialer), Options{Dialer: dialer}},
		{"logger", WithLogger(logger), Options{Logger: logger}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got Options
			got.apply([]Option{tt.opt, nil})
			if !slices.Equal(got.Versions, tt.want.Versions) || !slices.Equal(got.GIDs, tt.want.GIDs) ||
				got.UID != tt.want.UID || got.GID != tt.want.GID || got.Anonymous != tt.want.Anonymous ||
				got.DialTimeout != tt.want.DialTimeout || got.CallTimeout != tt.want.CallTimeout || got.RetryTimeout != tt.want.RetryTimeout ||
				got.MaxOpenFiles != tt.want.MaxOpenFiles || got.MaxInFlight != tt.want.MaxInFlight ||
				got.MaxReadSize != tt.want.MaxReadSize || got.MaxReadFile != tt.want.MaxReadFile || got.MaxRecordSize != tt.want.MaxRecordSize ||
				got.ReadAhead != tt.want.ReadAhead || (got.Dialer == nil) != (tt.want.Dialer == nil) || got.Logger != tt.want.Logger {
				t.Errorf("options = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestWithOptionsCopyTheirArguments(t *testing.T) {
	t.Parallel()
	versions := []string{"4.2"}
	gids := []uint32{9}
	var o Options
	o.apply([]Option{WithVersions(versions...), WithIdentity(1, 1, gids...)})
	versions[0], gids[0] = "4.0", 0
	if o.Versions[0] != "4.2" || o.GIDs[0] != 9 {
		t.Errorf("options changed with the caller's slices: %v %v", o.Versions, o.GIDs)
	}
}

// capture returns a backend dialer that records the config it was given.
func capture(got *proto.Config) backendDialer {
	inner := dialFake(newFake(), "4.0", "4.1", "4.2")
	return func(ctx context.Context, c proto.Config, v string) (proto.Backend, error) {
		*got = c
		return inner(ctx, c, v)
	}
}

func TestOpenOptionPrecedence(t *testing.T) {
	t.Parallel()
	u := mustURL(t, "nfs://host/export?timeout=5s&maxopen=3&uid=7&gid=8&retrytimeout=20s")
	var cfg pfs.OpenConfig
	for _, o := range []pfs.OpenOption{
		WithTimeouts(0, 9*time.Second, 0), // overrides the URL's timeout=5s only
		WithIdentity(100, 101),            // overrides uid and gid from the URL
		WithIdentity(200, 201, 5),         // the later option wins over the earlier
		WithLimits(0, 4),                  // maxinflight only; maxopen=3 from the URL stays
	} {
		o.ApplyOpen(&cfg)
	}
	var got proto.Config
	fsys, err := openConfig(t.Context(), u, &cfg, capture(&got))
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.(io.Closer).Close() //nolint:errcheck // test
	if got.CallTimeout != 9*time.Second {
		t.Errorf("CallTimeout = %v, want the option's 9s over the URL's 5s", got.CallTimeout)
	}
	if got.RetryTimeout != 20*time.Second {
		t.Errorf("RetryTimeout = %v, want the URL's 20s: a zero argument of WithTimeouts leaves the field alone", got.RetryTimeout)
	}
	if got.UID != 200 || got.GID != 201 || !slices.Equal(got.GIDs, []uint32{5}) {
		t.Errorf("identity = %d/%d %v, want the last option's 200/201 [5]", got.UID, got.GID, got.GIDs)
	}
	if got.MaxInFlight != 4 || got.MaxOpenFiles != 3 {
		t.Errorf("MaxInFlight = %d, MaxOpenFiles = %d, want 4 and the URL's 3", got.MaxInFlight, got.MaxOpenFiles)
	}
}

// TestGroupedOptionsZeroLeavesFieldUnchanged checks that a zero argument of
// WithTimeouts, WithLimits and WithSizes keeps what an earlier option set,
// as in packages http and webdav.
func TestGroupedOptionsZeroLeavesFieldUnchanged(t *testing.T) {
	t.Parallel()
	var o Options
	o.apply([]Option{
		WithTimeouts(time.Second, 2*time.Second, 3*time.Second),
		WithLimits(5, 6),
		WithSizes(7, 8),
		WithTimeouts(0, 20*time.Second, 0),
		WithLimits(0, 60),
		WithSizes(70, 0),
		WithTimeouts(0, 0, 0),
		WithLimits(0, 0),
		WithSizes(0, 0),
	})
	want := Options{
		DialTimeout: time.Second, CallTimeout: 20 * time.Second, RetryTimeout: 3 * time.Second,
		MaxOpenFiles: 5, MaxInFlight: 60,
		MaxReadSize: 70, MaxRecordSize: 8,
	}
	if o.DialTimeout != want.DialTimeout || o.CallTimeout != want.CallTimeout || o.RetryTimeout != want.RetryTimeout ||
		o.MaxOpenFiles != want.MaxOpenFiles || o.MaxInFlight != want.MaxInFlight ||
		o.MaxReadSize != want.MaxReadSize || o.MaxRecordSize != want.MaxRecordSize {
		t.Errorf("options = %+v, want %+v", o, want)
	}
}

func TestOpenURLAloneAndOptionsAlone(t *testing.T) {
	t.Parallel()
	var got proto.Config
	u := mustURL(t, "nfs://host/export?timeout=5s&maxopen=3")
	f, err := openConfig(t.Context(), u, &pfs.OpenConfig{}, capture(&got))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.(io.Closer).Close()
	if got.CallTimeout != 5*time.Second || got.MaxOpenFiles != 3 {
		t.Errorf("URL values lost: CallTimeout %v, MaxOpenFiles %d", got.CallTimeout, got.MaxOpenFiles)
	}
	var cfg pfs.OpenConfig
	WithAnonymous().ApplyOpen(&cfg)
	f, err = openConfig(t.Context(), mustURL(t, "nfs://host/export"), &cfg, capture(&got))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.(io.Closer).Close()
	if !got.Anonymous {
		t.Error("WithAnonymous had no effect")
	}
}

func TestOpenLoggerFromConfig(t *testing.T) {
	t.Parallel()
	l := slog.New(slog.NewTextHandler(io.Discard, nil))
	var got proto.Config
	f, err := openConfig(t.Context(), mustURL(t, "nfs://host/export"), &pfs.OpenConfig{Logger: l}, capture(&got))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.(io.Closer).Close()
	if got.Logger != l {
		t.Error("the logger of fs.WithLogger did not reach the backend")
	}
	l2 := slog.New(slog.NewTextHandler(io.Discard, nil))
	var cfg pfs.OpenConfig
	cfg.Logger = l
	WithLogger(l2).ApplyOpen(&cfg)
	f, err = openConfig(t.Context(), mustURL(t, "nfs://host/export"), &cfg, capture(&got))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.(io.Closer).Close()
	if got.Logger != l2 {
		t.Error("nfs.WithLogger should win over fs.WithLogger")
	}
}

func TestOpenRejectsForeignOptionValue(t *testing.T) {
	t.Parallel()
	var cfg pfs.OpenConfig
	cfg.AddProtocolOption(42, "nfs")
	if _, err := openConfig(t.Context(), mustURL(t, "nfs://host/export"), &cfg, nil); err == nil {
		t.Error("an option value of the wrong type was accepted")
	}
}

// otherKind is an option meant for http.
type otherKind struct{}

func (otherKind) ApplyOpen(c *pfs.OpenConfig) { c.AddProtocolOption("x", "http") }

func TestOpenRejectsOptionOfAnotherKind(t *testing.T) {
	t.Parallel()
	_, err := pfs.Open(t.Context(), "nfs://host/export", otherKind{})
	if !errors.Is(err, pfs.ErrOptionKind) {
		t.Errorf("Open error = %v, want ErrOptionKind", err)
	}
}

func TestDialOptionsFromWith(t *testing.T) {
	t.Parallel()
	f := newFake()
	var got proto.Config
	d := func(ctx context.Context, c proto.Config, v string) (proto.Backend, error) {
		got = c
		return dialFake(f, "4.1")(ctx, c, v)
	}
	fsys, err := Dial(t.Context(), "host", "/export", WithVersions("4.1"), WithIdentity(3, 4), WithLimits(2, 0), withBackend(d))
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close() //nolint:errcheck // test
	if fsys.Version() != "4.1" || got.UID != 3 || got.GID != 4 || got.MaxOpenFiles != 2 {
		t.Errorf("Version %s, config %+v", fsys.Version(), got)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
