package smb

import (
	"context"
	"errors"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/urlopt"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

func TestDecodeURLParameters(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
		want  Options
		err   string
	}{
		{name: "empty"},
		{
			name:  "everything",
			query: "user=bob&domain=HOME&vers=3.0,3.1.1&sign=true&encrypt=off&client=PLAYER&dialtimeout=3s&timeout=4s&dirbuf=8192&maxreadfile=2048&maxinflight=8&maxopen=9&rsize=131072&readahead=-1&hidden=true&retrytimeout=-1s&keepalive=10s&maxentries=50",
			want: Options{User: "bob", Domain: "HOME", Dialects: []string{"3.0", "3.1.1"}, RequireSigning: true, Encryption: EncryptOff, ClientName: "PLAYER",
				DialTimeout: 3 * time.Second, CallTimeout: 4 * time.Second, DirBuffer: 8192, MaxReadFile: 2048,
				MaxInFlight: 8, MaxOpenFiles: 9, ReadSize: 128 << 10, ReadAhead: -1, HiddenShares: true,
				RetryTimeout: -time.Second, KeepAlive: 10 * time.Second, MaxEntries: 50},
		},
		{name: "repeated vers", query: "vers=2.1&vers=3.0", want: Options{Dialects: []string{"2.1", "3.0"}}},
		{name: "unknown parameter", query: "bogus=1", err: "bogus"},
		{name: "repeated parameter", query: "timeout=1s&timeout=2s", err: "timeout"},
		{name: "bad duration", query: "timeout=soon", err: "timeout"},
		{name: "bad bool", query: "sign=maybe", err: "sign"},
		{name: "unsigned", query: "unsigned=true", want: Options{AllowUnsigned: true}},
		{name: "encrypt on", query: "encrypt=on", want: Options{Encryption: EncryptOn}},
		{name: "encrypt auto", query: "encrypt=auto", want: Options{Encryption: EncryptAuto}},
		{name: "bad encryption mode", query: "encrypt=true", err: "encrypt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q, err := url.ParseQuery(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			var got Options
			err = urlopt.Decode(&got, q)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func apply(opts ...Option) Options {
	var o Options
	for _, f := range opts {
		f(&o)
	}
	return o
}

func TestWithOptions(t *testing.T) {
	t.Parallel()
	dl := func(context.Context, string, string) (net.Conn, error) { return nil, nil }
	o := apply(
		WithUser("u", "D"), WithDialects("2.1"), WithRequireSigning(), WithEncryption(EncryptOn), WithClientName("C"),
		WithTimeouts(time.Second, 2*time.Second, 3*time.Second, -1), WithDirBuffer(4096), WithMaxReadFile(7), WithDialer(dl),
		WithConnLimits(3, 4), WithReadSize(1<<17), WithReadAhead(5), WithHiddenShares(), WithMaxEntries(9), WithAllowUnsigned(),
	)
	if !o.AllowUnsigned {
		t.Error("WithAllowUnsigned did not set AllowUnsigned")
	}
	if o.MaxInFlight != 3 || o.MaxOpenFiles != 4 || o.ReadSize != 1<<17 || o.ReadAhead != 5 || !o.HiddenShares ||
		o.MaxEntries != 9 || o.RetryTimeout != 3*time.Second || o.KeepAlive != -1 {
		t.Errorf("limits = %+v", o)
	}
	if o.User != "u" || o.Domain != "D" || !reflect.DeepEqual(o.Dialects, []string{"2.1"}) || !o.RequireSigning || o.Encryption != EncryptOn ||
		o.ClientName != "C" || o.DialTimeout != time.Second || o.CallTimeout != 2*time.Second ||
		o.DirBuffer != 4096 || o.MaxReadFile != 7 || o.Dialer == nil {
		t.Errorf("options = %+v", o)
	}
	o = apply(WithUser("a", "D"), WithUser("b", ""), WithTimeouts(time.Second, 2*time.Second, time.Minute, time.Second), WithTimeouts(0, 5*time.Second, 0, 0),
		WithConnLimits(3, 4), WithConnLimits(0, 6), WithConnLimits(7, 0))
	if o.User != "b" || o.Domain != "D" || o.DialTimeout != time.Second || o.CallTimeout != 5*time.Second ||
		o.RetryTimeout != time.Minute || o.KeepAlive != time.Second || o.MaxInFlight != 7 || o.MaxOpenFiles != 6 {
		t.Errorf("zero arguments must keep fields: %+v", o)
	}
}

func TestOptionAppliesOnlyToSMB(t *testing.T) {
	t.Parallel()
	if _, err := fs.NewOpenConfig("smb", WithRequireSigning()); err != nil {
		t.Fatalf("smb: %v", err)
	}
	if _, err := fs.NewOpenConfig("nfs", WithRequireSigning()); !errors.Is(err, fs.ErrOptionKind) {
		t.Fatalf("nfs: err = %v, want ErrOptionKind", err)
	}
	var nilOpt Option
	if _, err := fs.NewOpenConfig("nfs", nilOpt); err != nil {
		t.Fatalf("nil option: %v", err)
	}
}

func TestResolvedSigningConflict(t *testing.T) {
	t.Parallel()
	if _, err := (&Options{RequireSigning: true, AllowUnsigned: true}).resolved(); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("RequireSigning with AllowUnsigned: err = %v, want ErrInvalid", err)
	}
}

func TestResolved(t *testing.T) {
	t.Parallel()
	r, err := (&Options{}).resolved()
	if err != nil {
		t.Fatal(err)
	}
	if r.DialTimeout != DefaultDialTimeout || r.CallTimeout != DefaultCallTimeout || r.DirBuffer != DefaultDirBuffer ||
		r.MaxReadFile != DefaultMaxReadFile || r.ClientName == "" || len(r.ClientName) > 15 ||
		r.MaxInFlight != DefaultMaxInFlight || r.MaxOpenFiles != DefaultMaxOpenFiles || r.ReadSize != DefaultReadSize || r.ReadAhead != DefaultReadAhead ||
		r.RetryTimeout != DefaultRetryTimeout || r.KeepAlive != DefaultKeepAlive || r.MaxEntries != DefaultMaxEntries {
		t.Errorf("defaults = %+v", r)
	}
	// A negative RetryTimeout or KeepAlive stays negative: the feature is off.
	if r, err := (&Options{RetryTimeout: -1, KeepAlive: -1}).resolved(); err != nil || r.RetryTimeout != -1 || r.KeepAlive != -1 {
		t.Errorf("off = %+v, %v", r, err)
	}
	if d, err := r.dialects(); err != nil || !reflect.DeepEqual(d, []wire.Dialect{wire.Dialect300, wire.Dialect302, wire.Dialect311}) {
		t.Errorf("default dialects = %v, %v", d, err)
	}
	if d, err := (&Options{Dialects: []string{"2.0.2", " 3.1.1"}}).dialects(); err != nil || !reflect.DeepEqual(d, []wire.Dialect{wire.Dialect202, wire.Dialect311}) {
		t.Errorf("dialects = %v, %v", d, err)
	}
	bad := []Options{
		{DialTimeout: -1},
		{CallTimeout: -time.Second},
		{DirBuffer: 100},
		{DirBuffer: 2 << 20},
		{MaxReadFile: -1},
		{MaxInFlight: -1},
		{MaxInFlight: 257},
		{MaxOpenFiles: -2},
		{MaxOpenFiles: 1<<16 + 1},
		{ReadSize: 4096},
		{ReadSize: 8<<20 + 1},
		{ReadAhead: 64<<20 + 1},
		{MaxEntries: -1},
		{MaxEntries: 1<<24 + 1},
		{Dialects: []string{"1.0"}},
		{ClientName: "MUCH-TOO-LONG-A-NAME"},
		{ClientName: "a.b"},
		{User: "a\x00b"},
	}
	for _, o := range bad {
		if _, err := o.resolved(); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("resolved(%+v) = %v, want ErrInvalid", o, err)
		}
	}
}

func TestSplitUser(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][2]string{
		"alice":      {"", "alice"},
		"HOME;alice": {"HOME", "alice"},
		";alice":     {"", "alice"},
		"HOME;a;b":   {"HOME", "a;b"},
	} {
		d, u := splitUser(in)
		if d != want[0] || u != want[1] {
			t.Errorf("splitUser(%q) = %q, %q", in, d, u)
		}
	}
}

func FuzzOpenURL(f *testing.F) {
	for _, s := range []string{
		"smb://host/share", "smb://HOME;alice:pw@host:445/share/a/b?vers=3.0&sign=true",
		"smb://[::1]:4450/share", "smb://host/", "smb://host/share?bogus=1", "smb://host/sh:are",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Scheme, "smb") {
			return
		}
		// A dialer that refuses keeps the fuzzer off the network.
		refuse := WithDialer(func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no network in the fuzzer")
		})
		cfg, err := fs.NewOpenConfig("smb", refuse)
		if err != nil {
			t.Fatal(err)
		}
		_, err = openConfig(t.Context(), u, cfg)
		if err == nil {
			t.Fatal("opened without a network")
		}
		if pw, ok := u.User.Password(); ok && len(pw) > 3 && strings.Contains(err.Error(), pw) {
			t.Fatalf("error %q contains the password", err)
		}
	})
}

// TestDialectList checks the vers parameter and WithDialects: the default,
// "all", unions, and the order in which the sources add up.
func TestDialectList(t *testing.T) {
	t.Parallel()
	all := []wire.Dialect{wire.Dialect202, wire.Dialect210, wire.Dialect300, wire.Dialect302, wire.Dialect311}
	def := []wire.Dialect{wire.Dialect300, wire.Dialect302, wire.Dialect311}
	tests := []struct {
		name    string
		query   string
		opts    []Option
		want    []wire.Dialect
		wantErr bool
	}{
		{name: "default", want: def},
		{name: "all", query: "vers=all", want: all},
		{name: "ALL", query: "vers=ALL", want: all},
		{name: "all and a version", query: "vers=all,3.1.1", want: all},
		{name: "version then all", query: "vers=3.1.1,All", want: all},
		{name: "explicit 2.1 only", query: "vers=2.1", want: []wire.Dialect{wire.Dialect210}},
		{name: "duplicates", query: "vers=3.0,3.0&vers=3.0", want: []wire.Dialect{wire.Dialect300}},
		{name: "unknown", query: "vers=1.0", wantErr: true},
		{name: "all is not a prefix match", query: "vers=al", wantErr: true},
		{name: "option all", opts: []Option{WithDialects("all")}, want: all},
		{name: "options accumulate", opts: []Option{WithDialects("2.1"), WithDialects("3.1.1")}, want: []wire.Dialect{wire.Dialect210, wire.Dialect311}},
		{name: "URL plus option", query: "vers=3.1.1", opts: []Option{WithDialects("all")}, want: all},
		{name: "option without arguments", opts: []Option{WithDialects()}, want: def},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var o Options
			if tt.query != "" {
				q, err := url.ParseQuery(tt.query)
				if err != nil {
					t.Fatal(err)
				}
				if err := urlopt.Decode(&o, q); err != nil {
					t.Fatal(err)
				}
			}
			for _, opt := range tt.opts {
				opt(&o)
			}
			got, err := o.dialects()
			if tt.wantErr {
				if !errors.Is(err, fs.ErrInvalid) || !strings.Contains(err.Error(), "all, 2.0.2") {
					t.Fatalf("dialects() = %v, %v, want an ErrInvalid that lists all", got, err)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("dialects() = %v, %v, want %v", got, err, tt.want)
			}
		})
	}
}

// TestWithDialectsDoesNotAlias checks that appending never writes into the
// caller's slice.
func TestWithDialectsDoesNotAlias(t *testing.T) {
	t.Parallel()
	backing := []string{"3.0", "sentinel"}
	o := Options{Dialects: backing[:1]}
	WithDialects("2.1")(&o)
	if backing[1] != "sentinel" {
		t.Errorf("WithDialects wrote into the caller's backing array: %v", backing)
	}
}
