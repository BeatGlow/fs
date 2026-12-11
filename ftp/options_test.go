package ftp

import (
	"context"
	"crypto/tls"
	"errors"
	gofs "io/fs"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func TestOptionsFromURL(t *testing.T) {
	t.Parallel()
	q := "user=bob&anonpass=me@x&tls=explicit&requiretls&tlsmax=1.2&noepsv&pasvaddr=server&foreignpasv" +
		"&active&ports=1234,5000-6000&activeaddr=192.0.2.1&nomlsd&noutf8&dialtimeout=1s&timeout=2s&datatimeout=3s" +
		"&retrytimeout=4s&keepalive=5s&maxidle=6s&streamidle=7s&maxconns=8&maxlistbytes=9&maxentries=10" +
		"&maxreplylines=11&skip=12&smallfile=13&maxreadfile=14&listtimeout=15s&maxopen=16"
	vals, err := url.ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	var o Options
	if err := urlopt.Decode(&o, vals); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	WithPort(80)(&o)
	r, err := o.resolved()
	if err != nil {
		t.Fatalf("resolved: %v", err)
	}
	want := Options{
		User: "bob", AnonymousPassword: "me@x", TLS: TLSExplicit, RequireTLS: true, TLSMaxVersion: tls.VersionTLS12,
		DisableEPSV: true, PassiveAddress: PassiveServer, AllowForeignPassive: true, Active: true,
		Ports:         []PortRange{{Start: 1234, End: 1234}, {Start: 5000, End: 6000}, {Start: 80, End: 80}},
		ActiveAddress: "192.0.2.1", DisableMLSD: true, DisableUTF8: true,
		DialTimeout: time.Second, CallTimeout: 2 * time.Second, DataTimeout: 3 * time.Second, RetryTimeout: 4 * time.Second,
		KeepAlive: 5 * time.Second, MaxIdle: 6 * time.Second, StreamIdle: 7 * time.Second, MaxConns: 8,
		MaxListBytes: 9, MaxDirEntries: 10, MaxReplyLines: 11, SkipThreshold: 12, SmallFile: 13, MaxReadFile: 14,
		ListTimeout: 15 * time.Second, MaxOpenFiles: 16,
	}
	r.activeAddr = want.activeAddr
	if !reflect.DeepEqual(r, want) {
		t.Errorf("resolved() =\n%+v\nwant\n%+v", r, want)
	}
}

func TestOptionDefaults(t *testing.T) {
	t.Parallel()
	r, err := (&Options{}).resolved()
	if err != nil {
		t.Fatal(err)
	}
	if r.TLS != TLSPrefer || r.DialTimeout != DefaultDialTimeout || r.MaxConns != DefaultMaxConns || r.MaxOpenFiles != DefaultMaxOpenFiles ||
		r.SmallFile != DefaultSmallFile || r.ListTimeout != DefaultListTimeout || r.AnonymousPassword != DefaultAnonymousPassword || r.KeepAlive != DefaultKeepAlive {
		t.Errorf("resolved() defaults = %+v", r)
	}
	r, err = (&Options{implicit: true}).resolved()
	if err != nil || r.TLS != TLSImplicit {
		t.Errorf("ftps resolved() TLS = %v, %v; want implicit", r.TLS, err)
	}
	r, _ = (&Options{SmallFile: -1, KeepAlive: -1, RetryTimeout: -1}).resolved()
	if r.SmallFile != 0 || r.KeepAlive != -1 || r.RetryTimeout != -1 {
		t.Errorf("negative values: SmallFile %d, KeepAlive %v, RetryTimeout %v", r.SmallFile, r.KeepAlive, r.RetryTimeout)
	}
}

func TestOptionErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		o    Options
	}{
		{name: "ftps with explicit", o: Options{implicit: true, TLS: TLSExplicit}},
		{name: "implicit on ftp", o: Options{TLS: TLSImplicit}},
		{name: "bad TLS mode", o: Options{TLS: 99}},
		{name: "TLS 1.1 cap", o: Options{TLSMaxVersion: tls.VersionTLS11}},
		{name: "bad pasv policy", o: Options{PassiveAddress: 7}},
		{name: "negative timeout", o: Options{CallTimeout: -1}},
		{name: "negative list timeout", o: Options{ListTimeout: -1}},
		{name: "too many conns", o: Options{MaxConns: 33}},
		{name: "negative open files", o: Options{MaxOpenFiles: -1}},
		{name: "too many open files", o: Options{MaxOpenFiles: 1<<16 + 1}},
		{name: "negative entries", o: Options{MaxDirEntries: -1}},
		{name: "negative bytes", o: Options{MaxListBytes: -1}},
		{name: "small file too big", o: Options{SmallFile: 17 << 20}},
		{name: "port zero", o: Options{Ports: []PortRange{{}}}},
		{name: "bad active address", o: Options{ActiveAddress: "nas.local"}},
	}
	for _, tc := range tests {
		if _, err := tc.o.resolved(); !errors.Is(err, gofs.ErrInvalid) {
			t.Errorf("%s: resolved() error = %v, want ErrInvalid", tc.name, err)
		}
	}
}

func TestTextUnmarshalers(t *testing.T) {
	t.Parallel()
	var m TLSMode
	for _, s := range []string{"none", "prefer", "explicit", "required", "implicit"} {
		if err := m.UnmarshalText([]byte(s)); err != nil || m.String() != s {
			t.Errorf("TLSMode %q: %v, String() = %q", s, err, m.String())
		}
	}
	if err := m.UnmarshalText([]byte("ssl")); err == nil {
		t.Error("TLSMode(ssl) accepted")
	}
	if TLSDefault.String() != "default" || TLSMode(42).String() != "TLSMode(42)" {
		t.Error("TLSMode String of default or unknown")
	}
	var v TLSVersion
	if err := v.UnmarshalText([]byte("1.3")); err != nil || v != tls.VersionTLS13 {
		t.Errorf("TLSVersion(1.3) = %x, %v", v, err)
	}
	if err := v.UnmarshalText([]byte("1.1")); err == nil {
		t.Error("TLSVersion(1.1) accepted")
	}
	var p PassiveAddressPolicy
	if err := p.UnmarshalText([]byte("Control")); err != nil || p != PassiveControl {
		t.Errorf("PassiveAddressPolicy(Control) = %v, %v", p, err)
	}
	if err := p.UnmarshalText([]byte("x")); err == nil {
		t.Error("PassiveAddressPolicy(x) accepted")
	}
}

func TestWithOptions(t *testing.T) {
	t.Parallel()
	var o Options
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	for _, opt := range []Option{
		WithUser("u"), WithAnonymousPassword("a@b"), WithTLS(TLSExplicit), WithRequireTLS(true), WithTLSConfig(cfg),
		WithTLSMaxVersion(tls.VersionTLS12), WithPassive(true, PassiveServer, true), WithActive(true, "192.0.2.1"),
		WithPortRange(6000, 5000), WithPort(0), WithListing(true, true), WithDialer(nil),
		WithTimeouts(time.Second, 0, 3*time.Second, 0), WithIdle(0, 2*time.Second, 0), WithMaxConns(2),
		WithLimits(1, 2, 3, 4), WithReads(5, 6), WithListTimeout(7 * time.Second), WithListTimeout(0),
	} {
		opt(&o)
	}
	if o.User != "u" || o.TLSConfig != cfg || !o.DisableEPSV || !o.Active || len(o.Ports) != 2 ||
		o.Ports[0] != (PortRange{Start: 5000, End: 6000}) || o.Ports[1].Start != 0 ||
		o.DialTimeout != time.Second || o.CallTimeout != 0 || o.MaxIdle != 2*time.Second ||
		o.MaxReadFile != 4 || o.SmallFile != 6 || o.ListTimeout != 7*time.Second || !o.DisableUTF8 {
		t.Errorf("With* options = %+v", o)
	}
	if _, err := o.resolved(); !errors.Is(err, gofs.ErrInvalid) {
		t.Errorf("WithPort(0) resolved() = %v, want ErrInvalid", err)
	}
}

func TestWithMaxOpenFiles(t *testing.T) {
	t.Parallel()
	vals, err := url.ParseQuery("maxopen=5")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		opts []Option
		want int
	}{
		{name: "URL only", want: 5},
		{name: "option after URL", opts: []Option{WithMaxOpenFiles(7)}, want: 7},
		{name: "last option wins", opts: []Option{WithMaxOpenFiles(7), WithMaxOpenFiles(9)}, want: 9},
		{name: "zero keeps the URL value", opts: []Option{WithMaxOpenFiles(0)}, want: 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var o Options
			if err := urlopt.Decode(&o, vals); err != nil {
				t.Fatal(err)
			}
			for _, opt := range tc.opts {
				opt(&o)
			}
			r, err := o.resolved()
			if err != nil || r.MaxOpenFiles != tc.want {
				t.Errorf("MaxOpenFiles = %d, %v; want %d", r.MaxOpenFiles, err, tc.want)
			}
		})
	}
}

func TestDialErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, u := range []string{"http://h/", "ftp:///nohost", "ftp://h/?bogus=1", "ftp://%zz", "ftps://h/?tls=explicit"} {
		if _, err := Dial(ctx, u); err == nil {
			t.Errorf("Dial(%q) succeeded", u)
		}
	}
	if _, err := Dial(ctx, "ftp://h/", fs.WithLogger(nil), optFor("nfs")); !errors.Is(err, fs.ErrOptionKind) {
		t.Errorf("Dial with an nfs option = %v, want ErrOptionKind", err)
	}
	srv := start(t, testTree(), nil)
	f, err := fs.Open(ctx, urlFor(srv, "ftp", "/music", ""), WithMaxConns(1))
	if err != nil {
		t.Fatalf("fs.Open: %v", err)
	}
	if f.Type() != "ftp" {
		t.Errorf("Type() = %q", f.Type())
	}
	_ = f.(*FS).Close()
	if _, err := fs.Open(ctx, urlFor(srv, "ftp", "/missing", "")); err == nil {
		t.Error("fs.Open of a missing root succeeded")
	}
}

// optFor is a protocol option for another kind.
type optFor string

func (o optFor) ApplyOpen(c *fs.OpenConfig) { c.AddProtocolOption(o, string(o)) }
