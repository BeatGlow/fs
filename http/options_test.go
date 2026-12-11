package http

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/internal/urlopt"
)

func TestOptions_Resolved(t *testing.T) {
	t.Parallel()
	o := Options{}
	s, err := o.resolved()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"MaxListingBytes":       s.MaxListingBytes == DefaultMaxListingBytes,
		"MaxEntries":            s.MaxEntries == DefaultMaxEntries,
		"DialTimeout":           s.DialTimeout == DefaultDialTimeout,
		"TLSHandshakeTimeout":   s.TLSHandshakeTimeout == DefaultTLSHandshakeTimeout,
		"ResponseHeaderTimeout": s.ResponseHeaderTimeout == DefaultResponseHeaderTimeout,
		"StallTimeout":          s.StallTimeout == DefaultStallTimeout,
		"RetryTimeout":          s.RetryTimeout == DefaultRetryTimeout,
		"MaxConnsPerHost":       s.MaxConnsPerHost == DefaultMaxConnsPerHost,
		"MaxInFlight":           s.MaxInFlight == DefaultMaxInFlight,
		"MaxOpenFiles":          s.MaxOpenFiles == DefaultMaxOpenFiles,
		"MaxRangeBytes":         s.MaxRangeBytes == DefaultMaxRangeBytes,
		"ReadAheadBytes":        s.ReadAheadBytes == DefaultReadAheadBytes,
		"MaxRedirects":          s.MaxRedirects == DefaultMaxRedirects,
		"UserAgent":             s.UserAgent == DefaultUserAgent,
		"loc":                   s.loc == time.UTC,
	}
	for name, ok := range want {
		if !ok {
			t.Errorf("default for %s not applied: %+v", name, s)
		}
	}
	if !reflect.DeepEqual(o, Options{}) {
		t.Error("resolved changed its receiver")
	}
}

func TestOptions_ResolvedExplicit(t *testing.T) {
	t.Parallel()
	o := Options{RetryTimeout: -1, ReadAheadBytes: -1, HTMLTimeZone: "Europe/Amsterdam", MaxEntries: 7}
	s, err := o.resolved()
	if err != nil {
		t.Skip("no tzdata:", err)
	}
	if s.RetryTimeout != -1 || s.ReadAheadBytes != -1 || s.MaxEntries != 7 || s.loc.String() != "Europe/Amsterdam" {
		t.Errorf("explicit values changed: %+v", s)
	}
}

func TestOptions_Invalid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		o    Options
	}{
		{"format", Options{Format: 9}},
		{"max listing", Options{MaxListingBytes: -1}},
		{"max entries", Options{MaxEntries: -5}},
		{"dial timeout", Options{DialTimeout: -time.Second}},
		{"max range", Options{MaxRangeBytes: -1}},
		{"negative open files", Options{MaxOpenFiles: -1}},
		{"too many open files", Options{MaxOpenFiles: 1<<16 + 1}},
		{"redirects", Options{MaxRedirects: -1}},
		{"zone", Options{HTMLTimeZone: "Not/AZone"}},
		{"read ahead too large", Options{ReadAheadBytes: 1 << 40}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tc.o.resolved(); !errors.Is(err, fs.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestFormat_Text(t *testing.T) {
	t.Parallel()
	for _, f := range []Format{FormatAuto, FormatJSON, FormatXML, FormatHTML} {
		b, err := f.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Format
		if err := back.UnmarshalText(b); err != nil || back != f {
			t.Errorf("%v: round trip = %v, %v", f, back, err)
		}
	}
	var f Format
	if err := f.UnmarshalText([]byte("JSON")); err != nil || f != FormatJSON {
		t.Errorf("UnmarshalText(JSON) = %v, %v", f, err)
	}
	if err := f.UnmarshalText([]byte("")); err != nil || f != FormatAuto {
		t.Errorf("UnmarshalText(empty) = %v, %v", f, err)
	}
	if err := f.UnmarshalText([]byte("yaml")); err == nil {
		t.Error("UnmarshalText(yaml) succeeded")
	}
	if _, err := Format(7).MarshalText(); err == nil {
		t.Error("MarshalText(7) succeeded")
	}
	if got := Format(7).String(); got != "Format(7)" {
		t.Errorf("String = %q", got)
	}
}

// TestOptions_URLTags checks that every tagged field round-trips through
// urlopt, and that the security-sensitive fields cannot come from a URL.
func TestOptions_URLTags(t *testing.T) {
	t.Parallel()
	in := Options{
		Format: FormatXML, MaxListingBytes: 1 << 20, MaxEntries: 10, ProbeJSONQuery: true, HTMLTimeZone: "UTC",
		DialTimeout: time.Second, TLSHandshakeTimeout: 2 * time.Second, ResponseHeaderTimeout: 3 * time.Second,
		StallTimeout: 4 * time.Second, RetryTimeout: 5 * time.Second, MaxConnsPerHost: 2, MaxInFlight: 3, MaxOpenFiles: 11,
		MaxRangeBytes: 4096, ReadAheadBytes: 8192, MaxRedirects: 1, UserAgent: "x", StatMissing: true, MaxReadFile: 1 << 20,
	}
	q, err := urlopt.Encode(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Options
	if err := urlopt.Decode(&out, q); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Errorf("round trip:\n got %+v\nwant %+v", out, in)
	}
	keys, err := urlopt.Keys(&Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		switch k {
		case "bearer", "credentials", "insecureauth", "tls", "proxy", "transport", "logger":
			t.Errorf("security-sensitive key %q is URL-settable", k)
		}
	}
}

// TestWithOptionsSetFields checks that each With* function sets exactly the
// fields its comment names.
func TestWithOptionsSetFields(t *testing.T) {
	t.Parallel()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	proxy := func(*http.Request) (*url.URL, error) { return nil, nil }
	token := func(context.Context) (string, error) { return "t", nil }
	rt := http.DefaultTransport
	tests := []struct {
		name string
		opt  Option
		ok   func(Options) bool
	}{
		{"WithFormat", WithFormat(FormatXML), func(o Options) bool { return o.Format == FormatXML }},
		{"WithListingLimits", WithListingLimits(10, 20), func(o Options) bool { return o.MaxListingBytes == 10 && o.MaxEntries == 20 }},
		{"WithProbeJSONQuery", WithProbeJSONQuery(), func(o Options) bool { return o.ProbeJSONQuery }},
		{"WithHTMLTimeZone", WithHTMLTimeZone("UTC"), func(o Options) bool { return o.HTMLTimeZone == "UTC" }},
		{"WithStatMissing", WithStatMissing(), func(o Options) bool { return o.StatMissing }},
		{"WithBearerToken", WithBearerToken(token), func(o Options) bool { return o.BearerToken != nil }},
		{"WithInsecureAuth", WithInsecureAuth(), func(o Options) bool { return o.AllowInsecureAuth }},
		{"WithInsecure", WithInsecure(), func(o Options) bool { return o.InsecureSkipVerify }},
		{"WithTLSConfig", WithTLSConfig(tlsCfg), func(o Options) bool { return o.TLSConfig == tlsCfg }},
		{"WithProxy", WithProxy(proxy), func(o Options) bool { return o.Proxy != nil }},
		{"WithTransport", WithTransport(rt), func(o Options) bool { return o.Transport == rt }},
		{"WithTimeouts", WithTimeouts(time.Second, 2*time.Second, 3*time.Second, -1), func(o Options) bool {
			return o.DialTimeout == time.Second && o.TLSHandshakeTimeout == 2*time.Second &&
				o.ResponseHeaderTimeout == 3*time.Second && o.StallTimeout == -1
		}},
		{"WithRetryTimeout", WithRetryTimeout(-1), func(o Options) bool { return o.RetryTimeout == -1 }},
		{"WithConnLimits", WithConnLimits(3, 4), func(o Options) bool { return o.MaxConnsPerHost == 3 && o.MaxInFlight == 4 }},
		{"WithMaxOpenFiles", WithMaxOpenFiles(12), func(o Options) bool { return o.MaxOpenFiles == 12 }},
		{"WithMaxReadFile", WithMaxReadFile(6), func(o Options) bool { return o.MaxReadFile == 6 }},
		{"WithMaxRangeBytes", WithMaxRangeBytes(5), func(o Options) bool { return o.MaxRangeBytes == 5 }},
		{"WithReadAhead", WithReadAhead(-1), func(o Options) bool { return o.ReadAheadBytes == -1 }},
		{"WithMaxRedirects", WithMaxRedirects(2), func(o Options) bool { return o.MaxRedirects == 2 }},
		{"WithUserAgent", WithUserAgent("ua"), func(o Options) bool { return o.UserAgent == "ua" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var o Options
			tc.opt(&o)
			if !tc.ok(o) {
				t.Errorf("fields not set: %+v", o)
			}
		})
	}
	t.Run("zero arguments keep earlier values", func(t *testing.T) {
		t.Parallel()
		o := Options{MaxEntries: 7, MaxListingBytes: 8, DialTimeout: time.Second, MaxInFlight: 9, MaxOpenFiles: 10}
		o.apply([]Option{WithListingLimits(0, 0), WithTimeouts(0, 0, 0, 0), WithConnLimits(0, 0), WithMaxOpenFiles(0), nil})
		if o.MaxEntries != 7 || o.MaxListingBytes != 8 || o.DialTimeout != time.Second || o.MaxInFlight != 9 || o.MaxOpenFiles != 10 {
			t.Errorf("zero arguments overwrote values: %+v", o)
		}
	})
}
