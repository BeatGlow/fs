package http

import (
	"errors"
	"reflect"
	"testing"
	"time"

	pfs "personal/fs"
	"personal/fs/internal/urlopt"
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
		{"redirects", Options{MaxRedirects: -1}},
		{"zone", Options{HTMLTimeZone: "Not/AZone"}},
		{"read ahead too large", Options{ReadAheadBytes: 1 << 40}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tc.o.resolved(); !errors.Is(err, pfs.ErrInvalid) {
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
		StallTimeout: 4 * time.Second, RetryTimeout: 5 * time.Second, MaxConnsPerHost: 2, MaxInFlight: 3,
		MaxRangeBytes: 4096, ReadAheadBytes: 8192, MaxRedirects: 1, UserAgent: "x", StatMissing: true,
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
		case "bearer", "credentials", "insecurebasic", "tls", "proxy", "transport", "logger":
			t.Errorf("security-sensitive key %q is URL-settable", k)
		}
	}
}
