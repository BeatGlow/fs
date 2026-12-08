package urlopt

import (
	"errors"
	"net"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

type level int

func (l *level) UnmarshalText(b []byte) error {
	switch string(b) {
	case "low":
		*l = 1
	case "high":
		*l = 2
	default:
		return errors.New("bad level")
	}
	return nil
}

func (l level) MarshalText() ([]byte, error) {
	return []byte(map[level]string{1: "low", 2: "high"}[l]), nil
}

type Common struct {
	// Timeout is embedded to test promotion.
	Timeout time.Duration `url:"timeout"`
}

type opts struct {
	Common

	// Versions is a string list.
	Versions []string `url:"vers"`

	// UID is an unsigned value.
	UID uint32 `url:"uid"`

	// GIDs is an unsigned list.
	GIDs []uint32 `url:"gids"`

	// Anonymous is a flag.
	Anonymous bool `url:"anonymous"`

	// MaxOpen is a signed value.
	MaxOpen int `url:"maxopen"`

	// Ratio is a float.
	Ratio float64 `url:"ratio"`

	// Name is a string.
	Name string `url:"name"`

	// Level uses TextUnmarshaler.
	Level level `url:"level"`

	// Hidden is not settable from URLs.
	Hidden string `url:"-"`

	// Dialer has no tag.
	Dialer *net.Dialer
}

func TestDecode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
		want  opts
	}{
		{name: "empty", query: "", want: opts{}},
		{name: "list comma", query: "vers=4.2,4.1", want: opts{Versions: []string{"4.2", "4.1"}}},
		{name: "list repeated", query: "vers=4.2&vers=4.0", want: opts{Versions: []string{"4.2", "4.0"}}},
		{name: "list spaces and empties", query: "vers=4.2,+,4.1,", want: opts{Versions: []string{"4.2", "4.1"}}},
		{name: "uint and list", query: "uid=1000&gids=1,2,3", want: opts{UID: 1000, GIDs: []uint32{1, 2, 3}}},
		{name: "hex int", query: "maxopen=0x10", want: opts{MaxOpen: 16}},
		{name: "bool bare", query: "anonymous", want: opts{Anonymous: true}},
		{name: "bool false", query: "anonymous=false", want: opts{}},
		{name: "duration embedded", query: "timeout=1m30s", want: opts{Common: Common{Timeout: 90 * time.Second}}},
		{name: "float", query: "ratio=0.5", want: opts{Ratio: 0.5}},
		{name: "string escaped", query: "name=a%20b", want: opts{Name: "a b"}},
		{name: "text unmarshaler", query: "level=high", want: opts{Level: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q, err := url.ParseQuery(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			var got opts
			if err := Decode(&got, q); err != nil {
				t.Fatalf("Decode(%q) error = %v", tt.query, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Decode(%q) = %+v, want %+v", tt.query, got, tt.want)
			}
		})
	}
}

func TestDecodeKeepsUnsetFields(t *testing.T) {
	t.Parallel()
	got := opts{UID: 7, Name: "keep"}
	if err := Decode(&got, url.Values{"maxopen": {"3"}}); err != nil {
		t.Fatal(err)
	}
	if got.UID != 7 || got.Name != "keep" || got.MaxOpen != 3 {
		t.Errorf("Decode = %+v, want UID 7, Name keep, MaxOpen 3", got)
	}
}

func TestDecodeErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		query   string
		wantKey string
		wantErr error
	}{
		{name: "unknown", query: "bogus=1", wantKey: "bogus", wantErr: ErrUnknown},
		{name: "hidden field", query: "Hidden=x", wantKey: "Hidden", wantErr: ErrUnknown},
		{name: "repeated scalar", query: "uid=1&uid=2", wantKey: "uid", wantErr: ErrRepeated},
		{name: "bad uint", query: "uid=-1", wantKey: "uid"},
		{name: "uint overflow", query: "uid=4294967296", wantKey: "uid"},
		{name: "bad int", query: "maxopen=x", wantKey: "maxopen"},
		{name: "bad bool", query: "anonymous=maybe", wantKey: "anonymous"},
		{name: "bad duration", query: "timeout=5", wantKey: "timeout"},
		{name: "bad float", query: "ratio=x", wantKey: "ratio"},
		{name: "bad list element", query: "gids=1,x", wantKey: "gids"},
		{name: "bad text", query: "level=mid", wantKey: "level"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			q, _ := url.ParseQuery(tt.query)
			var o opts
			err := Decode(&o, q)
			var ue *Error
			if !errors.As(err, &ue) {
				t.Fatalf("Decode(%q) error = %v, want *Error", tt.query, err)
			}
			if ue.Key != tt.wantKey {
				t.Errorf("Decode(%q) error key = %q, want %q", tt.query, ue.Key, tt.wantKey)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("Decode(%q) error = %v, want %v", tt.query, err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantKey) {
				t.Errorf("Decode(%q) error text %q lacks key", tt.query, err.Error())
			}
		})
	}
}

func TestBadDestinations(t *testing.T) {
	t.Parallel()
	type unexported struct {
		x int `url:"x"` //nolint:unused // exercised via reflection
	}
	type empty struct {
		X int `url:""`
	}
	type dup struct {
		A int `url:"a"`
		B int `url:"a"`
	}
	type unsupported struct {
		M map[string]string `url:"m"`
	}
	type nested struct {
		S [][]string `url:"s"`
	}
	var notStruct int
	var nilPtr *opts
	tests := []struct {
		name string
		dst  any
	}{
		{"non-pointer", opts{}},
		{"nil pointer", nilPtr},
		{"pointer to non-struct", &notStruct},
		{"unexported tagged", &unexported{}},
		{"empty tag", &empty{}},
		{"duplicate tag", &dup{}},
		{"unsupported type", &unsupported{}},
		{"nested slice", &nested{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := Decode(tt.dst, url.Values{}); err == nil {
				t.Errorf("Decode(%T) error = nil, want error", tt.dst)
			}
			if _, err := Keys(tt.dst); err == nil {
				t.Errorf("Keys(%T) error = nil, want error", tt.dst)
			}
		})
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	got, err := Keys(&opts{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"anonymous", "gids", "level", "maxopen", "name", "ratio", "timeout", "uid", "vers"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Keys() = %v, want %v", got, want)
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	t.Parallel()
	in := opts{
		Common:    Common{Timeout: 90 * time.Second},
		Versions:  []string{"4.2", "4.0"},
		UID:       1000,
		GIDs:      []uint32{1, 2},
		Anonymous: true,
		MaxOpen:   -1,
		Ratio:     0.25,
		Name:      "a b",
		Level:     1,
		Hidden:    "not encoded",
	}
	q, err := Encode(&in)
	if err != nil {
		t.Fatal(err)
	}
	if q.Has("Hidden") {
		t.Errorf("Encode() includes untagged field: %v", q)
	}
	var out opts
	if err := Decode(&out, q); err != nil {
		t.Fatalf("Decode(Encode()) error = %v", err)
	}
	in.Hidden = ""
	if !reflect.DeepEqual(out, in) {
		t.Errorf("Decode(Encode(x)) = %+v, want %+v", out, in)
	}
	if _, err := Encode(in); err != nil {
		t.Errorf("Encode(struct value) error = %v", err)
	}
	if _, err := Encode(3); err == nil {
		t.Error("Encode(3) error = nil, want error")
	}
	empty, err := Encode(&opts{})
	if err != nil || len(empty) != 0 {
		t.Errorf("Encode(zero) = %v, %v, want empty", empty, err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add("vers=4.2,4.1&uid=1&timeout=1s&anonymous&level=low")
	f.Add("gids=1,,2&ratio=1e3")
	f.Fuzz(func(_ *testing.T, raw string) {
		q, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		var o opts
		_ = Decode(&o, q) // must not panic
	})
}

type secretOpts struct {
	Password string   `url:"password,secret"`
	Port     uint16   `url:"port,secret"`
	Keys     []uint16 `url:"keys,secret"`
	Name     string   `url:"name"`
}

// TestDecodeL9SecretNotEchoed checks that secret fields never appear in
// errors.
func TestDecodeL9SecretNotEchoed(t *testing.T) {
	t.Parallel()
	for _, q := range []url.Values{
		{"port": {"hunter2"}},
		{"keys": {"1,hunter2"}},
		{"password": {"a", "hunter2"}}, // repeated
	} {
		var o secretOpts
		err := Decode(&o, q)
		var ue *Error
		if !errors.As(err, &ue) {
			t.Fatalf("Decode(%v) = %v; want *Error", q, err)
		}
		if strings.Contains(err.Error(), "hunter2") || strings.Contains(ue.Value, "hunter2") {
			t.Errorf("Decode(%v) leaked the secret: %v", q, err)
		}
	}
	var o secretOpts
	if err := Decode(&o, url.Values{"password": {"pw"}, "name": {"n"}}); err != nil || o.Password != "pw" {
		t.Fatalf("Decode = %v, %+v", err, o)
	}
	// A non-secret field still reports its value.
	err := Decode(&opts{}, url.Values{"timeout": {"bogus"}})
	if err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("non-secret error = %v", err)
	}
	if _, err := Keys(&struct {
		X string `url:"x,bogus"`
	}{}); err == nil {
		t.Error("unknown tag option accepted")
	}
}

// TestDecodeL9EmptyValues checks that a key with no values is skipped.
func TestDecodeL9EmptyValues(t *testing.T) {
	t.Parallel()
	o := opts{Common: Common{Timeout: time.Second}}
	if err := Decode(&o, url.Values{"timeout": {}, "vers": nil}); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if o.Timeout != time.Second {
		t.Errorf("Timeout = %v", o.Timeout)
	}
}
