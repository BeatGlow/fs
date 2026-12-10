package gentest

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/beatglow/fs/internal/xdr"
)

type codec interface {
	xdr.Marshaler
	xdr.Unmarshaler
}

func encode(t *testing.T, m xdr.Marshaler) []byte {
	t.Helper()
	var e xdr.Encoder
	if err := m.MarshalXDR(&e); err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return e.Bytes()
}

func decode(b []byte, u xdr.Unmarshaler) error {
	d := xdr.NewDecoder(b, xdr.Limits{MaxDepth: 64})
	if err := u.UnmarshalXDR(d); err != nil {
		return err
	}
	if d.Remaining() != 0 {
		return errors.New("trailing bytes")
	}
	return nil
}

func roundTrip[T any, P interface {
	*T
	codec
}](t *testing.T, in T) {
	t.Helper()
	b := encode(t, P(&in))
	var out T
	if err := decode(b, P(&out)); err != nil {
		t.Fatalf("unmarshal % x: %v", b, err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip:\n got %+v\nwant %+v", out, in)
	}
}

func TestSampleRoundTrip(t *testing.T) {
	t.Parallel()
	full := Sample{
		A: -1, B: 2, C: -3, D: 4, E: true, F: BLUE,
		G: Fh{1, 2, 3}, H: Cookie{1, 2, 3, 4, 5, 6, 7, 8}, I: "label",
		J: []Words{{1, 2}}, K: "kk", L: []byte{9}, M: [5]byte{1, 2, 3, 4, 5},
		N: [2]uint32{5, 6}, O: []Handle{{1}, {2, 3}},
		P: &Sample{A: 7, P: &Sample{A: 8}},
	}
	tests := map[string]Sample{"zero": {}, "full": full}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) { t.Parallel(); roundTrip(t, in) })
	}
}

func TestSampleWireFormat(t *testing.T) {
	t.Parallel()
	s := Sample{G: Fh{0xaa}, M: [5]byte{1, 2, 3, 4, 5}}
	got := encode(t, &s)
	want := []byte{
		0, 0, 0, 0, // a
		0, 0, 0, 0, // b
		0, 0, 0, 0, 0, 0, 0, 0, // c
		0, 0, 0, 0, 0, 0, 0, 0, // d
		0, 0, 0, 0, // e
		0, 0, 0, 0, // f
		0, 0, 0, 1, 0xaa, 0, 0, 0, // g
		0, 0, 0, 0, 0, 0, 0, 0, // h
		0, 0, 0, 0, // i
		0, 0, 0, 0, // j
		0, 0, 0, 0, // k
		0, 0, 0, 0, // l
		1, 2, 3, 4, 5, 0, 0, 0, // m
		0, 0, 0, 0, 0, 0, 0, 0, // n
		0, 0, 0, 0, // o
		0, 0, 0, 0, // p
	}
	if !bytes.Equal(got, want) {
		t.Errorf("wire format:\n got % x\nwant % x", got, want)
	}
}

func TestSampleLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		s    Sample
	}{
		{"typedef opaque over max", Sample{G: make(Fh, MAXNAME+1)}},
		{"array over max", Sample{J: make([]Words, MAXNAME+1)}},
		{"string over max", Sample{K: strings.Repeat("x", MAXNAME+1)}},
		{"element array over max", Sample{O: make([]Handle, 4)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var e xdr.Encoder
			if err := tt.s.MarshalXDR(&e); !errors.Is(err, xdr.ErrTooLarge) {
				t.Errorf("MarshalXDR error = %v, want ErrTooLarge", err)
			}
		})
	}
}

func TestSampleDecodeLimits(t *testing.T) {
	t.Parallel()
	// Everything zero except k, whose length exceeds its declared maximum.
	s := Sample{}
	b := encode(t, &s)
	// Offsets: a4 b4 c8 d8 e4 f4 g4 h8 i4 j4 => k length at 52.
	b[55] = MAXNAME + 1
	b = append(b[:56], bytes.Repeat([]byte{'x'}, MAXNAME+4)...)
	var out Sample
	err := out.UnmarshalXDR(xdr.NewDecoder(b, xdr.Limits{}))
	if !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("UnmarshalXDR error = %v, want ErrTooLarge", err)
	}
	if err == nil || !strings.Contains(err.Error(), "Sample.K") {
		t.Errorf("error %v does not name the field", err)
	}
}

func TestSampleDecodeResetsReceiver(t *testing.T) {
	t.Parallel()
	b := encode(t, &Sample{})
	out := Sample{I: "stale", P: &Sample{}}
	if err := decode(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.I != "" || out.P != nil {
		t.Errorf("stale data survived decode: %+v", out)
	}
}

func TestEnumString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   Color
		want string
	}{{RED, "RED"}, {GREEN, "GREEN"}, {BLUE, "BLUE"}, {99, "Color(99)"}}
	for _, tt := range tests {
		if got := tt.in.String(); got != tt.want {
			t.Errorf("%d.String() = %q, want %q", int32(tt.in), got, tt.want)
		}
	}
}

func TestEnumAcceptsUnknownValue(t *testing.T) {
	t.Parallel()
	var c Color
	if err := decode([]byte{0, 0, 0, 77}, &c); err != nil || c != 77 {
		t.Errorf("decode = %v, %v", c, err)
	}
}

func TestUnionRoundTrip(t *testing.T) {
	t.Parallel()
	t.Run("void arm", func(t *testing.T) { t.Parallel(); roundTrip(t, Value{K: K_NONE}) })
	t.Run("value arm", func(t *testing.T) { t.Parallel(); roundTrip(t, Value{K: K_NUM, Num: 5}) })
	t.Run("shared arm str", func(t *testing.T) {
		t.Parallel()
		roundTrip(t, Value{K: K_STR, Pr: &Pair{X: 1, Y: 2}})
	})
	t.Run("shared arm pair", func(t *testing.T) {
		t.Parallel()
		roundTrip(t, Value{K: K_PAIR, Pr: &Pair{X: 3, Y: 4}})
	})
	t.Run("default arm", func(t *testing.T) { t.Parallel(); roundTrip(t, Result{Status: K_PAIR}) })
	t.Run("string arm", func(t *testing.T) { t.Parallel(); roundTrip(t, Result{Status: K_NUM, Text: "hi"}) })
	t.Run("bool true", func(t *testing.T) {
		t.Parallel()
		roundTrip(t, Flag{Present: true, V: &Value{K: K_NUM, Num: 1}})
	})
	t.Run("bool false", func(t *testing.T) { t.Parallel(); roundTrip(t, Flag{}) })
	t.Run("builtin const label", func(t *testing.T) {
		t.Parallel()
		roundTrip(t, Flavor{F: AUTH_SYS, Body: []byte("b")})
	})
	t.Run("numeric label", func(t *testing.T) {
		t.Parallel()
		roundTrip(t, Flavor{F: 7, Seven: &Pair{X: 1}})
	})
	t.Run("default opaque", func(t *testing.T) {
		t.Parallel()
		roundTrip(t, Flavor{F: 99, Other: []byte{1}})
	})
}

func TestUnionEncodeValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		m    xdr.Marshaler
	}{
		{"unknown discriminant", &Value{K: 42}},
		{"missing pointer arm", &Value{K: K_STR}},
		{"arm set for void case", &Value{K: K_NONE, Pr: &Pair{}}},
		{"arm set for scalar case", &Value{K: K_NUM, Pr: &Pair{}}},
		{"nested invalid", &Flag{Present: true, V: &Value{K: 42}}},
		{"bool arm missing", &Flag{Present: true}},
		{"bool false with arm", &Flag{V: &Value{}}},
		{"arm over max", &Result{Status: K_NUM, Text: "123456789"}},
		{"default arm over max", &Flavor{F: 99, Other: make([]byte, 5)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var e xdr.Encoder
			err := tt.m.MarshalXDR(&e)
			if err == nil {
				t.Fatal("no error")
			}
			if !errors.Is(err, xdr.ErrInvalid) && !errors.Is(err, xdr.ErrTooLarge) {
				t.Errorf("MarshalXDR error = %v, want ErrInvalid or ErrTooLarge", err)
			}
		})
	}
}

func TestUnionDecodeUnknownDiscriminant(t *testing.T) {
	t.Parallel()
	var v Value
	err := decode([]byte{0, 0, 0, 9}, &v)
	if !errors.Is(err, xdr.ErrInvalid) {
		t.Errorf("UnmarshalXDR error = %v, want ErrInvalid", err)
	}
	var r Result // has a default arm, accepts anything
	if err := decode([]byte{0, 0, 0, 9}, &r); err != nil || r.Status != 9 {
		t.Errorf("default arm: %+v, %v", r, err)
	}
	var f Flag
	if err := decode([]byte{0, 0, 0, 2}, &f); !errors.Is(err, xdr.ErrInvalid) {
		t.Errorf("bool discriminant 2: error = %v, want ErrInvalid", err)
	}
	if err := decode([]byte{0, 0}, &v); !errors.Is(err, xdr.ErrShortBuffer) {
		t.Errorf("short discriminant: error = %v", err)
	}
}

func chain(n int) *Node {
	var head *Node
	for i := uint32(n); i > 0; i-- { //nolint:gosec // n is small
		head = &Node{Id: i, Next: head}
	}
	return head
}

func TestChainRoundTrip(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 2, 40} {
		in := chain(n)
		b := encode(t, in)
		var out Node
		d := xdr.NewDecoder(b, xdr.Limits{MaxDepth: 64})
		if err := out.UnmarshalXDR(d); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !reflect.DeepEqual(in, &out) {
			t.Errorf("n=%d: round trip mismatch", n)
		}
	}
}

func TestChainDepthIsBoundedAndBalanced(t *testing.T) {
	t.Parallel()
	b := encode(t, chain(100))
	d := xdr.NewDecoder(b, xdr.Limits{MaxDepth: 10})
	var out Node
	if err := out.UnmarshalXDR(d); !errors.Is(err, xdr.ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	// Enter/Leave must be balanced even on failure: the same decoder can
	// still decode a short chain afterwards.
	d = xdr.NewDecoder(append(encode(t, chain(100)), encode(t, chain(5))...), xdr.Limits{MaxDepth: 10})
	var first Node
	if err := first.UnmarshalXDR(d); !errors.Is(err, xdr.ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if err := d.Enter(); err != nil {
		t.Errorf("depth not restored after failure: %v", err)
	}
}

func TestChainDeepDoesNotOverflowStack(t *testing.T) {
	t.Parallel()
	const n = 200000
	var e xdr.Encoder
	for i := range n {
		e.Uint32(uint32(i))
		e.Bool(true)
	}
	e.Uint32(0)
	e.Bool(false)
	d := xdr.NewDecoder(e.Bytes(), xdr.Limits{MaxDepth: n + 10})
	var out Node
	if err := out.UnmarshalXDR(d); err != nil {
		t.Fatal(err)
	}
	count := 0
	for p := &out; p != nil; p = p.Next {
		count++
	}
	if count != n+1 {
		t.Errorf("decoded %d nodes, want %d", count, n+1)
	}
	var back xdr.Encoder
	if err := out.MarshalXDR(&back); err != nil || !bytes.Equal(back.Bytes(), e.Bytes()) {
		t.Errorf("re-encode differs: %v", err)
	}
}

func TestChainWithFieldAfterLink(t *testing.T) {
	t.Parallel()
	roundTrip(t, Entry{Name: "a", Rest: &Entry{Name: "b", Tail: 2}, Tail: 1})
}

func TestHolderOptionals(t *testing.T) {
	t.Parallel()
	roundTrip(t, Holder{})
	roundTrip(t, Holder{Head: chain(3), Spare: chain(1), Done: true})
}

func TestPrefixStrip(t *testing.T) {
	t.Parallel()
	roundTrip(t, Rec{Id: 1, Data: []byte("z")})
}

func TestDecodeTruncated(t *testing.T) {
	t.Parallel()
	b := encode(t, &Sample{I: "x", P: &Sample{}})
	for i := range b {
		var out Sample
		if err := out.UnmarshalXDR(xdr.NewDecoder(b[:i], xdr.Limits{})); err == nil {
			t.Fatalf("decoding %d of %d bytes succeeded", i, len(b))
		}
	}
}
