package xdr_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/beatglow/fs/internal/xdr"
)

func TestEncoderPrimitives(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		do   func(e *xdr.Encoder)
		want []byte
	}{
		{"uint32", func(e *xdr.Encoder) { e.Uint32(0x01020304) }, []byte{1, 2, 3, 4}},
		{"int32 negative", func(e *xdr.Encoder) { e.Int32(-1) }, []byte{255, 255, 255, 255}},
		{"uint64", func(e *xdr.Encoder) { e.Uint64(0x0102030405060708) }, []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		{"int64 negative", func(e *xdr.Encoder) { e.Int64(-2) }, []byte{255, 255, 255, 255, 255, 255, 255, 254}},
		{"bool true", func(e *xdr.Encoder) { e.Bool(true) }, []byte{0, 0, 0, 1}},
		{"bool false", func(e *xdr.Encoder) { e.Bool(false) }, []byte{0, 0, 0, 0}},
		{"fixed opaque pads", func(e *xdr.Encoder) { e.FixedOpaque([]byte{1, 2, 3}) }, []byte{1, 2, 3, 0}},
		{"fixed opaque aligned", func(e *xdr.Encoder) { e.FixedOpaque([]byte{1, 2, 3, 4}) }, []byte{1, 2, 3, 4}},
		{"opaque", func(e *xdr.Encoder) { _ = e.Opaque([]byte{9}, 0) }, []byte{0, 0, 0, 1, 9, 0, 0, 0}},
		{"string", func(e *xdr.Encoder) { _ = e.String("abcde", 8) }, []byte{0, 0, 0, 5, 'a', 'b', 'c', 'd', 'e', 0, 0, 0}},
		{"empty string", func(e *xdr.Encoder) { _ = e.String("", 0) }, []byte{0, 0, 0, 0}},
		{"array length", func(e *xdr.Encoder) { _ = e.ArrayLen(2, 2) }, []byte{0, 0, 0, 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var e xdr.Encoder
			tt.do(&e)
			if !bytes.Equal(e.Bytes(), tt.want) {
				t.Errorf("encoded bytes = % x, want % x", e.Bytes(), tt.want)
			}
			if e.Len() != len(tt.want) {
				t.Errorf("Len() = %d, want %d", e.Len(), len(tt.want))
			}
		})
	}
}

func TestEncoderLimits(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		do   func(e *xdr.Encoder) error
	}{
		{"opaque over max", func(e *xdr.Encoder) error { return e.Opaque(make([]byte, 5), 4) }},
		{"string over max", func(e *xdr.Encoder) error { return e.String("hello", 4) }},
		{"array over max", func(e *xdr.Encoder) error { return e.ArrayLen(5, 4) }},
		{"array negative", func(e *xdr.Encoder) error { return e.ArrayLen(-1, 0) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := xdr.NewEncoder(nil)
			if err := tt.do(e); !errors.Is(err, xdr.ErrTooLarge) {
				t.Errorf("encode error = %v, want ErrTooLarge", err)
			}
			if e.Len() != 0 {
				t.Errorf("encoder wrote %d bytes despite error", e.Len())
			}
		})
	}
}

func TestEncoderReset(t *testing.T) {
	t.Parallel()
	e := xdr.NewEncoder(make([]byte, 0, 16))
	e.Uint32(7)
	e.Reset()
	if e.Len() != 0 {
		t.Fatalf("Len() after Reset = %d", e.Len())
	}
	e.Uint32(8)
	if !bytes.Equal(e.Bytes(), []byte{0, 0, 0, 8}) {
		t.Errorf("Bytes() after Reset and reuse = % x, want 00 00 00 08", e.Bytes())
	}
}

func TestDecoderErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []byte
		do   func(d *xdr.Decoder) error
		want error
	}{
		{"uint32 short", []byte{0, 0, 1}, func(d *xdr.Decoder) error { _, err := d.Uint32(); return err }, xdr.ErrShortBuffer},
		{"uint64 short", []byte{0, 0, 0, 0, 0, 0, 1}, func(d *xdr.Decoder) error { _, err := d.Uint64(); return err }, xdr.ErrShortBuffer},
		{"int32 short", nil, func(d *xdr.Decoder) error { _, err := d.Int32(); return err }, xdr.ErrShortBuffer},
		{"int64 short", nil, func(d *xdr.Decoder) error { _, err := d.Int64(); return err }, xdr.ErrShortBuffer},
		{"bool short", nil, func(d *xdr.Decoder) error { _, err := d.Bool(); return err }, xdr.ErrShortBuffer},
		{"bool 2", []byte{0, 0, 0, 2}, func(d *xdr.Decoder) error { _, err := d.Bool(); return err }, xdr.ErrInvalid},
		{"opaque length short", []byte{0, 0}, func(d *xdr.Decoder) error { _, err := d.Opaque(0); return err }, xdr.ErrShortBuffer},
		{"opaque body short", []byte{0, 0, 0, 8, 1, 2}, func(d *xdr.Decoder) error { _, err := d.Opaque(0); return err }, xdr.ErrShortBuffer},
		{"opaque pad missing", []byte{0, 0, 0, 1, 7}, func(d *xdr.Decoder) error { _, err := d.Opaque(0); return err }, xdr.ErrShortBuffer},
		{"opaque non-zero pad", []byte{0, 0, 0, 1, 7, 0, 1, 0}, func(d *xdr.Decoder) error { _, err := d.Opaque(0); return err }, xdr.ErrInvalid},
		{"opaque over declared max", []byte{0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0}, func(d *xdr.Decoder) error { _, err := d.Opaque(4); return err }, xdr.ErrTooLarge},
		{"opaque over limit", []byte{0xff, 0xff, 0xff, 0xff}, func(d *xdr.Decoder) error { _, err := d.Opaque(0); return err }, xdr.ErrTooLarge},
		{"fixed opaque short", []byte{1, 2}, func(d *xdr.Decoder) error { _, err := d.FixedOpaque(4); return err }, xdr.ErrShortBuffer},
		{"string over declared max", []byte{0, 0, 0, 3, 'a', 'b', 'c', 0}, func(d *xdr.Decoder) error { _, err := d.String(2); return err }, xdr.ErrTooLarge},
		{"string body short", []byte{0, 0, 0, 3, 'a'}, func(d *xdr.Decoder) error { _, err := d.String(0); return err }, xdr.ErrShortBuffer},
		{"string length short", nil, func(d *xdr.Decoder) error { _, err := d.String(0); return err }, xdr.ErrShortBuffer},
		{"string non-zero pad", []byte{0, 0, 0, 1, 'a', 0, 0, 9}, func(d *xdr.Decoder) error { _, err := d.String(0); return err }, xdr.ErrInvalid},
		{"array over declared max", []byte{0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, func(d *xdr.Decoder) error { _, err := d.ArrayLen(2); return err }, xdr.ErrTooLarge},
		{"array over limit", []byte{0xff, 0xff, 0xff, 0xff}, func(d *xdr.Decoder) error { _, err := d.ArrayLen(0); return err }, xdr.ErrTooLarge},
		{"array cannot fit input", []byte{0, 0, 0, 3, 0, 0, 0, 0}, func(d *xdr.Decoder) error { _, err := d.ArrayLen(0); return err }, xdr.ErrShortBuffer},
		{"array length short", nil, func(d *xdr.Decoder) error { _, err := d.ArrayLen(0); return err }, xdr.ErrShortBuffer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := xdr.NewDecoder(tt.in, xdr.Limits{})
			if err := tt.do(d); !errors.Is(err, tt.want) {
				t.Errorf("%s: decode error = %v, want %v", tt.name, err, tt.want)
			}
		})
	}
}

func TestDecoderValues(t *testing.T) {
	t.Parallel()
	var e xdr.Encoder
	e.Uint32(0xdeadbeef)
	e.Int32(-5)
	e.Uint64(1 << 40)
	e.Int64(-(1 << 40))
	e.Bool(true)
	e.FixedOpaque([]byte{1, 2, 3})
	if err := e.Opaque([]byte("xy"), 4); err != nil {
		t.Fatal(err)
	}
	if err := e.String("héllo", 0); err != nil {
		t.Fatal(err)
	}

	d := xdr.NewDecoder(e.Bytes(), xdr.Limits{})
	if v, err := d.Uint32(); err != nil || v != 0xdeadbeef {
		t.Errorf("Uint32 = %x, %v", v, err)
	}
	if v, err := d.Int32(); err != nil || v != -5 {
		t.Errorf("Int32 = %d, %v", v, err)
	}
	if v, err := d.Uint64(); err != nil || v != 1<<40 {
		t.Errorf("Uint64 = %d, %v", v, err)
	}
	if v, err := d.Int64(); err != nil || v != -(1<<40) {
		t.Errorf("Int64 = %d, %v", v, err)
	}
	if v, err := d.Bool(); err != nil || !v {
		t.Errorf("Bool = %v, %v", v, err)
	}
	if v, err := d.FixedOpaque(3); err != nil || !bytes.Equal(v, []byte{1, 2, 3}) {
		t.Errorf("FixedOpaque = %v, %v", v, err)
	}
	if v, err := d.Opaque(4); err != nil || string(v) != "xy" {
		t.Errorf("Opaque = %q, %v", v, err)
	}
	if v, err := d.String(0); err != nil || v != "héllo" {
		t.Errorf("String = %q, %v", v, err)
	}
	if d.Remaining() != 0 || d.Offset() != e.Len() {
		t.Errorf("Remaining = %d, Offset = %d, want 0, %d", d.Remaining(), d.Offset(), e.Len())
	}
}

func TestDecoderCopiesOpaque(t *testing.T) {
	t.Parallel()
	in := []byte{0, 0, 0, 2, 'a', 'b', 0, 0}
	d := xdr.NewDecoder(in, xdr.Limits{})
	got, err := d.Opaque(0)
	if err != nil {
		t.Fatal(err)
	}
	in[4] = 'z'
	if string(got) != "ab" {
		t.Errorf("decoded opaque aliases the input: %q", got)
	}
}

func TestDecoderAliasOpaque(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		minLen    int
		n         int
		fixed     bool
		wantAlias bool
	}{
		{name: "below threshold copies", minLen: 8, n: 7},
		{name: "at threshold aliases", minLen: 8, n: 8, wantAlias: true},
		{name: "above threshold aliases", minLen: 8, n: 13, wantAlias: true},
		{name: "fixed opaque aliases", minLen: 8, n: 13, fixed: true, wantAlias: true},
		{name: "disabled copies", minLen: 0, n: 13},
		{name: "negative disables", minLen: -1, n: 13},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data := bytes.Repeat([]byte{'a'}, tt.n)
			e := xdr.NewEncoder(nil)
			if tt.fixed {
				e.FixedOpaque(data)
			} else if err := e.Opaque(data, 0); err != nil {
				t.Fatal(err)
			}
			in := append(e.Bytes(), 'T') // a trailing byte the result must not reach
			d := xdr.NewDecoder(in, xdr.Limits{})
			d.AliasOpaque(tt.minLen)
			var got []byte
			var err error
			if tt.fixed {
				got, err = d.FixedOpaque(tt.n)
			} else {
				got, err = d.Opaque(0)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("decoded %q, want %q", got, data)
			}
			if tt.wantAlias && cap(got) != len(got) {
				t.Errorf("cap = %d, want %d: an append would write into the input", cap(got), len(got))
			}
			off := 4
			if tt.fixed {
				off = 0
			}
			in[off] = 'z'
			if aliased := got[0] == 'z'; aliased != tt.wantAlias {
				t.Errorf("result aliases input = %v, want %v", aliased, tt.wantAlias)
			}
		})
	}
}

func TestDecoderAliasOpaqueKeepsChecks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		in     []byte
		limits xdr.Limits
		want   error
	}{
		{"short body", []byte{0, 0, 0, 8, 1, 2}, xdr.Limits{}, xdr.ErrShortBuffer},
		{"non-zero pad", []byte{0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 1, 0}, xdr.Limits{}, xdr.ErrInvalid},
		{"over limit", []byte{0, 0, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0}, xdr.Limits{MaxOpaque: 4}, xdr.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := xdr.NewDecoder(tt.in, tt.limits)
			d.AliasOpaque(1)
			if _, err := d.Opaque(0); !errors.Is(err, tt.want) {
				t.Errorf("Opaque error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDecoderLimitsApply(t *testing.T) {
	t.Parallel()
	d := xdr.NewDecoder([]byte{0, 0, 0, 3, 1, 2, 3, 0}, xdr.Limits{MaxOpaque: 2})
	if _, err := d.Opaque(0); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("Opaque error = %v, want ErrTooLarge", err)
	}
	d = xdr.NewDecoder([]byte{0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, xdr.Limits{MaxArray: 2})
	if _, err := d.ArrayLen(0); !errors.Is(err, xdr.ErrTooLarge) {
		t.Errorf("ArrayLen error = %v, want ErrTooLarge", err)
	}
}

func TestDecoderDefaultLimits(t *testing.T) {
	t.Parallel()
	got := xdr.NewDecoder(nil, xdr.Limits{}).Limits()
	if got != xdr.DefaultLimits {
		t.Errorf("Limits() = %+v, want %+v", got, xdr.DefaultLimits)
	}
	custom := xdr.Limits{MaxOpaque: 1, MaxArray: 2, MaxDepth: 3}
	if got := xdr.NewDecoder(nil, custom).Limits(); got != custom {
		t.Errorf("Limits() = %+v, want %+v", got, custom)
	}
}

func TestEnterLeave(t *testing.T) {
	t.Parallel()
	d := xdr.NewDecoder(nil, xdr.Limits{MaxDepth: 2})
	for range 2 {
		if err := d.Enter(); err != nil {
			t.Fatalf("Enter: %v", err)
		}
	}
	if err := d.Enter(); !errors.Is(err, xdr.ErrTooLarge) {
		t.Fatalf("third Enter error = %v, want ErrTooLarge", err)
	}
	for range 3 {
		d.Leave()
	}
	if err := d.Enter(); err != nil {
		t.Errorf("Enter after Leave: %v", err)
	}
}

type pair struct {
	A uint32
	B string
}

func (p *pair) MarshalXDR(e *xdr.Encoder) error {
	e.Uint32(p.A)
	return e.String(p.B, 16)
}

func (p *pair) UnmarshalXDR(d *xdr.Decoder) error {
	var err error
	if p.A, err = d.Uint32(); err != nil {
		return err
	}
	p.B, err = d.String(16)
	return err
}

var (
	_ xdr.Marshaler   = (*pair)(nil)
	_ xdr.Unmarshaler = (*pair)(nil)
)

func TestMarshalerRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []pair{{}, {A: 1, B: "x"}, {A: 1 << 31, B: "sixteen chars!!!!"[:16]}}
	for _, in := range tests {
		var e xdr.Encoder
		if err := in.MarshalXDR(&e); err != nil {
			t.Fatalf("marshal %+v: %v", in, err)
		}
		var out pair
		d := xdr.NewDecoder(e.Bytes(), xdr.Limits{})
		if err := out.UnmarshalXDR(d); err != nil {
			t.Fatalf("unmarshal %+v: %v", in, err)
		}
		if out != in {
			t.Errorf("round trip = %+v, want %+v", out, in)
		}
	}
}

func FuzzDecoder(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 1, 7, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 2})
	f.Fuzz(func(t *testing.T, in []byte) {
		d := xdr.NewDecoder(in, xdr.Limits{MaxOpaque: 1 << 10, MaxArray: 1 << 10, MaxDepth: 8})
		for d.Remaining() > 0 {
			before := d.Offset()
			var err error
			switch before % 7 {
			case 0:
				_, err = d.Uint32()
			case 1:
				_, err = d.Uint64()
			case 2:
				_, err = d.Bool()
			case 3:
				_, err = d.Opaque(64)
			case 4:
				_, err = d.String(0)
			case 5:
				var n int
				n, err = d.ArrayLen(32)
				if err == nil && n*4 > d.Remaining() {
					t.Fatalf("ArrayLen %d accepted with %d bytes left", n, d.Remaining())
				}
			case 6:
				_, err = d.FixedOpaque(5)
			}
			if err != nil {
				return
			}
			if d.Offset() <= before || d.Offset() > len(in) || d.Offset()%4 != 0 && before%4 == 0 {
				t.Fatalf("offset moved from %d to %d (len %d)", before, d.Offset(), len(in))
			}
		}
	})
}
