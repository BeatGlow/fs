package nfs4

import (
	"bytes"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/BeatGlow/fs/internal/xdr"
)

// filler builds random values of generated types by reflection. A struct is
// accepted only if it marshals, which steers unions to a consistent
// discriminant and arm.
type filler struct {
	rnd *rand.Rand
}

func (f *filler) fill(v reflect.Value, depth int) {
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(f.rnd.IntN(2) == 0)
	case reflect.Int32, reflect.Int64:
		v.SetInt(int64(f.rnd.IntN(1 << 20)))
	case reflect.Uint32, reflect.Uint64, reflect.Uint8:
		v.SetUint(uint64(f.rnd.IntN(1 << 8))) //nolint:gosec // bounded by 1<<8
	case reflect.String:
		v.SetString(string(rune('a' + f.rnd.IntN(26)))) //nolint:gosec // bounded by 26
	case reflect.Array:
		for i := range v.Len() {
			f.fill(v.Index(i), depth+1)
		}
	case reflect.Slice:
		if depth > 6 {
			return
		}
		n := f.rnd.IntN(3)
		if n == 0 {
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), n, n))
		for i := range n {
			f.fill(v.Index(i), depth+1)
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		f.fill(v.Elem(), depth+1)
	case reflect.Struct:
		f.fillStruct(v, depth)
	}
}

func (f *filler) fillStruct(v reflect.Value, depth int) {
	t := v.Type()
	m, ok := v.Addr().Interface().(xdr.Marshaler)
	if !ok {
		return
	}
	marshals := func() bool {
		var e xdr.Encoder
		return m.MarshalXDR(&e) == nil
	}
	if t.NumField() > 1 && isDisc(t.Field(0).Type) {
		// Union: fill one arm (or none), then scan for a discriminant the
		// encoder accepts.
		for range 30 {
			v.SetZero()
			if j := f.rnd.IntN(t.NumField()); j > 0 {
				arm := v.Field(j)
				if arm.Kind() == reflect.Pointer && depth > 8 {
					continue
				}
				f.fill(arm, depth+1)
			}
			for _, d := range f.discCandidates(v.Field(0)) {
				v.Field(0).Set(d)
				if marshals() {
					return
				}
			}
		}
		v.SetZero()
		return
	}
	for i := range t.NumField() {
		if depth > 8 && v.Field(i).Kind() == reflect.Pointer {
			continue
		}
		f.fill(v.Field(i), depth+1)
	}
	if !marshals() {
		v.SetZero()
	}
}

func isDisc(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Int32, reflect.Uint32, reflect.Bool:
		return t.PkgPath() != "" || t.Kind() == reflect.Uint32
	}
	return false
}

// discCandidates lists discriminant values to try, in random order.
func (f *filler) discCandidates(v reflect.Value) []reflect.Value {
	var out []reflect.Value
	add := func(n int64) {
		c := reflect.New(v.Type()).Elem()
		switch v.Kind() {
		case reflect.Int32:
			c.SetInt(n)
		case reflect.Uint32:
			c.SetUint(uint64(n)) //nolint:gosec // n is non-negative
		}
		out = append(out, c)
	}
	switch v.Kind() {
	case reflect.Bool:
		for _, b := range []bool{false, true} {
			c := reflect.New(v.Type()).Elem()
			c.SetBool(b)
			out = append(out, c)
		}
	case reflect.Uint32:
		for _, n := range []int64{0, 1, 6, 7} {
			add(n)
		}
	default:
		for n := int64(0); n <= 78; n++ {
			add(n)
		}
		add(int64(OP_ILLEGAL))
	}
	f.rnd.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func TestRandomCompoundRoundTrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		typ  reflect.Type
	}{
		{"args", reflect.TypeFor[COMPOUND4args]()},
		{"res", reflect.TypeFor[COMPOUND4res]()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &filler{rnd: rand.New(rand.NewPCG(1, 2))} //nolint:gosec // deterministic test data, not security
			var encoded int
			for range 600 {
				in := reflect.New(tt.typ)
				f.fill(in.Elem(), 0)
				var e xdr.Encoder
				if err := in.Interface().(xdr.Marshaler).MarshalXDR(&e); err != nil {
					continue
				}
				encoded++
				out := reflect.New(tt.typ)
				d := xdr.NewDecoder(e.Bytes(), xdr.Limits{})
				if err := out.Interface().(xdr.Unmarshaler).UnmarshalXDR(d); err != nil {
					t.Fatalf("decode: %v", err)
				}
				// Value arms that the discriminant does not select are not
				// encoded, so compare wire bytes rather than Go values.
				var again xdr.Encoder
				if err := out.Interface().(xdr.Marshaler).MarshalXDR(&again); err != nil {
					t.Fatalf("re-encode: %v", err)
				}
				if d.Remaining() != 0 || !bytes.Equal(e.Bytes(), again.Bytes()) {
					t.Fatalf("round trip mismatch (remaining %d)", d.Remaining())
				}
			}
			if encoded < 100 {
				t.Errorf("only %d of 600 random values were encodable", encoded)
			}
		})
	}
}
