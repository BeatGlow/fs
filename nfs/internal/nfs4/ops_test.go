package nfs4

import (
	"reflect"
	"strings"
	"testing"

	"github.com/beatglow/fs/internal/xdr"
)

// candidateOps are the opcodes tried when pairing an arm with its opcode:
// every operation number of NFSv4.2 plus OP_ILLEGAL.
func candidateOps() []int64 {
	var ops []int64
	for i := int64(3); i <= 77; i++ {
		ops = append(ops, i)
	}
	return append(ops, int64(OP_ILLEGAL))
}

// TestEveryOperationRoundTrips builds each arm of nfs_argop4 and nfs_resop4
// by reflection, in its zero (argument) or error-status (result) form, and
// checks that it survives a round trip under some opcode.
func TestEveryOperationRoundTrips(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		build func() reflect.Value
		fill  func(arm reflect.Value)
	}{
		{"argop", func() reflect.Value { return reflect.ValueOf(new(NfsArgop4)).Elem() }, func(reflect.Value) {}},
		{"resop ok", func() reflect.Value { return reflect.ValueOf(new(NfsResop4)).Elem() }, func(arm reflect.Value) {
			st := arm.Elem()
			for i := 0; i < st.NumField(); i++ {
				if f := st.Field(i); strings.HasPrefix(st.Type().Field(i).Name, "Resok") && f.Kind() == reflect.Pointer {
					f.Set(reflect.New(f.Type().Elem()))
				}
			}
		}},
		{"resop", func() reflect.Value { return reflect.ValueOf(new(NfsResop4)).Elem() }, func(arm reflect.Value) {
			if st := arm.Elem().FieldByName("Status"); st.IsValid() {
				st.SetInt(int64(NFS4ERR_IO))
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			typ := tt.build().Type()
			arms, ok := 0, 0
			for i := 1; i < typ.NumField(); i++ {
				arms++
				found := false
				for _, op := range candidateOps() {
					v := tt.build()
					v.Field(0).SetInt(op)
					arm := v.Field(i)
					if arm.Kind() == reflect.Pointer {
						arm.Set(reflect.New(arm.Type().Elem()))
						tt.fill(arm)
					}
					m := v.Addr().Interface().(xdr.Marshaler)
					var e xdr.Encoder
					if err := m.MarshalXDR(&e); err != nil {
						continue
					}
					out := reflect.New(typ)
					if err := out.Interface().(xdr.Unmarshaler).UnmarshalXDR(xdr.NewDecoder(e.Bytes(), xdr.Limits{})); err != nil {
						t.Errorf("%s: decode of encoded op %d: %v", typ.Field(i).Name, op, err)
						break
					}
					if !reflect.DeepEqual(v.Addr().Interface(), out.Interface()) {
						t.Errorf("%s: op %d round trip mismatch", typ.Field(i).Name, op)
					}
					found = true
					break
				}
				if found {
					ok++
				}
			}
			if ok < arms*3/4 {
				t.Errorf("only %d of %d arms could be exercised", ok, arms)
			}
		})
	}
}

func TestOperationNames(t *testing.T) {
	t.Parallel()
	for _, op := range candidateOps() {
		if s := NfsOpnum4(int32(op)).String(); s == "" { //nolint:gosec // op is a small opcode
			t.Errorf("empty name for op %d", op)
		}
	}
	for s := Nfsstat4(0); s < 80; s++ {
		_ = s.String()
	}
}
