// Package urlopt fills a protocol's Options struct from the query string of
// a URL passed to fs.Open, using struct tags.
//
// A field takes part when it has a `url:"name"` tag; fields without a tag,
// or tagged `url:"-"`, can only be set from Go code (dialers, loggers,
// credential providers). For example:
//
//	type Options struct {
//		// Versions lists the protocol versions to try, most preferred first.
//		Versions []string `url:"vers"`
//
//		// CallTimeout bounds each protocol call.
//		CallTimeout time.Duration `url:"timeout"`
//	}
//
// Supported field types are string, bool, the signed and unsigned integer
// types, float64, time.Duration, types implementing encoding.TextUnmarshaler,
// and slices of these. Slice values are comma-separated, and a key may also
// be repeated. A bool key given without a value ("?anonymous") means true.
// Durations use time.ParseDuration syntax ("30s", "1m30s").
//
// A field holding a secret is tagged `url:"name,secret"`. Errors for such a
// field never contain its value, and the underlying parse error is replaced
// by a generic one in case it quotes the input. Encode still emits the field,
// since it is the inverse of Decode; do not print its result.
//
// Decode rejects unknown keys and repeated keys for non-slice fields, so a
// typo in a URL fails loudly instead of being ignored.
package urlopt

import (
	"encoding"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Error describes a query parameter that could not be applied.
type Error struct {
	Key   string // query parameter name
	Value string // offending value, if any; empty for secret fields
	Err   error  // underlying cause

	sensitive bool // never echo Value
}

func (e *Error) Error() string {
	if e.Value == "" || e.sensitive {
		return fmt.Sprintf("urlopt: parameter %q: %v", e.Key, e.Err)
	}
	return fmt.Sprintf("urlopt: parameter %q=%q: %v", e.Key, e.Value, e.Err)
}

func (e *Error) Unwrap() error { return e.Err }

var (
	// ErrUnknown reports a query parameter that no field accepts.
	ErrUnknown = errors.New("unknown parameter")
	// ErrRepeated reports a non-slice parameter given more than once.
	ErrRepeated = errors.New("parameter given more than once")
)

var (
	durationType        = reflect.TypeFor[time.Duration]()
	textUnmarshalerType = reflect.TypeFor[encoding.TextUnmarshaler]()
)

type field struct {
	key    string
	index  []int
	secret bool
	scalar bool // takes one value: not a slice, or a slice type that unmarshals itself
}

// table is the field table of one struct type.
type table struct {
	fields []field
	byKey  map[string]int // key -> position in fields
}

// tables caches the table of each struct type, so that reflection over the
// type and its tags runs once per type and not once per call. Only successful
// results are stored.
var tables sync.Map // reflect.Type -> *table

// tableOf returns the table of struct type t.
func tableOf(t reflect.Type) (*table, error) {
	if tb, ok := tables.Load(t); ok {
		return tb.(*table), nil
	}
	fs, err := fields(t)
	if err != nil {
		return nil, err
	}
	tb := &table{fields: fs, byKey: make(map[string]int, len(fs))}
	for i, f := range fs {
		tb.byKey[f.key] = i
	}
	actual, _ := tables.LoadOrStore(t, tb)
	return actual.(*table), nil
}

// newError builds the *Error for key k. For a secret field the value and the
// underlying message are dropped.
func (f field) newError(v string, err error) *Error {
	if f.secret {
		return &Error{Key: f.key, Err: errors.New("invalid value"), sensitive: true}
	}
	return &Error{Key: f.key, Value: v, Err: err}
}

// fields returns the tagged fields of struct type t, including fields of
// embedded structs, sorted by key.
func fields(t reflect.Type) ([]field, error) {
	var out []field
	seen := map[string]bool{}
	var walk func(t reflect.Type, prefix []int) error
	walk = func(t reflect.Type, prefix []int) error {
		for i := range t.NumField() {
			sf := t.Field(i)
			idx := append(slices.Clone(prefix), i)
			tag, ok := sf.Tag.Lookup("url")
			if sf.Anonymous && !ok && sf.Type.Kind() == reflect.Struct {
				if err := walk(sf.Type, idx); err != nil {
					return err
				}
				continue
			}
			if !ok || tag == "-" {
				continue
			}
			if !sf.IsExported() {
				return fmt.Errorf("urlopt: unexported field %s has a url tag", sf.Name)
			}
			name, opt, hasOpt := strings.Cut(tag, ",")
			if name == "" {
				return fmt.Errorf("urlopt: field %s has an empty url tag", sf.Name)
			}
			if hasOpt && opt != "secret" {
				return fmt.Errorf("urlopt: field %s: unknown url tag option %q", sf.Name, opt)
			}
			tag = name
			if seen[tag] {
				return fmt.Errorf("urlopt: url tag %q used twice", tag)
			}
			if !supported(sf.Type) {
				return fmt.Errorf("urlopt: field %s has unsupported type %s", sf.Name, sf.Type)
			}
			seen[tag] = true
			scalar := sf.Type.Kind() != reflect.Slice || sf.Type.Implements(textUnmarshalerType) ||
				reflect.PointerTo(sf.Type).Implements(textUnmarshalerType)
			out = append(out, field{key: tag, index: idx, secret: hasOpt, scalar: scalar})
		}
		return nil
	}
	if err := walk(t, nil); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b field) int { return strings.Compare(a.key, b.key) })
	return out, nil
}

func supported(t reflect.Type) bool {
	if reflect.PointerTo(t).Implements(textUnmarshalerType) || t == durationType {
		return true
	}
	switch t.Kind() {
	case reflect.String, reflect.Bool, reflect.Float64,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	case reflect.Slice:
		return t.Elem().Kind() != reflect.Slice && supported(t.Elem())
	}
	return false
}

func structValue(dst any) (reflect.Value, error) {
	v := reflect.ValueOf(dst)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return reflect.Value{}, fmt.Errorf("urlopt: want a non-nil pointer to a struct, got %T", dst)
	}
	return v.Elem(), nil
}

// Keys returns the sorted query parameter names that dst accepts.
// dst must be a pointer to a struct.
func Keys(dst any) ([]string, error) {
	v, err := structValue(dst)
	if err != nil {
		return nil, err
	}
	tb, err := tableOf(v.Type())
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(tb.fields))
	for i, f := range tb.fields {
		keys[i] = f.key
	}
	return keys, nil
}

// Decode sets the fields of the struct dst points to from q. Fields whose
// key is absent from q keep their current value, so callers can fill in
// defaults first or apply defaults afterwards. Errors are *Error values.
func Decode(dst any, q url.Values) error {
	v, err := structValue(dst)
	if err != nil {
		return err
	}
	tb, err := tableOf(v.Type())
	if err != nil {
		return err
	}
	// Keys are visited in sorted order so the first error is deterministic.
	var keyBuf [32]string
	keys := keyBuf[:0]
	for k := range q {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		i, ok := tb.byKey[k]
		if !ok {
			return &Error{Key: k, Err: ErrUnknown}
		}
		f := tb.fields[i]
		fv := v.FieldByIndex(f.index)
		vals := q[k]
		if len(vals) == 0 {
			continue
		}
		if f.scalar {
			if len(vals) > 1 {
				return &Error{Key: k, Err: ErrRepeated}
			}
			if err := set(fv, vals[0]); err != nil {
				return f.newError(vals[0], err)
			}
			continue
		}
		var parts []string
		for _, s := range vals {
			for p := range strings.SplitSeq(s, ",") {
				if p = strings.TrimSpace(p); p != "" {
					parts = append(parts, p)
				}
			}
		}
		sl := reflect.MakeSlice(fv.Type(), len(parts), len(parts))
		for i, p := range parts {
			if err := set(sl.Index(i), p); err != nil {
				return f.newError(p, err)
			}
		}
		fv.Set(sl)
	}
	return nil
}

func set(v reflect.Value, s string) error {
	if u, ok := v.Addr().Interface().(encoding.TextUnmarshaler); ok {
		return u.UnmarshalText([]byte(s))
	}
	if v.Type() == durationType {
		d, err := time.ParseDuration(s)
		if err != nil {
			return errors.New("invalid duration")
		}
		v.SetInt(int64(d))
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(s)
	case reflect.Bool:
		if s == "" {
			v.SetBool(true)
			return nil
		}
		b, err := strconv.ParseBool(s)
		if err != nil {
			return errors.New("invalid boolean")
		}
		v.SetBool(b)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(s, 0, v.Type().Bits())
		if err != nil {
			return errors.New("invalid integer")
		}
		v.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(s, 0, v.Type().Bits())
		if err != nil {
			return errors.New("invalid unsigned integer")
		}
		v.SetUint(n)
	case reflect.Float64:
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return errors.New("invalid number")
		}
		v.SetFloat(f)
	default:
		return fmt.Errorf("unsupported type %s", v.Type())
	}
	return nil
}

// Encode returns the query parameters for the non-zero tagged fields of the
// struct src points to (or of src itself, if it is a struct value). It is
// the inverse of Decode for the supported types, which makes it useful for
// round-trip tests and for printing effective options.
func Encode(src any) (url.Values, error) {
	v := reflect.ValueOf(src)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil, fmt.Errorf("urlopt: want a struct or pointer to a struct, got %T", src)
	}
	tb, err := tableOf(v.Type())
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	for _, f := range tb.fields {
		fv := v.FieldByIndex(f.index)
		if fv.IsZero() {
			continue
		}
		if fv.Kind() == reflect.Slice && !isText(fv.Type()) {
			parts := make([]string, fv.Len())
			for i := range parts {
				parts[i] = format(fv.Index(i))
			}
			q.Set(f.key, strings.Join(parts, ","))
			continue
		}
		q.Set(f.key, format(fv))
	}
	return q, nil
}

func isText(t reflect.Type) bool {
	return t.Implements(reflect.TypeFor[encoding.TextMarshaler]())
}

func format(v reflect.Value) string {
	if m, ok := v.Interface().(encoding.TextMarshaler); ok {
		b, err := m.MarshalText()
		if err == nil {
			return string(b)
		}
	}
	if v.Type() == durationType {
		return time.Duration(v.Int()).String()
	}
	switch v.Kind() {
	case reflect.Bool:
		return strconv.FormatBool(v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'g', -1, 64)
	}
	return v.String()
}
