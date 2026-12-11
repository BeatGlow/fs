// Package urlopt implements decoding of URL query parameters into a protocol's
// Options struct.
//
// It reads the query string of the URL passed to [github.com/BeatGlow/fs.Open]
// and maps each parameter to a field by its struct tag.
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
// types, float64, [time.Duration], types implementing
// [encoding.TextUnmarshaler], and slices of these. Slice values are
// comma-separated, and a key may also be repeated. A bool key given without a
// value ("?anonymous") means true. Durations use [time.ParseDuration] syntax
// ("30s", "1m30s").
//
// A field holding a secret is tagged `url:"name,secret"`. Errors for such a
// field never contain its value, and the underlying parse error is replaced
// by a generic one in case it quotes the input. [Encode] still emits the field,
// since it is the inverse of [Decode]; do not print its result.
//
// Decode rejects unknown keys and repeated keys for non-slice fields, so a
// typo in a URL fails loudly instead of being ignored.
package urlopt
