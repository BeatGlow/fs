// Package xdrgen implements a Go code generator for RPC language
// specifications.
//
// It parses RPCL (RFC 4506 section 6 and RFC 5531 section 12) and generates
// encoders and decoders on top of package
// [github.com/BeatGlow/fs/internal/xdr].
//
// # Name mapping
//
// Type names become exported CamelCase: the name is split at underscores
// and the first letter of each part is upper-cased, the rest is kept.
// nfs_fh4 becomes NfsFh4, READ4args stays READ4args and utf8str_cs becomes
// Utf8StrCs.
//
// Field and union arm names get the same treatment. With
// Config.StripFieldPrefix, a struct whose fields all share one
// "prefix_" (as in NFS, for example "ca_cookie") loses that prefix, so
// ca_cookie becomes Cookie.
//
// Constants and enum members keep their specification spelling
// (NFS4_OK, OP_ACCESS) and are emitted as Go constants. Enum members are
// typed with the generated enum type; plain constants are untyped.
//
// # Type mapping
//
//   - enum: named int32 with a String method; decoding does not reject
//     values outside the enum.
//   - struct: struct with one field per member.
//   - union: struct holding the discriminant and one field per non-void
//     arm. Arms whose type is a struct or union are pointers, and the
//     encoder checks that exactly the selected arm is set. Other arms are
//     plain values. Decoding rejects a discriminant that matches no arm
//     and no default with [github.com/BeatGlow/fs/internal/xdr.ErrInvalid].
//   - typedef: a defined type (not an alias) with its own methods.
//   - opaque<N>: []byte; opaque[N]: [N]byte; string<N>: string.
//   - T<N>: []T; T[N]: [N]T; *T: *T.
//   - int, unsigned int, hyper, unsigned hyper, bool: int32, uint32,
//     int64, uint64, bool. long and unsigned long, which RFC 1813 uses to
//     declare its int32 and uint32, are the same as int and unsigned int.
//     The names int32_t, uint32_t, int64_t and uint64_t are accepted when
//     the specification does not define them.
//
// Every generated type has MarshalXDR and UnmarshalXDR methods. Declared maxima
// are enforced on both sides. A struct whose last field is an optional pointer
// to itself (a linked list) is encoded and decoded iteratively; other optional
// data is bounded by [github.com/BeatGlow/fs/internal/xdr.Decoder.Enter].
package xdrgen
