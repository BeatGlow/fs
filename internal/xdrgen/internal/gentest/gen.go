// Package gentest holds generated code for the xdrgen snippets in
// ../../testdata, so that tests can exercise the generated encoders and
// decoders at run time.
package gentest

//go:generate go run github.com/beatglow/fs/internal/xdrgen/cmd/xdrgen -in ../../testdata/basic.x -pkg gentest -out zz_basic.go
//go:generate go run github.com/beatglow/fs/internal/xdrgen/cmd/xdrgen -in ../../testdata/union.x -pkg gentest -out zz_union.go
//go:generate go run github.com/beatglow/fs/internal/xdrgen/cmd/xdrgen -in ../../testdata/list.x -pkg gentest -out zz_list.go
//go:generate go run github.com/beatglow/fs/internal/xdrgen/cmd/xdrgen -in ../../testdata/prefix.x -pkg gentest -out zz_prefix.go -prefix-strip
