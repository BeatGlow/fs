// Command xdrgen generates Go XDR types from RPCL (.x) files.
//
// Usage:
//
//	xdrgen -in file.x [-in more.x] -pkg name -out file.go
//	       [-roots Type1,Type2 | -roots roots.txt] [-prefix-strip]
//
// -roots takes a comma-separated list of type names or the path of a file
// with one type name per line ('#' starts a comment). Without -roots every
// type is generated. -prefix-strip drops the "prefix_" shared by all fields
// of a struct from the Go field names. See package xdrgen for the mapping
// rules.
package main
