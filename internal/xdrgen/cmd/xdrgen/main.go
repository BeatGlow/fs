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

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/BeatGlow/fs/internal/xdrgen"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "xdrgen: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("xdrgen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var ins listFlag
	fs.Var(&ins, "in", "input .x file (repeatable)")
	pkg := fs.String("pkg", "", "Go package name")
	out := fs.String("out", "", "output file")
	roots := fs.String("roots", "", "comma-separated type names, or a file with one per line")
	strip := fs.Bool("prefix-strip", false, "strip the shared field prefix from struct fields")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(ins) == 0 || *pkg == "" || *out == "" {
		return errors.New("-in, -pkg and -out are required")
	}
	var specs []*xdrgen.Spec
	cfg := xdrgen.Config{Package: *pkg, StripFieldPrefix: *strip}
	for _, in := range ins {
		src, err := os.ReadFile(in) //nolint:gosec // the input path is a command-line argument by design
		if err != nil {
			return err
		}
		spec, err := xdrgen.Parse(filepath.Base(in), src)
		if err != nil {
			return err
		}
		specs = append(specs, spec)
		cfg.Sources = append(cfg.Sources, filepath.Base(in))
	}
	var err error
	if cfg.Roots, err = parseRoots(*roots); err != nil {
		return err
	}
	spec, err := xdrgen.Merge(specs...)
	if err != nil {
		return err
	}
	code, err := xdrgen.Generate(spec, cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, code, 0o644) //nolint:gosec // generated source is meant to be readable
}

// parseRoots reads arg as a file if one exists, else as a comma list.
func parseRoots(arg string) ([]string, error) {
	if arg == "" {
		return nil, nil
	}
	text := arg
	//nolint:gosec // the roots path is a command-line argument by design
	if data, err := os.ReadFile(arg); err == nil {
		var lines []string
		for _, l := range strings.Split(string(data), "\n") {
			l, _, _ = strings.Cut(l, "#")
			lines = append(lines, l)
		}
		text = strings.Join(lines, ",")
	}
	return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' }), nil
}
