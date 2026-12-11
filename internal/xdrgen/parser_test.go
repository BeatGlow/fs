package xdrgen_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/internal/xdrgen"
)

func TestParseErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		line int
		msg  string
	}{
		{"unterminated comment", "const A = 1;\n/* open\n\n", 2, "unterminated comment"},
		{"bad character", "const A = 1;\nconst B = $;\n", 2, "unexpected character '$'"},
		{"control character", "\x01", 1, "unexpected character 0x01"},
		{"missing semicolon", "const A = 1\nconst B = 2;\n", 2, `expected ";"`},
		{"const needs number", "const A = B;\n", 1, "expected number"},
		{"bad number", "const A = 0x;\n", 1, "invalid number"},
		{"top level junk", "\n\n;", 3, "unexpected \";\" at top level"},
		{"top level keyword", "int x;", 1, "unexpected \"int\" at top level"},
		{"duplicate const", "const A = 1;\nconst A = 2;\n", 2, "redefines"},
		{"duplicate type", "struct a { int x; };\nstruct a { int y; };\n", 2, "redefined"},
		{"duplicate enum member", "const X = 1;\nenum e { X = 2 };\n", 2, "redefines"},
		{"keyword as name", "struct int { int x; };", 1, "unexpected keyword"},
		{"enum missing equals", "enum e { A };", 1, `expected "="`},
		{"enum empty", "enum e { };", 1, "expected identifier"},
		{"void field", "struct s {\n void;\n};", 2, "void is not allowed"},
		{"void typedef", "typedef void v;", 1, "void is not allowed"},
		{"opaque without size", "struct s { opaque x; };", 1, "opaque needs"},
		{"string fixed", "struct s { string x[4]; };", 1, "string needs"},
		{"optional array", "struct s { int *x<>; };", 1, "optional data cannot be an array"},
		{"optional fixed", "struct s { int *x[2]; };", 1, "optional data cannot be an array"},
		{"inline union", "struct s {\n union u { case 1: int x; } v;\n};", 2, "inline union definitions are not supported"},
		{"inline enum", "struct s { enum e { A = 1 } v; };", 1, "inline enum"},
		{"union without arms", "union u switch (int x) { };", 1, "has no arms"},
		{"union missing case", "union u switch (int x) {\n int y;\n};", 2, `expected "case" or "default"`},
		{"union array discriminant", "union u switch (int x<>) { case 1: void; };", 1, "discriminant must be a plain scalar"},
		{"union void discriminant", "union u switch (void) { case 1: void; };", 1, "void is not allowed"},
		{"union no switch", "union u { case 1: void; };", 1, `expected "switch"`},
		{"struct unterminated", "struct s { int x;", 1, `expected type, found end of file`},
		{"program no versions", "program P { } = 1;", 1, "no versions"},
		{"version no procs", "program P { version V { } = 1; } = 1;", 1, "no procedures"},
		{"proc missing paren", "program P { version V { void N void = 0; } = 1; } = 1;", 1, `expected "("`},
		{"program missing number", "program P { version V { void N(void) = 0; } = 1; };", 1, `expected "="`},
		{"missing array close", "struct s { int x[4; };", 1, `expected "]"`},
		{"missing array close var", "struct s { int x<4; };", 1, `expected ">"`},
		{"typedef bad size", "typedef opaque x[;", 1, "expected number or constant name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := xdrgen.Parse("t.x", []byte(tt.src))
			var perr *xdrgen.Error
			if !errors.As(err, &perr) {
				t.Fatalf("error = %v, want *xdrgen.Error", err)
			}
			if perr.Line != tt.line || !strings.Contains(perr.Msg, tt.msg) || perr.File != "t.x" {
				t.Errorf("Parse error = %q (line %d), want line %d containing %q", err, perr.Line, tt.line, tt.msg)
			}
		})
	}
}

func TestErrorFormat(t *testing.T) {
	t.Parallel()
	tests := []struct {
		err  xdrgen.Error
		want string
	}{
		{xdrgen.Error{File: "a.x", Line: 3, Msg: "bad"}, "a.x:3: bad"},
		{xdrgen.Error{File: "a.x", Msg: "bad"}, "a.x: bad"},
	}
	for _, tt := range tests {
		if got := tt.err.Error(); got != tt.want {
			t.Errorf("Error() = %q, want %q", got, tt.want)
		}
	}
}

func TestParseAccepts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
	}{
		{"empty", ""},
		{"comments only", "/* a */ // b\n"},
		{"passthrough", "%#include <x.h>\n  % indented\nconst A = 1;\n"},
		{"all scalars", "struct s { int a; unsigned b; unsigned int c; hyper d; unsigned hyper e; bool f; };"},
		{"long", "typedef long int32; typedef unsigned long uint32;"},
		{"enum trailing comma", "enum e { A = 1, B = 2, };"},
		{"negative and hex", "const A = -1; const B = 0x1F; const C = 010;"},
		{"struct ref keywords", "struct a { int x; }; struct b { struct a v; };"},
		{"fallthrough and default", "union u switch (int x) { case 1: case 2: int a; default: void; };"},
		{"program", "program P { version V { void N(void) = 0; int M(int, int) = 1; } = 1; } = 100;"},
		{"line comment before struct", "// c\nstruct s { int x; };"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := xdrgen.Parse("t.x", []byte(tt.src)); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseStructure(t *testing.T) {
	t.Parallel()
	src := `const N = 4;
struct s { opaque a[N]; string b<8>; int *c; uint32_t d<>; };
union u switch (bool b) { case TRUE: int x; case FALSE: void; };
program P { version V { int PROC(s, u) = 3; } = 2; } = 1;
`
	spec, err := xdrgen.Parse("t.x", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Consts) != 1 || len(spec.Defs) != 2 || len(spec.Programs) != 1 {
		t.Fatalf("counts: %d consts, %d defs, %d programs", len(spec.Consts), len(spec.Defs), len(spec.Programs))
	}
	s, ok := spec.Defs[0].(*xdrgen.Struct)
	if !ok || len(s.Fields) != 4 {
		t.Fatalf("struct = %#v", spec.Defs[0])
	}
	if f := s.Fields[0]; f.Mod != xdrgen.ModFixed || f.Kind != xdrgen.KindOpaque || f.Size.Text != "N" {
		t.Errorf("field a = %+v", f)
	}
	if f := s.Fields[1]; f.Mod != xdrgen.ModVar || f.Kind != xdrgen.KindString || f.Size.Text != "8" {
		t.Errorf("field b = %+v", f)
	}
	if f := s.Fields[2]; f.Mod != xdrgen.ModOptional {
		t.Errorf("field c = %+v", f)
	}
	if f := s.Fields[3]; f.Mod != xdrgen.ModVar || f.Size.Text != "" || f.Type != "uint32_t" {
		t.Errorf("field d = %+v", f)
	}
	u := spec.Defs[1].(*xdrgen.Union)
	if len(u.Arms) != 2 || u.Arms[1].Decl != nil || u.Arms[0].Decl.Name != "x" {
		t.Errorf("union arms = %+v", u.Arms)
	}
	pr := spec.Programs[0]
	if pr.Number.Text != "1" || pr.Versions[0].Procs[0].Number.Text != "3" || len(pr.Versions[0].Procs[0].Args) != 2 {
		t.Errorf("program = %+v", pr)
	}
	for _, d := range spec.Defs {
		if d.DefLine() == 0 || d.DefFile() != "t.x" || d.DefName() == "" {
			t.Errorf("def metadata missing: %#v", d)
		}
	}
}

func TestParseTypedefMetadata(t *testing.T) {
	t.Parallel()
	spec, err := xdrgen.Parse("t.x", []byte("\ntypedef opaque fh<4>;\nenum e { A = 1 };"))
	if err != nil {
		t.Fatal(err)
	}
	td := spec.Defs[0]
	if td.DefName() != "fh" || td.DefLine() != 2 || td.DefFile() != "t.x" {
		t.Errorf("typedef metadata: %q %d %q", td.DefName(), td.DefLine(), td.DefFile())
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	a, err := xdrgen.Parse("a.x", []byte("const A = 1; struct s { int x; };"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := xdrgen.Parse("b.x", []byte("struct t { s v; };"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := xdrgen.Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Defs) != 2 || len(m.Consts) != 1 {
		t.Errorf("merged = %d defs, %d consts", len(m.Defs), len(m.Consts))
	}
	dup, err := xdrgen.Parse("c.x", []byte("struct s { int y; };"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xdrgen.Merge(a, dup); err == nil || !strings.Contains(err.Error(), "c.x:1") {
		t.Errorf("duplicate across files: error = %v", err)
	}
}

func TestParseRealSpecs(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"nfs4_2_prot.x", "nfs4_prot.x"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src, err := os.ReadFile("../../docs/nfs/xdr/" + name)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := xdrgen.Parse(name, src)
			if err != nil {
				t.Fatal(err)
			}
			if len(spec.Consts) < 100 || len(spec.Defs) < 200 || len(spec.Programs) != 2 {
				t.Errorf("suspiciously small: %d consts, %d defs, %d programs", len(spec.Consts), len(spec.Defs), len(spec.Programs))
			}
		})
	}
}

func TestGenerateRealSpecs(t *testing.T) {
	t.Parallel()
	extra := "const AUTH_NONE = 0; const AUTH_SYS = 1; const RPCSEC_GSS = 6;\n" +
		"struct authsys_parms { unsigned int stamp; string machinename<255>; unsigned int uid; unsigned int gid; unsigned int gids<16>; };\n"
	for _, name := range []string{"nfs4_2_prot.x", "nfs4_prot.x"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			src, err := os.ReadFile("../../docs/nfs/xdr/" + name)
			if err != nil {
				t.Fatal(err)
			}
			spec, err := xdrgen.Parse(name, src)
			if err != nil {
				t.Fatal(err)
			}
			ex, err := xdrgen.Parse("extra.x", []byte(extra))
			if err != nil {
				t.Fatal(err)
			}
			merged, err := xdrgen.Merge(ex, spec)
			if err != nil {
				t.Fatal(err)
			}
			out, err := xdrgen.Generate(merged, xdrgen.Config{Package: "p"})
			if err != nil {
				t.Fatal(err)
			}
			typeCheck(t, name, out)
		})
	}
}

func FuzzParse(f *testing.F) {
	seeds, _ := os.ReadDir("testdata")
	for _, s := range seeds {
		if strings.HasSuffix(s.Name(), ".x") {
			b, err := os.ReadFile("testdata/" + s.Name())
			if err == nil {
				f.Add(b)
			}
		}
	}
	f.Add([]byte("union u switch (int x) { case 1: case 2: int a; default: void; };"))
	f.Add([]byte("struct s { opaque a[4]; string b<>; s *c; };"))
	f.Add([]byte("program P { version V { void N(void) = 0; } = 1; } = 2;"))
	f.Fuzz(func(t *testing.T, src []byte) {
		spec, err := xdrgen.Parse("fuzz.x", src)
		if err != nil {
			var perr *xdrgen.Error
			if !errors.As(err, &perr) {
				t.Fatalf("error %v is not *xdrgen.Error", err)
			}
			return
		}
		// Generation must not panic; it may reject the spec.
		out, err := xdrgen.Generate(spec, xdrgen.Config{Package: "fuzz"})
		if err == nil && len(out) == 0 {
			t.Fatal("empty output without error")
		}
	})
}

// TestParseLong checks that long and unsigned long are the 32-bit int and
// unsigned int. RFC 1813 declares its uint32 and int32 that way.
func TestParseLong(t *testing.T) {
	t.Parallel()
	spec, err := xdrgen.Parse("t.x", []byte("struct s { long a; unsigned long b; int c; unsigned int d; };"))
	if err != nil {
		t.Fatal(err)
	}
	s, ok := spec.Defs[0].(*xdrgen.Struct)
	if !ok || len(s.Fields) != 4 {
		t.Fatalf("struct = %#v", spec.Defs[0])
	}
	want := []xdrgen.Kind{xdrgen.KindInt, xdrgen.KindUint, xdrgen.KindInt, xdrgen.KindUint}
	for i, f := range s.Fields {
		if f.Kind != want[i] {
			t.Errorf("field %s has kind %v, want %v", f.Name, f.Kind, want[i])
		}
	}
}
