package xdrgen_test

import (
	"strings"
	"testing"

	"github.com/BeatGlow/fs/internal/xdrgen"
)

func TestGenerateErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		cfg  xdrgen.Config
		want string
	}{
		{"no package", "const A = 1;", xdrgen.Config{}, "Package is empty"},
		{"undefined type", "struct s { nope x; };", xdrgen.Config{}, `t.x:1: undefined type "nope"`},
		{"undefined size", "struct s { opaque x<NOPE>; };", xdrgen.Config{}, `undefined constant "NOPE"`},
		{"size out of range", "struct s { opaque x[0xffffffffff]; };", xdrgen.Config{}, "out of range"},
		{"negative size", "const N = -1;\nstruct s { opaque x<N>; };", xdrgen.Config{}, "out of range"},
		{"float", "struct s { double x; };", xdrgen.Config{}, "floating-point types are not supported"},
		{"enum out of range", "enum e { A = 0x100000000 };", xdrgen.Config{}, "out of int32 range"},
		{"enum undefined ref", "enum e { A = NOPE };", xdrgen.Config{}, "undefined constant"},
		{"union bad discriminant", "struct p { int x; };\nunion u switch (p d) { case 1: void; };", xdrgen.Config{}, "discriminant must be"},
		{"union array typedef discriminant", "typedef int a<>;\nunion u switch (a d) { case 1: void; };", xdrgen.Config{}, "discriminant must be"},
		{"union duplicate case", "union u switch (int d) { case 1: int a; case 1: int b; };", xdrgen.Config{}, "duplicate case"},
		{"union two defaults", "union u switch (int d) { default: void; default: void; };", xdrgen.Config{}, "more than one default"},
		{"union bad bool label", "union u switch (bool d) { case 5: void; };", xdrgen.Config{}, "not TRUE or FALSE"},
		{"union unsigned negative", "union u switch (unsigned int d) { case -1: void; };", xdrgen.Config{}, "out of unsigned int range"},
		{"union int too big", "union u switch (int d) { case 0x100000000: void; };", xdrgen.Config{}, "out of int range"},
		{"union undefined label", "union u switch (int d) { case NOPE: void; };", xdrgen.Config{}, "undefined constant"},
		{"union optional arm", "union u switch (int d) { case 1: int *a; };", xdrgen.Config{}, "optional arm"},
		{"union duplicate arm name", "union u switch (int d) { case 1: int a; case 2: int a; };", xdrgen.Config{}, "duplicate arm name"},
		{"union arm bad type", "union u switch (int d) { case 1: nope a; };", xdrgen.Config{}, "undefined type"},
		{"struct contains itself", "struct s { s x; };", xdrgen.Config{}, "contains itself"},
		{"mutual containment", "struct a { b x; };\nstruct b { a y; };", xdrgen.Config{}, "contains itself: a -> b -> a"},
		{"typedef cycle", "typedef a b;\ntypedef b a;", xdrgen.Config{}, "contains itself"},
		{"unknown root", "struct s { int x; };", xdrgen.Config{Roots: []string{"nope"}}, `root "nope"`},
		{"field collision", "struct s { int a_b; int a__b; };", xdrgen.Config{}, "both map to"},
		{"reserved field", "struct s { int MarshalXDR; };", xdrgen.Config{}, "reserved method name"},
		{"type collision", "struct a_b { int x; };\nstruct ab { int x; };\nstruct a__b { int y; };", xdrgen.Config{}, "Go name"},
		{"const vs type", "const Ab = 1;\nstruct ab { int x; };", xdrgen.Config{}, "Go name"},
		{"program bad number", "program P { version V { void N(void) = 0; } = 1; } = 0xffffffffff;", xdrgen.Config{}, "out of unsigned int range"},
		{"program undefined proc type", "program P { version V { nope N(void) = 0; } = 1; } = 1;", xdrgen.Config{}, "undefined type"},
		{"program undefined number", "program P { version V { void N(void) = NOPE; } = 1; } = 1;", xdrgen.Config{}, "undefined constant"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			spec, err := xdrgen.Parse("t.x", []byte(tt.src))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if tt.cfg.Package == "" && tt.want != "Package is empty" {
				tt.cfg.Package = "p"
			}
			_, err = xdrgen.Generate(spec, tt.cfg)
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Errorf("Generate(%q) error = %v, want containing %q", tt.name, err, tt.want)
			}
		})
	}
}

func TestGenerateRootsPruneTypes(t *testing.T) {
	t.Parallel()
	src := `const KEEP = 1;
enum used { U1 = 1 };
enum other { O1 = 2 };
struct a { used u; };
struct b { int never; };
union sw switch (uint32_t x) { case O1: int v; default: void; };
`
	spec, err := xdrgen.Parse("t.x", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	out, err := xdrgen.Generate(spec, xdrgen.Config{Package: "p", Roots: []string{"a", "sw"}})
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for _, want := range []string{"type A struct", "type Used int32", "type Sw struct", "type Other int32", "KEEP = 1", "case uint32(O1):"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(got, "type B struct") {
		t.Errorf("unreachable type B was generated")
	}
}

func TestGenerateOnlyConstants(t *testing.T) {
	t.Parallel()
	spec, err := xdrgen.Parse("t.x", []byte("const A = 1;"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := xdrgen.Generate(spec, xdrgen.Config{Package: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "import") {
		t.Errorf("unused imports emitted:\n%s", out)
	}
}

func TestBuiltinAliasCanBeRedefined(t *testing.T) {
	t.Parallel()
	spec, err := xdrgen.Parse("t.x", []byte("typedef opaque uint32_t<4>;\nstruct s { uint32_t x; };\nconst AUTH_SYS = 9;\nunion u switch (int d) { case AUTH_SYS: void; };"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := xdrgen.Generate(spec, xdrgen.Config{Package: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "X Uint32T") || strings.Contains(string(out), "predefined by RPC") {
		t.Errorf("spec definitions must win over builtins:\n%s", out)
	}
}
