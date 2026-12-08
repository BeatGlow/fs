package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunGenerates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := writeFile(t, dir, "a.x", "const A = 1;\nstruct s { unsigned int s_x; };\nstruct skip { int y; };\n")
	b := writeFile(t, dir, "b.x", "struct t { s v; };\n")
	roots := writeFile(t, dir, "roots.txt", "# comment\nt # trailing\n")
	out := filepath.Join(dir, "out.go")

	var stderr bytes.Buffer
	args := []string{"-in", a, "-in", b, "-pkg", "demo", "-out", out, "-roots", roots, "-prefix-strip"}
	if err := run(args, &stderr); err != nil {
		t.Fatalf("run: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"package demo", "type T struct", "type S struct", "X uint32", "// Source: a.x", "// Source: b.x"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(string(got), "type Skip") {
		t.Error("type outside roots generated")
	}
}

func TestRunRootsList(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := writeFile(t, dir, "a.x", "struct s { int x; };\nstruct u { int y; };\n")
	out := filepath.Join(dir, "out.go")
	if err := run([]string{"-in", a, "-pkg", "p", "-out", out, "-roots", "s,nope"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("unknown root: error = %v", err)
	}
	if err := run([]string{"-in", a, "-pkg", "p", "-out", out, "-roots", "u"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	if !strings.Contains(string(got), "type U struct") || strings.Contains(string(got), "type S struct") {
		t.Errorf("roots list not applied:\n%s", got)
	}
}

func TestRunErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := writeFile(t, dir, "good.x", "const A = 1;\n")
	bad := writeFile(t, dir, "bad.x", "const A = ;\n")
	dup := writeFile(t, dir, "dup.x", "const A = 2;\n")
	out := filepath.Join(dir, "out.go")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, "required"},
		{"missing pkg", []string{"-in", good, "-out", out}, "required"},
		{"unknown flag", []string{"-bogus"}, "bogus"},
		{"missing input", []string{"-in", filepath.Join(dir, "none.x"), "-pkg", "p", "-out", out}, "none.x"},
		{"syntax error", []string{"-in", bad, "-pkg", "p", "-out", out}, "bad.x:1"},
		{"duplicate across files", []string{"-in", good, "-in", dup, "-pkg", "p", "-out", out}, "dup.x:1"},
		{"unwritable output", []string{"-in", good, "-pkg", "p", "-out", filepath.Join(dir, "no", "such", "out.go")}, "no such"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := run(tt.args, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("run(%q) error = %v, want containing %q", tt.args, err, tt.want)
			}
		})
	}
}

func TestParseRoots(t *testing.T) {
	t.Parallel()
	got, err := parseRoots("a, b,c\td")
	if err != nil || !reflect.DeepEqual(got, []string{"a", "b", "c", "d"}) {
		t.Errorf("parseRoots = %v, %v", got, err)
	}
	if got, _ := parseRoots(""); got != nil {
		t.Errorf("empty roots = %v", got)
	}
}

func TestListFlag(t *testing.T) {
	t.Parallel()
	var l listFlag
	_ = l.Set("a")
	_ = l.Set("b")
	if l.String() != "a,b" {
		t.Errorf("String() = %q", l.String())
	}
}
