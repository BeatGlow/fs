//go:build integration

package http_test

import (
	"strings"
	"testing"

	"github.com/BeatGlow/fs/http"
)

// oddNames are the names mkodd.sh writes to the "odd" directory beside the
// LiteSpeed variant's "pub" one, each a file of 4 bytes ("odd\n").
var oddNames = []string{
	"100%.txt", "<tag>.txt", "a%20b.txt", "a+b.txt", "amp&amp;.txt", "c#d.txt", "col:on.txt", "old.txt",
	"q?x.txt", `quo"te's.txt`, "with space.txt", "ünïcödé.txt", "東京 – ’.flac",
	"long-name-long-name-long-name-long-name-long-name-long-name-long-name-long-name.txt",
}

// The listing gives the length of each file in bytes, from files too large for
// the kilobyte count in the text, and names that need escaping in the link.
func TestIntegration_LiteSpeed_OddNames(t *testing.T) {
	t.Parallel()
	base := serverURL(t, "HTTP_TEST_LITESPEED_URL")
	url, ok := strings.CutSuffix(base, "pub/")
	if !ok {
		t.Skipf("HTTP_TEST_LITESPEED_URL %q does not end in pub/", base)
	}
	f, err := http.Dial(t.Context(), url+"odd/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	ents, err := f.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	sizes := map[string]int64{}
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			t.Fatalf("%s: Info: %v", e.Name(), err)
		}
		if a := fi.Sys().(*http.Attr); !e.IsDir() && !a.SizeExact {
			t.Errorf("%s: size %d is not exact", e.Name(), fi.Size())
		}
		sizes[e.Name()] = fi.Size()
	}
	for name, want := range map[string]int64{"over-1gib.bin": 1503238553, "over-4gib.bin": 5368709121, "dense.bin": 100000} {
		if sizes[name] != want {
			t.Errorf("%s: listed size = %d, want %d", name, sizes[name], want)
		}
		if fi, err := f.Stat(name); err != nil || fi.Size() != want {
			t.Errorf("Stat(%q) = %v, %v, want size %d", name, fi, err, want)
		}
	}
	for _, name := range oddNames {
		b, err := f.ReadFile(name)
		if err != nil || string(b) != "odd\n" {
			t.Errorf("ReadFile(%q) = %q, %v", name, b, err)
		}
		if sizes[name] != 4 {
			t.Errorf("%s: listed size = %d, want 4", name, sizes[name])
		}
	}
	sub, err := f.ReadDir("a+b#c %dir")
	if err != nil || len(sub) != 1 || sub[0].Name() != "in side.txt" {
		t.Fatalf("ReadDir(a+b#c %%dir) = %v, %v", sub, err)
	}
	// The listing's time of old.txt is from 1960 and is kept.
	fi, err := f.Stat("old.txt")
	if err != nil || fi.ModTime().Year() != 1960 {
		t.Errorf("Stat(old.txt) = %v, %v, want a time in 1960", fi, err)
	}
}
