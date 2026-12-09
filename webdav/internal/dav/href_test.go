package dav

import (
	"errors"
	"io/fs"
	"net/url"
	"strings"
	"testing"
)

func mustBase(t testing.TB, raw string) *Base {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	b, err := NewBase(u)
	if err != nil {
		t.Fatalf("NewBase(%q): %v", raw, err)
	}
	return b
}

func TestResolve(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		base     string
		href     string
		want     Ref
		wantFail bool
	}{
		{name: "self with slash", base: "http://h/dav/music/", href: "/dav/music/", want: Ref{".", true}},
		{name: "self without slash", base: "http://h/dav/music/", href: "/dav/music", want: Ref{".", false}},
		{name: "child file", base: "http://h/dav/music/", href: "/dav/music/a.mp3", want: Ref{"a.mp3", false}},
		{name: "child dir", base: "http://h/dav/music/", href: "/dav/music/sub/", want: Ref{"sub", true}},
		{name: "deep", base: "http://h/dav/music/", href: "/dav/music/a/b/c.flac", want: Ref{"a/b/c.flac", false}},
		{name: "base without slash", base: "http://h/dav/music", href: "/dav/music/x", want: Ref{"x", false}},
		{name: "root base", base: "http://h/", href: "/x/y", want: Ref{"x/y", false}},
		{name: "root base self", base: "http://h", href: "/", want: Ref{".", true}},
		{name: "decoded", base: "http://h/d/", href: "/d/Bj%C3%B6rk%20-%20x%20%231.flac", want: Ref{"Björk - x #1.flac", false}},
		{name: "decoded percent", base: "http://h/d/", href: "/d/100%25", want: Ref{"100%", false}},
		{name: "plus stays", base: "http://h/d/", href: "/d/a+b", want: Ref{"a+b", false}},
		{name: "unescaped space and unicode", base: "http://h/d/", href: "/d/a b é", want: Ref{"a b é", false}},
		{name: "absolute", base: "http://h/d/", href: "http://h/d/a", want: Ref{"a", false}},
		{name: "absolute default port", base: "http://h:80/d/", href: "http://H/d/a", want: Ref{"a", false}},
		{name: "https default port", base: "https://h/d/", href: "https://h:443/d/a", want: Ref{"a", false}},
		{name: "explicit port", base: "http://h:8080/d/", href: "http://h:8080/d/a", want: Ref{"a", false}},
		{name: "network path", base: "http://h/d/", href: "//h/d/a", want: Ref{"a", false}},
		{name: "relative", base: "http://h/d/", href: "a.mp3", want: Ref{"a.mp3", false}},
		{name: "relative from slashless base", base: "http://h/d/music", href: "music/a.mp3", want: Ref{"a.mp3", false}},
		{name: "ipv6", base: "http://[::1]:80/d/", href: "http://[::1]/d/a", want: Ref{"a", false}},
		{name: "colon in name", base: "http://h/d/", href: "/d/a:b", want: Ref{"a:b", false}},

		{name: "dotdot", base: "http://h/d/", href: "/d/../etc/passwd", wantFail: true},
		{name: "dotdot inside", base: "http://h/d/", href: "/d/a/../b", wantFail: true},
		{name: "dotdot encoded", base: "http://h/d/", href: "/d/%2e%2e/x", wantFail: true},
		{name: "dotdot name", base: "http://h/d/", href: "/d/..", wantFail: true},
		{name: "dot name", base: "http://h/d/", href: "/d/./a", wantFail: true},
		{name: "relative dotdot", base: "http://h/d/", href: "../a", wantFail: true},
		{name: "encoded slash", base: "http://h/d/", href: "/d/a%2Fb", wantFail: true},
		{name: "encoded slash lower", base: "http://h/d/", href: "/d/a%2fb", wantFail: true},
		{name: "double slash", base: "http://h/d/", href: "/d//a", wantFail: true},
		{name: "nul", base: "http://h/d/", href: "/d/a%00b", wantFail: true},
		{name: "ctl newline", base: "http://h/d/", href: "/d/a%0Ab", wantFail: true},
		{name: "ctl del", base: "http://h/d/", href: "/d/a%7Fb", wantFail: true},
		{name: "raw ctl", base: "http://h/d/", href: "/d/a\x01b", wantFail: true},
		{name: "raw nul", base: "http://h/d/", href: "/d/a\x00b", wantFail: true},
		{name: "bad escape", base: "http://h/d/", href: "/d/a%zz", wantFail: true},
		{name: "outside sibling", base: "http://h/d/music/", href: "/d/other/a", wantFail: true},
		{name: "outside prefix lookalike", base: "http://h/d/music/", href: "/d/musicbox/a", wantFail: true},
		{name: "outside parent", base: "http://h/d/music/", href: "/d/", wantFail: true},
		{name: "outside root", base: "http://h/d/music/", href: "/", wantFail: true},
		{name: "other host", base: "http://h/d/", href: "http://evil/d/a", want: Ref{"a", false}},
		{name: "other port", base: "http://h/d/", href: "http://h:81/d/a", want: Ref{"a", false}},
		{name: "other scheme", base: "http://h/d/", href: "https://h/d/a", want: Ref{"a", false}},
		{name: "other host outside base", base: "http://h/d/", href: "http://evil/other/a", wantFail: true},
		{name: "network path other host", base: "http://h/d/", href: "//evil/d/a", want: Ref{"a", false}},
		{name: "mailto", base: "http://h/d/", href: "mailto:a@b", wantFail: true},
		{name: "ftp scheme ignored", base: "http://h/d/", href: "ftp://h/d/a", want: Ref{"a", false}},
		{name: "userinfo", base: "http://h/d/", href: "http://user@h/d/a", wantFail: true},
		{name: "query", base: "http://h/d/", href: "/d/a?x=1", wantFail: true},
		{name: "empty query", base: "http://h/d/", href: "/d/a?", wantFail: true},
		{name: "fragment", base: "http://h/d/", href: "/d/a#x", wantFail: true},
		{name: "empty", base: "http://h/d/", href: "", wantFail: true},
		{name: "host only", base: "http://h/d/", href: "http://h", wantFail: true},
	}
	for _, tc := range tests {
		t.Run(strings.ReplaceAll(tc.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			got, err := mustBase(t, tc.base).Resolve(tc.href)
			if tc.wantFail {
				if !errors.Is(err, ErrBadHref) {
					t.Errorf("Resolve(%q) = %+v, %v; want ErrBadHref", tc.href, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("Resolve(%q) = %+v, %v; want %+v", tc.href, got, err, tc.want)
			}
		})
	}
}

func TestNewBase(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"ftp://h/d/", "http:///d/", "/d/", "http://h/d/../x", "http://h/a//b", "http://h/a%00b"} {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if _, err := NewBase(u); err == nil {
			t.Errorf("NewBase(%q) succeeded, want error", raw)
		}
	}
	u, _ := url.Parse("https://user:pw@h/d/?q=1#f")
	b, err := NewBase(u)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Resolve("a"); err != nil {
		t.Errorf("Resolve on base with userinfo and query: %v", err)
	}
}

func FuzzHref(f *testing.F) {
	for _, s := range []string{
		"/d/a", "/d/", "a.mp3", "http://h/d/a%20b", "/d/../x", "/d/%2e%2e/", "//evil/d/a", "/d/a%00", "/d/a%2F",
		"http://u@h/d/a", "/d/a?x", "mailto:x", "", "%", "/d//a", "..", "\x00", "http://[::1]/d/x",
	} {
		f.Add(s)
	}
	b := mustBase(f, "http://h/d/")
	f.Fuzz(func(t *testing.T, href string) {
		ref, err := b.Resolve(href)
		if err != nil {
			if !errors.Is(err, ErrBadHref) {
				t.Fatalf("Resolve(%q) error %v does not wrap ErrBadHref", href, err)
			}
			return
		}
		if !fs.ValidPath(ref.Name) {
			t.Fatalf("Resolve(%q).Name = %q is not a valid fs path", href, ref.Name)
		}
		for _, seg := range strings.Split(ref.Name, "/") {
			if seg == ".." || (seg == "." && ref.Name != ".") {
				t.Fatalf("Resolve(%q).Name = %q has a dot segment", href, ref.Name)
			}
		}
		for i := range len(ref.Name) {
			if c := ref.Name[i]; c < 0x20 || c == 0x7f {
				t.Fatalf("Resolve(%q).Name = %q has a control character", href, ref.Name)
			}
		}
	})
}

// TestResolveFastPathMatchesSlow checks that whenever the fast path accepts
// an href, the url.Parse based path gives the same answer, and that Resolve
// as a whole equals the slow path.
func TestResolveFastPathMatchesSlow(t *testing.T) {
	t.Parallel()
	bases := []*Base{mustBase(t, "http://h/dav/music/"), mustBase(t, "http://h/"), mustBase(t, "http://h/a%20b/")}
	hrefs := []string{
		"/dav/music/a", "/dav/music/a/", "/dav/music/", "/dav/music", "/dav/musicbox/a", "/dav/music//a", "/dav/music/./a",
		"/dav/music/../a", "/dav/music/%2e%2e/a", "/dav/music/%2E/a", "/dav/music/a%2Fb", "/dav/music/a%2fb", "/dav/music/a%00",
		"/dav/music/a%7f", "/dav/music/a%1F", "/dav/music/a%zz", "/dav/music/a%2", "/dav/music/a%", "/dav/music/%25", "/dav/music/%252F",
		"/dav/music/Bj%C3%B6rk%20-%20x%20%231.flac", "/dav/music/a b", "/dav/music/é", "/dav/music/a?b", "/dav/music/a#b",
		"/dav/music/a:b", "/dav/music/a@b", "//h/dav/music/a", "/", "//", "/a%20b/x", "/a b/x", "/x", "a", "", "http://h/dav/music/a",
	}
	// Strings over a small alphabet that holds every byte class the fast path
	// distinguishes, built deterministically.
	alphabet := []string{"/", "a", "b", ".", "%", "2", "F", "e", "0", "z", " ", "?", "#", ":", "\x00", "é", "dav/", "music/"}
	var gen func(prefix string, depth int)
	gen = func(prefix string, depth int) {
		if depth == 0 {
			hrefs = append(hrefs, "/dav/music/"+prefix, "/"+prefix)
			return
		}
		for _, a := range alphabet {
			gen(prefix+a, depth-1)
		}
	}
	gen("", 4)
	for _, b := range bases {
		for _, h := range hrefs {
			slow, slowErr := b.resolveSlow(h)
			got, gotErr := b.Resolve(h)
			if got != slow || (gotErr == nil) != (slowErr == nil) || (gotErr != nil && gotErr.Error() != slowErr.Error()) {
				t.Fatalf("base %q Resolve(%q) = %+v, %v; slow path gives %+v, %v", b.path, h, got, gotErr, slow, slowErr)
			}
			if fast, ok := b.resolveFast(h); ok && (slowErr != nil || fast != slow) {
				t.Fatalf("base %q resolveFast(%q) = %+v accepted; slow path gives %+v, %v", b.path, h, fast, slow, slowErr)
			}
		}
	}
}
