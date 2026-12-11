package index_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/http/internal/index"
)

func TestOrigin(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in, want string
	}{
		{"http://Example.COM/music/", "http://example.com"},
		{"HTTP://example.com:80/", "http://example.com"},
		{"https://example.com:443/", "https://example.com"},
		{"https://example.com:80/", "https://example.com:80"},
		{"http://example.com:8080/", "http://example.com:8080"},
		{"http://[FE80::1]:8080/", "http://[fe80::1]:8080"},
		{"http://[::1]/", "http://[::1]"},
		{"ftp://example.com/", ""},
		{"/music/", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			u, err := url.Parse(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := index.Origin(u); got != tt.want {
				t.Errorf("Origin(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// Scripts and templates may write full URLs. ParseHTMLAt takes those on the
// page's own scheme, host and port; ParseHTML, which knows no host, takes
// none.
func TestParseHTMLAt_AbsoluteLinks(t *testing.T) {
	t.Parallel()
	base, err := url.Parse("http://example.com/music/")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		href string
		want string // entry name, "" for none; a trailing slash marks a directory
	}{
		{"same origin", "http://example.com/music/a.flac", "a.flac"},
		{"case and default port", "HTTP://EXAMPLE.COM:80/music/b.flac", "b.flac"},
		{"scheme-relative directory", "//example.com/music/c/", "c/"},
		{"escaped name", "http://example.com/music/j%20k.flac", "j k.flac"},
		{"other scheme", "https://example.com/music/d.flac", ""},
		{"other port", "http://example.com:8080/music/e.flac", ""},
		{"other host", "http://other.example/music/f.flac", ""},
		{"userinfo", "http://user@example.com/music/g.flac", ""},
		{"nested", "http://example.com/music/sub/h.flac", ""},
		{"other directory", "http://example.com/other/i.flac", ""},
		{"the directory itself", "http://example.com/music/", ""},
		{"query", "http://example.com/music/l.flac?download=1", ""},
		{"no path", "http://example.com", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			page := `<ul><li><a href="` + tt.href + `">x</a></li></ul>`
			got, _, err := index.ParseHTMLAt(strings.NewReader(page), base, nil, index.Limits{})
			if tt.want == "" {
				if len(got) != 0 {
					t.Errorf("ParseHTMLAt() = %+v, want no entries", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			name, dir := strings.TrimSuffix(tt.want, "/"), strings.HasSuffix(tt.want, "/")
			if len(got) != 1 || got[0].Name != name || got[0].Dir != dir {
				t.Errorf("ParseHTMLAt() = %+v, want %q (dir %v)", got, name, dir)
			}
			// Without a base no absolute link counts.
			if got, _, _ := index.ParseHTML(strings.NewReader(page), "/music/", nil, index.Limits{}); len(got) != 0 {
				t.Errorf("ParseHTML() = %+v, want no entries", got)
			}
		})
	}
}
