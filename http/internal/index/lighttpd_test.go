package index_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/BeatGlow/fs/http/internal/index"
)

// The real_lighttpd_* fixtures are recorded by scripts/capture-lighttpd-fixtures.sh
// from lighttpd 1.4.55 (Ubuntu 20.04), 1.4.59 (Debian 11), 1.4.63 (Ubuntu 22.04),
// 1.4.69 (Debian 12), 1.4.74 (Ubuntu 24.04), 1.4.79 (Debian 13), 1.4.82
// (Ubuntu 26.04) and 1.4.85 (Alpine 3.23), each listing /pub/. real_lighttpd.html
// is the fs-lighttpd variant's root. The versions differ in three ways:
//
//   - From 1.4.79 the size cell has the exact byte count in data-value.
//   - 1.4.74 ends every href with a slash, files too; only the type cell
//     ("Directory") and the row class tell the kinds apart.
//   - ?json came with 1.4.74, which writes "{[...]}"; from 1.4.79 it is JSON,
//     but with the bytes 0x80 to 0x9F of a name written as \u escapes.

// lighttpdVersions lists the captured versions. exact is true where the page
// carries exact sizes.
var lighttpdVersions = []struct {
	version string
	exact   bool
}{
	{"1.4.55", false}, {"1.4.59", false}, {"1.4.63", false}, {"1.4.69", false},
	{"1.4.74", false}, {"1.4.79", true}, {"1.4.82", true}, {"1.4.85", true},
}

// lighttpdTree is /pub/ as scripts/capture-lighttpd-fixtures.sh builds it:
// size is the file's real size, -1 marks a directory.
var lighttpdTree = []struct {
	name string
	size int64
}{
	{"a&b #1 +%", -1}, {"empty", -1}, {"notes", -1}, {"sub dir", -1},
	{" lead.txt", 2}, {"%41.txt", 2}, {"100%.txt", 2}, {"<tag>.txt", 2}, {"a&b.txt", 2},
	{"a+b.txt", 2}, {"a:b.txt", 2}, {"amp&amp;.txt", 2}, {"five.bin", 5 << 20}, {"hash#1.txt", 2},
	{"huge.bin", 1288490189}, {"it's.txt", 2}, {"mid.bin", 1536}, {"nel\u0085.txt", 2},
	{"one.bin", 1}, {"q?.txt", 2}, {`say "hi".txt`, 2}, {"trail.txt ", 2}, {"under1k.bin", 1023},
	{"under1m.bin", 1048575}, {"with space.txt", 2}, {"zero.bin", 0}, {"ünïcödé.txt", 2},
	{"日本.mp3", 2}, {"🎵.mp3", 2},
}

// wantLighttpd returns the entries of lighttpdTree. The times are those the
// capture sets; exact says whether the listing gives exact sizes, in which
// case the size is the real one, else the entry has the rounded size the page
// shows, which only has to be close (loose).
func wantLighttpd(extra ...string) (want map[string]index.Entry) {
	want = make(map[string]index.Entry)
	for _, f := range lighttpdTree {
		if f.size < 0 {
			want[f.name] = index.Entry{Name: f.name, Dir: true, ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true}
			continue
		}
		want[f.name] = index.Entry{Name: f.name, Size: f.size, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true}
	}
	for _, n := range extra {
		want[n] = index.Entry{Name: n, Size: 2, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true}
	}
	return want
}

// checkLighttpd compares got with the tree. A size that the page rounds must
// be marked inexact and lie within the rounding: lighttpd prints one decimal
// of K, M, G or T, and 0.1K stands for anything from 1 to 102 bytes.
func checkLighttpd(t *testing.T, got []index.Entry, want map[string]index.Entry, exact bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("got %d entries, want %d", len(got), len(want))
	}
	seen := make(map[string]bool)
	for _, g := range got {
		w, ok := want[g.Name]
		if !ok || seen[g.Name] {
			t.Errorf("unexpected or repeated entry %q", g.Name)
			continue
		}
		seen[g.Name] = true
		if g.Dir != w.Dir || g.ModTimeKnown != w.ModTimeKnown || !g.ModTime.Equal(w.ModTime) {
			t.Errorf("%q = %+v, want dir %v, time %v", g.Name, g, w.Dir, w.ModTime)
		}
		switch {
		case g.Dir:
			if g.Size != 0 || g.SizeExact {
				t.Errorf("%q: directory has size %d exact %v", g.Name, g.Size, g.SizeExact)
			}
		case exact:
			if g.Size != w.Size || !g.SizeExact {
				t.Errorf("%q: size %d exact %v, want exact %d", g.Name, g.Size, g.SizeExact, w.Size)
			}
		default:
			if g.SizeExact {
				t.Errorf("%q: rounded size %d is marked exact", g.Name, g.Size)
			}
			if diff := g.Size - w.Size; w.Size >= 1<<10 && (diff > w.Size/10 || -diff > w.Size/10) {
				t.Errorf("%q: size %d too far from %d", g.Name, g.Size, w.Size)
			}
		}
	}
	for n := range want {
		if !seen[n] {
			t.Errorf("missing entry %q", n)
		}
	}
}

func parseLighttpd(t *testing.T, file, dir string) []index.Entry {
	t.Helper()
	got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, file)), dir, nil, index.Limits{})
	if err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if flavor != index.FlavorLighttpd {
		t.Errorf("%s: flavor = %v, want lighttpd", file, flavor)
	}
	return got
}

func TestParseHTML_LighttpdVersions(t *testing.T) {
	t.Parallel()
	for _, v := range lighttpdVersions {
		t.Run(v.version, func(t *testing.T) {
			t.Parallel()
			got := parseLighttpd(t, "real_lighttpd_"+v.version+".html", "/pub/")
			checkLighttpd(t, got, wantLighttpd(), v.exact)
		})
	}
}

// The options fixtures show dot files and leave out dir-listing.encoding; the
// page also carries external CSS and JavaScript references.
func TestParseHTML_LighttpdOptions(t *testing.T) {
	t.Parallel()
	for _, v := range []struct {
		version string
		exact   bool
	}{{"1.4.69", false}, {"1.4.85", true}} {
		t.Run(v.version, func(t *testing.T) {
			t.Parallel()
			got := parseLighttpd(t, "real_lighttpd_options_"+v.version+".html", "/pub/")
			want := wantLighttpd()
			want[".hidden"] = index.Entry{Name: ".hidden", Size: 2, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true}
			checkLighttpd(t, got, want, v.exact)
		})
	}
}

// An empty directory still has the table with its parent row: no entries, and
// still lighttpd.
func TestParseHTML_LighttpdEmpty(t *testing.T) {
	t.Parallel()
	for _, v := range lighttpdVersions {
		t.Run(v.version, func(t *testing.T) {
			t.Parallel()
			got := parseLighttpd(t, "real_lighttpd_empty_"+v.version+".html", "/pub/empty/")
			if len(got) != 0 {
				t.Errorf("entries = %+v, want none", got)
			}
		})
	}
}

// With dir-listing.show-readme and show-header, the files show as entries and
// their text sits in <pre> blocks around the table. With the encoding off and
// the files hidden, the page has an empty listing and links that the header
// and the readme (here a table of its own) hold: none is an entry.
func TestParseHTML_LighttpdHeaderAndReadme(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"1.4.69", "1.4.85"} {
		t.Run("shown "+version, func(t *testing.T) {
			t.Parallel()
			got := parseLighttpd(t, "real_lighttpd_readme_"+version+".html", "/pub/notes/")
			names := entryNames(got)
			if want := "HEADER.txt README.txt"; names != want {
				t.Errorf("entries = %q, want %q", names, want)
			}
		})
		t.Run("raw "+version, func(t *testing.T) {
			t.Parallel()
			got := parseLighttpd(t, "real_lighttpd_rawreadme_"+version+".html", "/pub/notes/")
			if len(got) != 0 {
				t.Errorf("entries = %+v, want none", got)
			}
		})
	}
}

func entryNames(es []index.Entry) string {
	var names []string
	for _, e := range es {
		names = append(names, e.Name)
	}
	return strings.Join(names, " ")
}

// real_lighttpd.html is the root of the fs-lighttpd variant, the tree that
// test/integration/httpvariants/mktree.sh writes.
func TestParseHTML_LighttpdVariantRoot(t *testing.T) {
	t.Parallel()
	got := parseLighttpd(t, "real_lighttpd.html", "/")
	if want := "dir empty big.bin big.bin.sha256 hello.txt with space.txt ünïcödé.txt"; entryNames(got) != want {
		t.Errorf("entries = %q, want %q", entryNames(got), want)
	}
}

func TestParseJSON_Lighttpd(t *testing.T) {
	t.Parallel()
	for _, v := range lighttpdVersions {
		if v.version < "1.4.79" {
			continue
		}
		t.Run(v.version, func(t *testing.T) {
			t.Parallel()
			got, err := index.ParseJSON(strings.NewReader(fixture(t, "real_lighttpd_"+v.version+".json")), index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			// The JSON has no ".hidden" and the same names as the page, with
			// the non-ASCII names put back together.
			checkLighttpd(t, got, wantLighttpd(), true)
		})
	}
	t.Run("1.4.74 is not JSON", func(t *testing.T) {
		t.Parallel()
		_, err := index.ParseJSON(strings.NewReader(fixture(t, "real_lighttpd_1.4.74.json")), index.Limits{})
		if !errors.Is(err, index.ErrMalformed) {
			t.Fatalf("err = %v, want ErrMalformed", err)
		}
	})
}

func TestParseJSON_LighttpdEscapes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string // the bytes of a JSON string value
		want string
	}{
		{"cjk", "\xe6\\u0097\xa5\xe6\\u009C\xac", "日本"},
		{"emoji", "\xf0\\u009F\\u008E\xb5", "🎵"},
		{"u+0085", "nel\xc2\\u0085", "nel\u0085"},
		{"other escapes stay", "a\\\"b\\n\xe2\\u0080\\u0093", "a\"b\n–"},
		{"lower case hex", "\xe2\\u009c\xa8", "✨"},
		{"plain stays", "ünï", "ünï"},
		{"stray byte is not repaired", "bad\xffutf", "bad�utf"},
		{"escape that is no continuation byte", "\xe6\\u00a5", "�¥"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := `[{"name":"` + tt.in + `","type":"file","size":1,"mtime":1704276062}]`
			got, err := index.ParseJSON(strings.NewReader(in), index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Name != tt.want {
				t.Fatalf("got %q, want %q", entryNames(got), tt.want)
			}
		})
	}
}

// Rows of a lighttpd table, built by hand, for the cases no server wrote.
func TestParseHTML_LighttpdEdgeCases(t *testing.T) {
	t.Parallel()
	const head = `<html><head><title>Index of /pub/</title></head><body>`
	const open = `<table summary="Directory Listing"><thead><tr><th class="n">Name</th></tr></thead><tbody>`
	const parent = `<tr class="d"><td class="n"><a href="../">..</a>/</td><td class="m">&nbsp;</td><td class="s">- &nbsp;</td><td class="t">Directory</td></tr>`
	row := func(href, size, typ string) string {
		return `<tr><td class="n"><a href="` + href + `">x</a></td><td class="m">2024-Jan-03 10:01:02</td><td class="s"` + size + `>0.1K</td><td class="t">` + typ + `</td></tr>`
	}
	tests := []struct {
		name string
		in   string
		want string // names; a trailing / marks a directory; ":N" an exact size
	}{
		{"plain link after an empty table is not an entry",
			head + `<pre>top <a href="x.txt">x</a></pre>` + open + parent + `</tbody></table><p><a href="y.txt">y</a></p></body></html>`,
			""},
		{"unclosed header markup",
			head + `<pre><table>` + open + parent + row("a.txt", ` data-value="7"`, "text/plain") + `</tbody></table></body></html>`,
			"a.txt:7"},
		{"data-value is only read in the listing table",
			head + `<table><tr><td class="n"><a href="a.txt">a</a></td><td class="s" data-value="9">1K</td></tr></table>`,
			"a.txt"},
		{"bad data-value is ignored",
			head + open + parent +
				row("a", ` data-value="-1"`, "text/plain") + row("b", ` data-value="x"`, "text/plain") +
				row("c", ` data-value="99999999999999999999"`, "text/plain") + row("d", ` data-value=""`, "text/plain") + `</tbody></table>`,
			"a b c d"},
		{"a slash on a file's href",
			head + open + parent + row("a.txt/", "", "text/plain") + row("d/", "", "Directory") + `</tbody></table>`,
			"a.txt d/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _, err := index.ParseHTML(strings.NewReader(tt.in), "/pub/", nil, index.Limits{})
			if err != nil && !errors.Is(err, index.ErrNotListing) {
				t.Fatal(err)
			}
			var names []string
			for _, e := range got {
				n := e.Name
				if e.Dir {
					n += "/"
				}
				if e.SizeExact {
					n += ":" + strconv.FormatInt(e.Size, 10)
				}
				names = append(names, n)
			}
			if g := strings.Join(names, " "); g != tt.want {
				t.Errorf("entries = %q, want %q", g, tt.want)
			}
		})
	}
}
