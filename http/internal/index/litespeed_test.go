package index_test

import (
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/http/internal/index"
)

// The real_litespeed* fixtures are the pages of OpenLiteSpeed from the images
// in test/integration/httpvariants: real_litespeed.html and
// real_litespeed_odd.html from 1.9.5 (/pub/ and /odd/), real_litespeed_1.8.html
// from 1.8.4, whose listing is built by a PHP script. Both serve the files
// that mkodd.sh writes, with times set to 2024-01-03 10:01:02 UTC (10:00:00
// for directories) except old.txt, which is from 1960.
func TestParseHTML_LiteSpeed(t *testing.T) {
	t.Parallel()
	fmod := utc(2024, 1, 3, 10, 1, 2)
	dmod := utc(2024, 1, 3, 10, 0, 0)
	old := utc(1960, 1, 2, 3, 4, 5)
	dir := func(name string) index.Entry {
		return index.Entry{Name: name, Dir: true, ModTime: dmod, ModTimeKnown: true}
	}
	// file is a 1.9 row: the exact length. disk is a 1.8 row: the length or
	// the space the file takes, never marked exact.
	file := func(name string, size int64, mod time.Time) index.Entry {
		return index.Entry{Name: name, Size: size, SizeExact: true, ModTime: mod, ModTimeKnown: true}
	}
	disk := func(e index.Entry) index.Entry { e.SizeExact = false; return e }

	odd := func(small, dense int64) []index.Entry {
		small4 := func(name string) index.Entry { return file(name, small, fmod) }
		return []index.Entry{
			dir("a+b#c %dir"), dir("sub dir"),
			small4("100%.txt"), small4("<tag>.txt"), small4("a%20b.txt"), small4("a+b.txt"), small4("amp&amp;.txt"),
			small4("c#d.txt"), small4("col:on.txt"),
			file("dense.bin", dense, fmod),
			small4("long-name-long-name-long-name-long-name-long-name-long-name-long-name-long-name.txt"),
			file("old.txt", small, old),
			file("over-1gib.bin", 1503238553, fmod),
			file("over-4gib.bin", 5368709121, fmod),
			small4("q?x.txt"), small4(`quo"te's.txt`), small4("with space.txt"), small4("ünïcödé.txt"), small4("東京 – ’.flac"),
		}
	}
	// The 1.8 page gives the disk space a file takes (4096 for a 4-byte file,
	// 102400 for 100000 bytes), and no text for a time before 1970, but
	// data-sort has it. A file made of holes keeps its length.
	odd18 := odd(4096, 102400)
	for i := range odd18 {
		odd18[i] = disk(odd18[i])
	}

	tests := []struct {
		file string
		dir  string
		want []index.Entry
	}{
		{"real_litespeed.html", "/pub/", []index.Entry{
			dir("dir"), dir("empty"),
			file("big.bin", 5<<20, fmod), file("big.bin.sha256", 65, fmod), file("hello.txt", 13, fmod),
			file("with space.txt", 7, fmod), file("ünïcödé.txt", 8, fmod),
		}},
		{"real_litespeed_odd.html", "/odd/", odd(4, 100000)},
		{"real_litespeed_1.8.html", "/odd/", odd18},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()
			got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, tc.file)), tc.dir, nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor != index.FlavorLiteSpeed {
				t.Errorf("flavor = %v, want litespeed", flavor)
			}
			equalEntries(t, got, tc.want)
		})
	}
}

// real_litespeed_1.9.0.html is the page of OpenLiteSpeed 1.9.0 from the
// vendor's Ubuntu 20.04 package, which still builds the listing with the PHP
// script: absolute hrefs, unmarked rows, and the disk space as the size.
func TestParseHTML_LiteSpeed_1_9_0(t *testing.T) {
	t.Parallel()
	got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, "real_litespeed_1.9.0.html")), "/d/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if flavor != index.FlavorLiteSpeed {
		t.Errorf("flavor = %v, want litespeed", flavor)
	}
	mod := time.Unix(1797013134, 0).UTC()
	equalEntries(t, got, []index.Entry{
		{Name: "sub", Dir: true, ModTime: time.Unix(220213134+50*365*24*3600, 0).UTC(), ModTimeKnown: true},
		{Name: "f13", Size: 4096, ModTime: mod, ModTimeKnown: true},
		{Name: "with space.txt", Size: 4096, ModTime: mod, ModTimeKnown: true},
	})
}

// The time in the cell's text is to the minute and in the server's zone;
// the data-sort value is not, so a location given to the parser changes
// nothing on a LiteSpeed page.
func TestParseHTML_LiteSpeed_IgnoresLocation(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("far", -9*3600)
	in := fixture(t, "real_litespeed.html")
	a, _, err := index.ParseHTML(strings.NewReader(in), "/pub/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := index.ParseHTML(strings.NewReader(in), "/pub/", loc, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	equalEntries(t, b, a)
}

func TestParseHTML_LiteSpeed_Synthetic(t *testing.T) {
	t.Parallel()
	const head = `<html><head><link rel="stylesheet" href="/_autoindex/assets/css/autoindex.css"><title>Index of /x/</title></head><body><table id="table-content"><tbody>`
	const tail = `</tbody></table></body></html>`
	row := func(class, name, mtime, mtext, size, stext string) string {
		return `<tr` + class + `><td data-sort="` + name + `"><a href="./` + name + `">` + name + `</a></td>` +
			`<td data-sort="` + mtime + `">` + mtext + `</td><td data-sort="` + size + `">` + stext + `</td></tr>`
	}
	tests := []struct {
		name string
		in   string
		want []index.Entry
	}{
		{
			name: "row without data-sort falls back to the text",
			in:   head + `<tr class="entry"><td><a href="./a">a</a></td><td>2024-01-03 10:01</td><td>      4k</td></tr>` + tail,
			want: []index.Entry{{Name: "a", Size: 4 << 10, ModTime: utc(2024, 1, 3, 10, 1, 0), ModTimeKnown: true}},
		},
		{
			name: "text size is not exact",
			in:   head + row(` class="entry"`, "a", "x", "", "x", "      1k") + tail,
			want: []index.Entry{{Name: "a", Size: 1 << 10}},
		},
		{
			// The text sizes are in kilobytes only, so a large file has
			// none the size reader accepts; Stat asks the server.
			name: "text size too large to read",
			in:   head + `<tr class="entry"><td><a href="./a">a</a></td><td>2024-01-03 10:01</td><td>1468007k</td></tr>` + tail,
			want: []index.Entry{{Name: "a", ModTime: utc(2024, 1, 3, 10, 1, 0), ModTimeKnown: true}},
		},
		{
			name: "unmarked row is not exact",
			in:   head + row("", "a", "1704276062", "2024-01-03 10:01", "13", "      4k") + tail,
			want: []index.Entry{{Name: "a", Size: 13, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true}},
		},
		{
			name: "directory time is shifted back",
			in:   head + `<tr class="entry"><td data-sort="*d"><a href="./d/">d</a></td><td data-sort="127476000">2024-01-03 10:00</td><td data-sort="-1">-</td></tr>` + tail,
			want: []index.Entry{{Name: "d", Dir: true, ModTime: utc(2024, 1, 3, 10, 0, 0), ModTimeKnown: true}},
		},
		{
			name: "huge numbers are ignored",
			in:   head + row(` class="entry"`, "a", "99999999999999999999", "", "99999999999999999999", "") + tail,
			want: []index.Entry{{Name: "a"}},
		},
		{
			name: "values of one row do not reach the next",
			in: head + row(` class="entry"`, "a", "1704276062", "", "13", "") +
				`<tr class="entry"><td><a href="./b">b</a></td></tr>` + tail,
			want: []index.Entry{
				{Name: "a", Size: 13, SizeExact: true, ModTime: utc(2024, 1, 3, 10, 1, 2), ModTimeKnown: true},
				{Name: "b"},
			},
		},
		{
			name: "empty directory",
			in:   head + `<tr data-sort-method="none"><td><a href="../">Parent Directory</a></td><td></td><td></td></tr>` + tail,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, flavor, err := index.ParseHTML(strings.NewReader(tt.in), "/x/", nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor != index.FlavorLiteSpeed {
				t.Errorf("flavor = %v, want litespeed", flavor)
			}
			equalEntries(t, got, tt.want)
		})
	}
}

// A table that happens to have the same id, without LiteSpeed's stylesheet,
// is read as before.
func TestParseHTML_LiteSpeedMarkersNeeded(t *testing.T) {
	t.Parallel()
	const in = `<html><head><title>Index of /x/</title></head><body><table id="table-content"><tr class="entry"><td data-sort="a"><a href="./a">a</a></td><td data-sort="1704276062">2024-01-03 10:01</td><td data-sort="13">13</td></tr></table></body></html>`
	got, flavor, err := index.ParseHTML(strings.NewReader(in), "/x/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if flavor == index.FlavorLiteSpeed {
		t.Fatalf("flavor = %v", flavor)
	}
	equalEntries(t, got, []index.Entry{{Name: "a", Size: 13, SizeExact: true, ModTime: utc(2024, 1, 3, 10, 1, 0), ModTimeKnown: true}})
}
