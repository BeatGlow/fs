package index_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BeatGlow/fs/http/internal/index"
)

// The IIS fixtures follow IIS directory browsing: a <pre> whose lines end in
// <br>, a "[To Parent Directory]" link first, and the date and size (or
// "<dir>") before each link. iis.html has the default short date,
// iis_long.html showFlags LongDate, and iis_nodate.html sizes only.
// real_iis.html is a server's root: no parent link, and a "<dir>" whose href
// has no trailing slash.
func TestParseHTML_IIS(t *testing.T) {
	t.Parallel()
	at := func(y int, m time.Month, d, h, mi int) time.Time { return time.Date(y, m, d, h, mi, 0, 0, time.UTC) }
	file := func(name string, size int64, mod time.Time) index.Entry {
		return index.Entry{Name: name, Size: size, SizeExact: true, ModTime: mod, ModTimeKnown: !mod.IsZero()}
	}
	dir := func(name string, mod time.Time) index.Entry {
		return index.Entry{Name: name, Dir: true, ModTime: mod, ModTimeKnown: !mod.IsZero()}
	}
	tests := []struct {
		file string
		dir  string
		want []index.Entry
	}{
		{"real_iis.html", "/", []index.Entry{
			dir("Images", at(2018, 2, 6, 12, 54)),
			file("ipp_0000.inc", 8158, at(2014, 8, 11, 13, 39)),
			file("ipp_0001.asp", 10538, at(2014, 8, 11, 13, 39)),
			file("ipp_0002.asp", 1989, at(2013, 6, 18, 17, 10)),
			file("ipp_0003.asp", 322, at(2013, 6, 18, 17, 10)),
			file("ipp_0004.asp", 10079, at(2014, 8, 8, 8, 42)),
			file("ipp_0005.asp", 9835, at(2012, 8, 15, 13, 29)),
			file("ipp_0006.asp", 5062, at(2014, 8, 11, 13, 39)),
			file("ipp_0007 - org.asp", 9463, at(2014, 8, 6, 14, 59)),
			file("ipp_0007.asp", 9496, at(2014, 8, 7, 12, 33)),
			file("ipp_0010.asp", 7961, at(2014, 8, 11, 13, 39)),
			file("ipp_0013.asp", 987, at(2013, 6, 18, 17, 10)),
			file("ipp_0014.asp", 1943, at(2013, 6, 18, 17, 10)),
			file("ipp_0015.asp", 523, at(2013, 6, 18, 17, 10)),
			file("ipp_adsi.inc", 538, at(2013, 6, 18, 17, 10)),
			file("ipp_res.inc", 446, at(2013, 6, 18, 17, 10)),
			file("ipp_util.inc", 23610, at(2014, 8, 11, 13, 39)),
			file("page1.asp", 21147, at(2014, 8, 11, 13, 39)),
			dir("web.config", at(2018, 2, 6, 12, 54)),
		}},
		{"iis.html", "/folder/", []index.Entry{
			file("example.txt", 12345, at(2026, 12, 11, 17, 30)),
			dir("subfolder", at(2026, 12, 10, 9, 15)),
			file("hello.txt", 13, at(2024, 1, 3, 10, 1)),
			file("with space.txt", 5242880, at(2024, 1, 3, 21, 5)),
		}},
		{"iis_long.html", "/folder/", []index.Entry{
			file("example.txt", 12345, at(2026, 12, 11, 17, 30)),
			dir("subfolder", at(2026, 12, 10, 9, 15)),
		}},
		{"iis_nodate.html", "/folder/", []index.Entry{
			file("example.txt", 12345, time.Time{}),
			dir("subfolder", time.Time{}),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()
			got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, tt.file)), tt.dir, nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor != index.FlavorIIS {
				t.Errorf("flavor = %v, want iis", flavor)
			}
			equalEntries(t, got, tt.want)
		})
	}
}

// Text before a link in a <pre> that is not in IIS's form must not give an
// entry a date or size, and a number there counts only on an IIS page.
func TestParseHTML_LeadIgnoredOutsideIIS(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		page string
	}{
		{"number before a link", `<pre>12345 <a href="a.txt">a.txt</a>` + "\n" + `7 <a href="b.txt">b.txt</a>` + "\n</pre>"},
		{"day-first date", `<pre>11/12/2026 17:30 12345 <a href="a.txt">a.txt</a><br></pre>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, flavor, err := index.ParseHTML(strings.NewReader(tt.page), "/", nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor == index.FlavorIIS {
				t.Errorf("flavor = iis")
			}
			for _, e := range got {
				if e.ModTimeKnown || e.SizeExact || e.Size != 0 {
					t.Errorf("%s: size %d, time %v; want neither", e.Name, e.Size, e.ModTime)
				}
			}
		})
	}
}

// IIS writes dates in the server's locale. The tests cover lines that only a
// page already known to be IIS (by its parent link or title) gives a time, and
// pages known by their title alone.
func TestParseHTML_IISLocales(t *testing.T) {
	t.Parallel()
	page := func(title, rows string) string {
		return "<html><head><title>" + title + "</title></head><body><H1>" + title + "</H1><hr>\n\n<pre>" + rows + "</pre><hr></body></html>"
	}
	const parent = `<A HREF="/">[To Parent Directory]</A><br><br>`
	tests := []struct {
		name string
		dir  string
		in   string
		want []index.Entry
	}{
		{
			name: "day-first with slashes",
			dir:  "/folder/",
			in: `<pre>` + parent + `11/12/2026 17:30        12345 <A HREF="/folder/a.txt">a.txt</A><br>` +
				`10/12/2026 09:15        &lt;dir&gt; <A HREF="/folder/sub">sub</A><br></pre>`,
			want: []index.Entry{
				{Name: "a.txt", Size: 12345, SizeExact: true, ModTime: utc(2026, 12, 11, 17, 30, 0), ModTimeKnown: true},
				{Name: "sub", Dir: true, ModTime: utc(2026, 12, 10, 9, 15, 0), ModTimeKnown: true},
			},
		},
		{
			name: "dots, seconds and year first",
			dir:  "/pub/",
			in: page("example.com - /pub/", parent+
				`20.08.2020 08:04        &lt;dir&gt; <A HREF="/pub/d/">d</A><br>`+
				`13/01/2007 17:44:09          653 <A HREF="/pub/f.txt">f.txt</A><br>`+
				`2008-05-24 02:13 0 <A HREF="/pub/z">z</A><br>`),
			want: []index.Entry{
				{Name: "d", Dir: true, ModTime: utc(2020, 8, 20, 8, 4, 0), ModTimeKnown: true},
				{Name: "f.txt", Size: 653, SizeExact: true, ModTime: utc(2007, 1, 13, 17, 44, 9), ModTimeKnown: true},
				{Name: "z", SizeExact: true, ModTime: utc(2008, 5, 24, 2, 13, 0), ModTimeKnown: true},
			},
		},
		{
			name: "24-hour before <dir> marks a root without parent link",
			dir:  "/",
			in:   page("Files", `20.08.2020 08:04        &lt;dir&gt; <A HREF="/d">d</A><br>`+`20.08.2020 08:05 7 <A HREF="/f">f</A><br>`),
			want: []index.Entry{
				{Name: "d", Dir: true, ModTime: utc(2020, 8, 20, 8, 4, 0), ModTimeKnown: true},
				{Name: "f", Size: 7, SizeExact: true, ModTime: utc(2020, 8, 20, 8, 5, 0), ModTimeKnown: true},
			},
		},
		{
			name: "title marks 24-hour lines",
			dir:  "/pub/",
			in:   page("example.com - /pub/", `2026-12-11 17:30 12 <A HREF="/pub/a">a</A><br>`),
			want: []index.Entry{{Name: "a", Size: 12, SizeExact: true, ModTime: utc(2026, 12, 11, 17, 30, 0), ModTimeKnown: true}},
		},
		{
			name: "lowercase am and pm",
			dir:  "/pub/",
			in: page("example.com - /pub/", parent+
				` 3/13/2025 12:05 am          490 <A HREF="/pub/a.txt">a.txt</A><br>`+
				` 3/13/2025 12:05 pm        &lt;dir&gt; <A HREF="/pub/b/">b</A><br>`+
				`Thursday, March 13, 2025  1:50 pm 9 <A HREF="/pub/c.txt">c.txt</A><br>`),
			want: []index.Entry{
				{Name: "a.txt", Size: 490, SizeExact: true, ModTime: utc(2025, 3, 13, 0, 5, 0), ModTimeKnown: true},
				{Name: "b", Dir: true, ModTime: utc(2025, 3, 13, 12, 5, 0), ModTimeKnown: true},
				{Name: "c.txt", Size: 9, SizeExact: true, ModTime: utc(2025, 3, 13, 13, 50, 0), ModTimeKnown: true},
			},
		},
		{
			name: "unknown date layout keeps name and size",
			dir:  "/pub/",
			in:   page("example.com - /pub/", parent+`2020年8月20日 8:04 653 <A HREF="/pub/f.txt">f.txt</A><br>`),
			want: []index.Entry{{Name: "f.txt", Size: 653, SizeExact: true}},
		},
		{
			name: "empty root",
			dir:  "/",
			in:   page("example.com - /", ""),
		},
		{
			name: "title path compared without case",
			dir:  "/Pub/",
			in:   page("example.com - /pub/", ""),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, flavor, err := index.ParseHTML(strings.NewReader(tt.in), tt.dir, nil, index.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if flavor != index.FlavorIIS {
				t.Errorf("flavor = %v, want iis", flavor)
			}
			equalEntries(t, got, tt.want)
		})
	}
}

// An empty page whose title is not IIS's form for the listed directory is not
// a listing.
func TestParseHTML_IISTitleMismatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, title, dir string
	}{
		{"other directory", "example.com - /pub/", "/other/"},
		{"space in host", "my site - /pub/", "/pub/"},
		{"no host", " - /pub/", "/pub/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			page := "<html><head><title>" + tt.title + "</title></head><body><pre></pre></body></html>"
			_, _, err := index.ParseHTML(strings.NewReader(page), tt.dir, nil, index.Limits{})
			if !errors.Is(err, index.ErrNotListing) {
				t.Errorf("err = %v, want ErrNotListing", err)
			}
		})
	}
}

// real_iis_files.html is an IIS 10 listing captured on 2026-12-11 from
// https://www.for.gov.bc.ca/ftp/, with files and directories.
func TestParseHTML_RealIISFiles(t *testing.T) {
	t.Parallel()
	got, flavor, err := index.ParseHTML(strings.NewReader(fixture(t, "real_iis_files.html")), "/ftp/", nil, index.Limits{})
	if err != nil || flavor != index.FlavorIIS {
		t.Fatalf("flavor %v, err %v", flavor, err)
	}
	if len(got) != 36 {
		t.Fatalf("got %d entries, want 36", len(got))
	}
	byName := make(map[string]index.Entry, len(got))
	for _, e := range got {
		if !e.ModTimeKnown {
			t.Errorf("%s: no ModTime", e.Name)
		}
		byName[e.Name] = e
	}
	for _, want := range []index.Entry{
		{Name: "!!! READ-ME-ALL-USERS.txt", Size: 490, SizeExact: true, ModTime: utc(2025, 3, 13, 11, 47, 0), ModTimeKnown: true},
		{Name: "!HowToUseFTP", Dir: true, ModTime: utc(2025, 3, 13, 10, 56, 0), ModTimeKnown: true},
		{Name: "DCC", Dir: true, ModTime: utc(2008, 5, 24, 2, 13, 0), ModTimeKnown: true},
		{Name: "test.htm", Size: 653, SizeExact: true, ModTime: utc(2007, 1, 13, 5, 44, 0), ModTimeKnown: true},
		{Name: "web.config", Size: 743, SizeExact: true, ModTime: utc(2018, 10, 24, 8, 18, 0), ModTimeKnown: true},
	} {
		equalEntries(t, []index.Entry{byName[want.Name]}, []index.Entry{want})
	}
}
