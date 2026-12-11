package index_test

import (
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

// On an IIS page in a day-first locale the dates are not read, but the
// "[To Parent Directory]" link still marks the page, so sizes and "<dir>"
// are taken.
func TestParseHTML_IISOtherLocale(t *testing.T) {
	t.Parallel()
	page := `<pre><A HREF="/">[To Parent Directory]</A><br><br>11/12/2026 17:30        12345 <A HREF="/folder/a.txt">a.txt</A><br>10/12/2026 09:15        &lt;dir&gt; <A HREF="/folder/sub">sub</A><br></pre>`
	got, flavor, err := index.ParseHTML(strings.NewReader(page), "/folder/", nil, index.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if flavor != index.FlavorIIS {
		t.Errorf("flavor = %v, want iis", flavor)
	}
	equalEntries(t, got, []index.Entry{
		{Name: "a.txt", Size: 12345, SizeExact: true},
		{Name: "sub", Dir: true},
	})
}
