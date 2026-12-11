package list

import (
	"fmt"
	"strings"
	"testing"
)

// benchEntries is the size of a large music directory.
const benchEntries = 10000

var benchMonths = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

// mlsdListing returns n MLSD lines with the facts a typical server sends,
// after the cdir and pdir lines.
func mlsdListing(n int) []byte {
	var b strings.Builder
	b.WriteString("type=cdir;modify=20240101000000;perm=flcdmpe;UNIX.mode=0755; .\r\n")
	b.WriteString("type=pdir;modify=20240101000000;perm=flcdmpe;UNIX.mode=0755; ..\r\n")
	for i := range n {
		typ, perm, mode := "file", "adfrw", "0644"
		if i%20 == 0 {
			typ, perm, mode = "dir", "flcdmpe", "0755"
		}
		fmt.Fprintf(&b, "type=%s;size=%d;modify=2024%02d%02d%02d%02d%02d;unique=803U%x;perm=%s;UNIX.mode=%s; %02d - Track number %d.flac\r\n",
			typ, 1000+i*7919, i%12+1, i%28+1, i%24, i%60, (i*7)%60, 0x1000+i, perm, mode, i%100, i)
	}
	return []byte(b.String())
}

// unixListing returns n vsftpd-style LIST lines after a "total" line:
// even lines have a time, odd lines a year, and every 50th is a symlink.
func unixListing(n int) []byte {
	var b strings.Builder
	b.WriteString("total 123456\r\n")
	for i := range n {
		mon, day := benchMonths[i%12], i%28+1
		var date string
		if i%2 == 0 {
			date = fmt.Sprintf("%s %2d %02d:%02d", mon, day, i%24, i%60)
		} else {
			date = fmt.Sprintf("%s %2d  %d", mon, day, 2000+i%25)
		}
		switch {
		case i%50 == 0:
			fmt.Fprintf(&b, "lrwxrwxrwx    1 1000     1000           12 %s link%d -> target %d.mp3\r\n", date, i, i)
		case i%20 == 0:
			fmt.Fprintf(&b, "drwxr-xr-x    2 1000     1000         4096 %s Album %d\r\n", date, i)
		default:
			fmt.Fprintf(&b, "-rw-r--r--    1 1000     1000     %8d %s %02d - Track number %d.mp3\r\n", 1000+i*7919, date, i%100, i)
		}
	}
	return []byte(b.String())
}

// dosListing returns n IIS-style LIST lines; every 20th is a directory.
func dosListing(n int) []byte {
	var b strings.Builder
	for i := range n {
		ampm := "AM"
		if i%2 == 1 {
			ampm = "PM"
		}
		date := fmt.Sprintf("%02d-%02d-%02d  %02d:%02d%s", i%12+1, i%28+1, i%30, i%12+1, i%60, ampm)
		if i%20 == 0 {
			fmt.Fprintf(&b, "%s       <DIR>          Album %d\r\n", date, i)
		} else {
			fmt.Fprintf(&b, "%s %19d %02d - Track number %d.mp3\r\n", date, 1000+i*7919, i%100, i)
		}
	}
	return []byte(b.String())
}

// nlstListing returns n NLST names; every fourth has a directory prefix.
func nlstListing(n int) []byte {
	var b strings.Builder
	for i := range n {
		if i%4 == 0 {
			b.WriteString("music/")
		}
		fmt.Fprintf(&b, "%02d - Track number %d.mp3\r\n", i%100, i)
	}
	return []byte(b.String())
}

func BenchmarkParseMLSD(b *testing.B) {
	data := mlsdListing(benchEntries)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		ents, skipped, err := ParseMLSD(data, benchEntries)
		if err != nil || skipped != 0 || len(ents) != benchEntries {
			b.Fatalf("ParseMLSD = %d entries, %d skipped, %v", len(ents), skipped, err)
		}
	}
}

func BenchmarkParseListUnix(b *testing.B) {
	data := unixListing(benchEntries)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		ents, skipped, err := ParseList(data, now, benchEntries)
		if err != nil || skipped != 1 || len(ents) != benchEntries {
			b.Fatalf("ParseList = %d entries, %d skipped, %v", len(ents), skipped, err)
		}
	}
}

func BenchmarkParseListDOS(b *testing.B) {
	data := dosListing(benchEntries)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		ents, skipped, err := ParseList(data, now, benchEntries)
		if err != nil || skipped != 0 || len(ents) != benchEntries {
			b.Fatalf("ParseList = %d entries, %d skipped, %v", len(ents), skipped, err)
		}
	}
}

func BenchmarkParseNames(b *testing.B) {
	data := nlstListing(benchEntries)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		ents, err := ParseNames(data, benchEntries)
		if err != nil || len(ents) != benchEntries {
			b.Fatalf("ParseNames = %d entries, %v", len(ents), err)
		}
	}
}

func BenchmarkParseTime(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseTime("20240310123456.789"); err != nil {
			b.Fatal(err)
		}
	}
}
