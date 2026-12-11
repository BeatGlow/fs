package list

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// same compares entries without their Facts.
func same(a, b Entry) bool {
	a.RawFacts, b.RawFacts = "", ""
	a.HasFacts, b.HasFacts = false, false
	return reflect.DeepEqual(a, b)
}

var now = time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)

func TestParseMLSDLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want Entry
		err  bool
	}{
		{
			name: "file",
			in:   "type=file;size=1234;modify=20240310123456.789;unique=802U1;perm=r;UNIX.mode=0644;UNIX.owner=ftp; song name.flac\r",
			want: Entry{
				Name: "song name.flac", Type: TypeFile, Size: 1234, HasSize: true,
				ModTime: time.Date(2024, 3, 10, 12, 34, 56, 789e6, time.UTC), ModRaw: "20240310123456.789",
				Unique: "802U1", Perm: "r", Mode: 0o644, HasMode: true, Owner: "ftp",
			},
		},
		{name: "dir upper case facts", in: "Type=dir;Modify=20240310123456;Perm=el; Music", want: Entry{
			Name: "Music", Type: TypeDir, ModTime: time.Date(2024, 3, 10, 12, 34, 56, 0, time.UTC), ModRaw: "20240310123456", Perm: "el",
		}},
		{name: "symlink with target", in: "type=OS.unix=slink:/target; link", want: Entry{Name: "link", Type: TypeLink, Target: "/target"}},
		{name: "symlink", in: "type=OS.unix=symlink; l", want: Entry{Name: "l", Type: TypeLink}},
		{name: "device", in: "type=OS.unix=chr-1/3; null", want: Entry{Name: "null", Type: TypeOther}},
		{name: "cdir", in: "type=cdir; .", want: Entry{Name: ".", Type: TypeCurrent}},
		{name: "pdir", in: "type=pdir; ..", want: Entry{Name: "..", Type: TypeParent}},
		{name: "no facts", in: " bare", want: Entry{Name: "bare"}},
		{name: "unix uid fallback", in: "UNIX.uid=1000;UNIX.gid=100; f", want: Entry{Name: "f", Owner: "1000", Group: "100"}},
		{name: "no name", in: "type=file;", err: true},
		{name: "bad size", in: "size=-1; f", err: true},
		{name: "bad size text", in: "size=x; f", err: true},
		{name: "bad time", in: "modify=2024; f", err: true},
		{name: "bad mode", in: "UNIX.mode=999; f", err: true},
		{name: "fact without value", in: "type; f", err: true},
		{name: "too many facts", in: strings.Repeat("a=b;", maxFacts+1) + " f", err: true},
		{name: "facts too long", in: "x=" + strings.Repeat("y", maxFactBytes) + "; f", err: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseMLSDLine(tc.in)
			if tc.err {
				if !errors.Is(err, ErrSyntax) {
					t.Errorf("ParseMLSDLine(%q) error = %v, want ErrSyntax", tc.in, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseMLSDLine(%q) error = %v", tc.in, err)
			}
			if !same(got, tc.want) {
				t.Errorf("ParseMLSDLine(%q) =\n%+v\nwant\n%+v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseMLSD(t *testing.T) {
	t.Parallel()
	data := "type=cdir; .\r\ntype=pdir; ..\r\ntype=file;size=1; a\r\ngarbage\r\n\r\ntype=dir; b\n"
	ents, skipped, err := ParseMLSD([]byte(data), 10)
	if err != nil || skipped != 1 || len(ents) != 2 || ents[0].Name != "a" || ents[1].Name != "b" {
		t.Errorf("ParseMLSD() = %+v, %d, %v; want a and b, 1 skipped", ents, skipped, err)
	}
	if _, _, err := ParseMLSD([]byte(data), 1); !errors.Is(err, ErrTooMany) {
		t.Errorf("ParseMLSD(max 1) error = %v, want ErrTooMany", err)
	}
}

func TestParseMLST(t *testing.T) {
	t.Parallel()
	e, err := ParseMLST([]string{"Listing /a", " type=file;size=3; /a", "End"})
	if err != nil || e.Size != 3 || e.Type != TypeFile {
		t.Errorf("ParseMLST() = %+v, %v", e, err)
	}
	if _, err := ParseMLST([]string{"Listing", "End"}); !errors.Is(err, ErrSyntax) {
		t.Errorf("ParseMLST(no facts) error = %v, want ErrSyntax", err)
	}
}

func TestParseTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want time.Time
		ok   bool
	}{
		{"20240310123456", time.Date(2024, 3, 10, 12, 34, 56, 0, time.UTC), true},
		{"20240310123456.5", time.Date(2024, 3, 10, 12, 34, 56, 5e8, time.UTC), true},
		{"20240310123456.123456789", time.Date(2024, 3, 10, 12, 34, 56, 123456789, time.UTC), true},
		{"20240310123456.1234567890", time.Time{}, false},
		{"20241310123456", time.Time{}, false},
		{"2024031012345x", time.Time{}, false},
		{"20240310123456.x", time.Time{}, false},
	} {
		got, err := ParseTime(tc.in)
		if (err == nil) != tc.ok || !got.Equal(tc.want) {
			t.Errorf("ParseTime(%q) = %v, %v; want %v, ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

func TestParseUnixLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want Entry
	}{
		{
			name: "file with year",
			in:   "-rw-r--r--   1 owner group   1234567 Mar 10  2019 song name.mp3",
			want: Entry{Name: "song name.mp3", Type: TypeFile, Size: 1234567, HasSize: true, Mode: 0o644, HasMode: true,
				ModTime: time.Date(2019, 3, 10, 0, 0, 0, 0, time.UTC), ModRaw: "Mar 10 2019", Approx: true, Owner: "owner", Group: "group"},
		},
		{
			name: "dir with time this year",
			in:   "drwxr-xr-x    2 ftp      ftp          4096 Jan  2 15:04 Music",
			want: Entry{Name: "Music", Type: TypeDir, Size: 4096, HasSize: true, Mode: 0o755, HasMode: true,
				ModTime: time.Date(2026, 1, 2, 15, 4, 0, 0, time.UTC), ModRaw: "Jan 2 15:04", Approx: true, Owner: "ftp", Group: "ftp"},
		},
		{
			name: "time last year",
			in:   "-rw-r--r-- 1 a b 1 Dec 24 10:00 x",
			want: Entry{Name: "x", Type: TypeFile, Size: 1, HasSize: true, Mode: 0o644, HasMode: true,
				ModTime: time.Date(2025, 12, 24, 10, 0, 0, 0, time.UTC), ModRaw: "Dec 24 10:00", Approx: true, Owner: "a", Group: "b"},
		},
		{
			name: "no group column",
			in:   "-r--------   1 owner   42 Feb 29  2024 f",
			want: Entry{Name: "f", Type: TypeFile, Size: 42, HasSize: true, Mode: 0o400, HasMode: true,
				ModTime: time.Date(2024, 2, 29, 0, 0, 0, 0, time.UTC), ModRaw: "Feb 29 2024", Approx: true, Owner: "owner"},
		},
		{
			name: "link",
			in:   "lrwxrwxrwx 1 root root 7 Mar  1  2020 cur -> ../target",
			want: Entry{Name: "cur", Type: TypeLink, Size: 7, HasSize: true, Mode: 0o777, HasMode: true, Target: "../target",
				ModTime: time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC), ModRaw: "Mar 1 2020", Approx: true, Owner: "root", Group: "root"},
		},
		{
			name: "device",
			in:   "crw-rw-rw- 1 root root 1, 3 Mar  1  2020 null",
			want: Entry{Name: "null", Type: TypeOther, Mode: 0o666, HasMode: true,
				ModTime: time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC), ModRaw: "Mar 1 2020", Approx: true, Owner: "root", Group: "root"},
		},
		{
			name: "setuid sticky and acl marker",
			in:   "drwsr-sr-t+ 1 a b 0 Mar  1  2020 d",
			want: Entry{Name: "d", Type: TypeDir, HasSize: true, Mode: 0o7755, HasMode: true,
				ModTime: time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC), ModRaw: "Mar 1 2020", Approx: true, Owner: "a", Group: "b"},
		},
		{
			name: "upper-case special bits",
			in:   "-rwSr-Sr-T 1 a b 0 Mar  1  2020 f",
			want: Entry{Name: "f", Type: TypeFile, HasSize: true, Mode: 0o7644, HasMode: true,
				ModTime: time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC), ModRaw: "Mar 1 2020", Approx: true, Owner: "a", Group: "b"},
		},
		{
			name: "name with leading space kept",
			in:   "-rw-r--r-- 1 a b 1 Mar  1  2020  spaced",
			want: Entry{Name: " spaced", Type: TypeFile, Size: 1, HasSize: true, Mode: 0o644, HasMode: true,
				ModTime: time.Date(2020, 3, 1, 0, 0, 0, 0, time.UTC), ModRaw: "Mar 1 2020", Approx: true, Owner: "a", Group: "b"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := ParseUnixLine(tc.in, now)
			if !ok {
				t.Fatalf("ParseUnixLine(%q) failed", tc.in)
			}
			if !same(got, tc.want) {
				t.Errorf("ParseUnixLine(%q) =\n%+v\nwant\n%+v", tc.in, got, tc.want)
			}
		})
	}
	for _, bad := range []string{
		"total 12",
		"-rw-r--r-- 1 a b x Mar 10 2019 f",
		"-rw-r--r-- 1 a b 1 Foo 10 2019 f",
		"-rw-r--r-- 1 a b 1 Mar 32 2019 f",
		"-rw-r--r-- 1 a b 1 Mar 10 25:00 f",
		"-rw-r--r-- 1 a b 1 Mar 10 201 f",
		"-rw-r--r-- 1 a b 1 Mar 10 2019",
		"-rw-r--r-- 1 a b 1 Mar 10 2019 a/b",
		"-rwxq-x--- 1 a b 1 Mar 10 2019 f",
		"?rw-r--r-- 1 a b 1 Mar 10 2019 f",
		"-rw-r--r-- 1 a b -1 Mar 10 2019 f",
	} {
		if e, ok := ParseUnixLine(bad, now); ok {
			t.Errorf("ParseUnixLine(%q) = %+v, want failure", bad, e)
		}
	}
}

func TestParseDOSLine(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want Entry
	}{
		{"01-15-21  03:04PM       <DIR>          Music", Entry{Name: "Music", Type: TypeDir,
			ModTime: time.Date(2021, 1, 15, 15, 4, 0, 0, time.UTC), ModRaw: "01-15-21 03:04PM", Approx: true}},
		{"12-31-99  12:00AM            1,234,567 old song.mp3", Entry{Name: "old song.mp3", Type: TypeFile, Size: 1234567, HasSize: true,
			ModTime: time.Date(1999, 12, 31, 0, 0, 0, 0, time.UTC), ModRaw: "12-31-99 12:00AM", Approx: true}},
		{"01-15-2021  15:04               42 f", Entry{Name: "f", Type: TypeFile, Size: 42, HasSize: true,
			ModTime: time.Date(2021, 1, 15, 15, 4, 0, 0, time.UTC), ModRaw: "01-15-2021 15:04", Approx: true}},
	}
	for _, tc := range tests {
		got, ok := ParseDOSLine(tc.in)
		if !ok || !same(got, tc.want) {
			t.Errorf("ParseDOSLine(%q) = %+v, %v; want %+v", tc.in, got, ok, tc.want)
		}
	}
	for _, bad := range []string{
		"13-15-21  03:04PM  <DIR> m",
		"01-15-210  03:04PM  <DIR> m",
		"01-15  03:04PM  <DIR> m",
		"01-15-21  13:04PM  <DIR> m",
		"01-15-21  0304PM  <DIR> m",
		"01-15-21  03:04PM  big m",
		"01-15-21  03:04PM  <DIR>",
		`01-15-21  03:04PM  <DIR> a\b`,
	} {
		if e, ok := ParseDOSLine(bad); ok {
			t.Errorf("ParseDOSLine(%q) = %+v, want failure", bad, e)
		}
	}
}

func TestParseList(t *testing.T) {
	t.Parallel()
	data := "total 3\r\n" +
		"drwxr-xr-x 2 a b 0 Mar  1  2020 .\r\n" +
		"drwxr-xr-x 2 a b 0 Mar  1  2020 ..\r\n" +
		"-rw-r--r-- 1 a b 1 Mar  1  2020 unix\n" +
		"01-15-21  03:04PM       <DIR>          dos\r\n" +
		"???\r\n"
	ents, skipped, err := ParseList([]byte(data), now, 10)
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name
	}
	if err != nil || skipped != 2 || !slices.Equal(names, []string{"unix", "dos"}) {
		t.Errorf("ParseList() = %q, %d, %v; want unix and dos, 2 skipped", names, skipped, err)
	}
	if _, _, err := ParseList([]byte(data), now, 1); !errors.Is(err, ErrTooMany) {
		t.Errorf("ParseList(max 1) error = %v, want ErrTooMany", err)
	}
}

func TestParseNames(t *testing.T) {
	t.Parallel()
	ents, err := ParseNames([]byte("a\r\n/dir/b\n.\n..\n\nc d\n"), 10)
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name
	}
	if err != nil || !slices.Equal(names, []string{"a", "b", "c d"}) {
		t.Errorf("ParseNames() = %q, %v", names, err)
	}
	if _, err := ParseNames([]byte("a\nb\n"), 1); !errors.Is(err, ErrTooMany) {
		t.Errorf("ParseNames(max 1) error = %v, want ErrTooMany", err)
	}
}

func TestLinesStopsEarly(t *testing.T) {
	t.Parallel()
	n := 0
	for range Lines([]byte("a\nb\nc")) {
		n++
		if n == 2 {
			break
		}
	}
	if n != 2 {
		t.Errorf("Lines yielded %d lines before break, want 2", n)
	}
}

func FuzzParseMLSD(f *testing.F) {
	for _, s := range []string{
		"type=file;size=1;modify=20240310123456.5; a b\r\n",
		"type=OS.unix=slink:/x; l\n",
		" bare\r\n",
		"a=b;c; d",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ents, _, err := ParseMLSD(b, 100)
		if err != nil && !errors.Is(err, ErrTooMany) {
			t.Fatalf("ParseMLSD(%q) error = %v", b, err)
		}
		for _, e := range ents {
			if e.Name == "" || e.Size < 0 || strings.ContainsAny(e.Name, "\n") {
				t.Fatalf("ParseMLSD(%q) entry %+v", b, e)
			}
		}
	})
}

func FuzzParseList(f *testing.F) {
	for _, s := range []string{
		"-rw-r--r--   1 owner group   1234567 Mar 10  2019 song.mp3\r\n",
		"drwxr-xr-x 2 a b 0 Jan  2 15:04 d\n",
		"crw-rw-rw- 1 root root 1, 3 Mar  1  2020 null\n",
		"01-15-21  03:04PM       <DIR>          Music\r\n",
		"12-31-99  12:00AM            1,234,567 old.mp3\r\n",
		"total 0\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ents, _, err := ParseList(b, now, 100)
		if err != nil && !errors.Is(err, ErrTooMany) {
			t.Fatalf("ParseList(%q) error = %v", b, err)
		}
		for _, e := range ents {
			if e.Name == "" || e.Size < 0 || strings.ContainsAny(e.Name, "/\n") {
				t.Fatalf("ParseList(%q) entry %+v", b, e)
			}
		}
	})
}

func TestParseMonth(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want time.Month
		ok   bool
	}{
		{"Jan", time.January, true},
		{"jan", time.January, true},
		{"DEC", time.December, true},
		{"sEp", time.September, true},
		{"Mar", time.March, true},
		{"May", time.May, true},
		{"", 0, false},
		{"Ja", 0, false},
		{"Janu", 0, false},
		{"Jax", 0, false},
		{"J\xe4n", 0, false},
		{"nja", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, ok := parseMonth(tt.in)
			if got != tt.want || ok != tt.ok {
				t.Errorf("parseMonth(%q) = %v, %v; want %v, %v", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestFactName(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"type", "type"},
		{"UNIX.mode", "unix.mode"},
		{"Size", "size"},
		{"x-Custom", "x-custom"},
		{"ſize", "ſize"},     // long s: lower case already, not "size"
		{"Kelvin", "kelvin"}, // Kelvin sign lowers to k
		{"", ""},
	}
	for _, tt := range tests {
		if got := factName(tt.in); got != tt.want {
			t.Errorf("factName(%q) = %q; want %q", tt.in, got, tt.want)
		}
	}
}

// TestParseTimeMatchesStdlib checks the hand-written validation against
// time.Parse on edge dates.
func TestParseTimeMatchesStdlib(t *testing.T) {
	t.Parallel()
	for _, v := range []string{
		"00000101000000", "99991231235959", "20240229120000", "20230229120000",
		"19000229000000", "20000229000000", "21000229000000", "20240431000000",
		"20240631000000", "20240931000000", "20241131000000", "20241231000000",
		"20240001000000", "20241301000000", "20240100000000", "20240132000000",
		"20240101240000", "20240101006000", "20240101000060", "20240101235959",
	} {
		want, werr := time.Parse("20060102150405", v)
		got, err := ParseTime(v)
		if (err == nil) != (werr == nil) || (err == nil && !got.Equal(want)) {
			t.Errorf("ParseTime(%q) = %v, %v; time.Parse = %v, %v", v, got, err, want, werr)
		}
	}
}

// TestLongLines: a line over maxLine is skipped, and counted where the
// parser counts.
func TestLongLines(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("n", 1<<20)
	tests := []struct {
		name        string
		parse       func() (n, skipped int, err error)
		wantEntries int
		wantSkipped int
	}{
		{name: "MLSD", wantEntries: 1, wantSkipped: 1, parse: func() (int, int, error) {
			ents, sk, err := ParseMLSD([]byte("type=file;size=1; "+long+"\r\ntype=file;size=2; ok\r\n"), 100)
			return len(ents), sk, err
		}},
		{name: "LIST", wantEntries: 1, wantSkipped: 1, parse: func() (int, int, error) {
			ents, sk, err := ParseList([]byte("-rw-r--r--    1 ftp ftp 12 Mar 10 12:34 "+long+"\r\n-rw-r--r--    1 ftp ftp 12 Mar 10 12:34 ok\r\n"), now, 100)
			return len(ents), sk, err
		}},
		{name: "NLST", wantEntries: 1, parse: func() (int, int, error) {
			ents, err := ParseNames([]byte(long+"\r\nok\r\n"), 100)
			return len(ents), 0, err
		}},
		{name: "MLSD at the limit", wantEntries: 1, parse: func() (int, int, error) {
			ents, sk, err := ParseMLSD([]byte("type=file; "+strings.Repeat("n", maxLine-len("type=file; "))+"\r\n"), 100)
			return len(ents), sk, err
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n, sk, err := tc.parse()
			if err != nil || n != tc.wantEntries || sk != tc.wantSkipped {
				t.Errorf("got %d entries, %d skipped, %v; want %d entries, %d skipped", n, sk, err, tc.wantEntries, tc.wantSkipped)
			}
		})
	}
	if got := slices.Collect(Lines([]byte(long + "\nab\n"))); !slices.Equal(got, []string{"ab"}) {
		t.Errorf("Lines = %q, want only the short line", got)
	}
}
