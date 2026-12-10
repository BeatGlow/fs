package list

import (
	"bytes"
	"iter"
	"strconv"
	"strings"
	"time"
)

// maxLine is the longest listing line that is parsed. Longer ones are
// skipped and counted as skipped: no real path is longer than PATH_MAX
// (4096), so 8 KiB leaves room for the facts or columns that come with a
// name, and a server can't make a single entry hold megabytes.
const maxLine = 8 << 10

// Lines yields the lines of data without their line ends, accepting CRLF
// and bare LF. Empty lines and lines longer than maxLine are skipped. Each
// line is its own copy, so a name kept from it keeps only that line in
// memory, not the listing.
func Lines(data []byte) iter.Seq[string] {
	return func(yield func(string) bool) {
		for line, long := range scan(data) {
			if !long && !yield(line) {
				return
			}
		}
	}
}

// scan yields the non-empty lines of b, each as its own copy. A line longer
// than maxLine is yielded as "" with long set, without a copy.
func scan(b []byte) iter.Seq2[string, bool] {
	return func(yield func(string, bool) bool) {
		for len(b) > 0 {
			var line []byte
			if i := bytes.IndexByte(b, '\n'); i < 0 {
				line, b = b, nil
			} else {
				line, b = b[:i], b[i+1:]
			}
			line = bytes.TrimSuffix(line, []byte{'\r'})
			if len(line) == 0 {
				continue
			}
			if len(line) > maxLine {
				if !yield("", true) {
					return
				}
				continue
			}
			if !yield(string(line), false) {
				return
			}
		}
	}
}

// maxPrealloc bounds the entries allocated up front, so a listing of
// many short junk lines can't make the parsers reserve memory for entries
// they will never return.
const maxPrealloc = 1 << 14

// capHint returns how many entries to reserve for the listing b: its
// number of lines, at most maxEntries and maxPrealloc.
func capHint(b []byte, maxEntries int) int {
	n := bytes.Count(b, []byte{'\n'}) + 1
	return max(0, min(n, maxEntries, maxPrealloc))
}

// ParseList parses LIST output, one line at a time in the Unix ls -l form
// or the DOS/IIS form. now resolves Unix dates without a year. Lines in
// neither form (a "total" line, a banner) and lines longer than 8 KiB are
// skipped and counted; the
// "." and ".." entries are dropped. At most maxEntries entries are
// returned; more is an error.
func ParseList(data []byte, now time.Time, maxEntries int) (ents []Entry, skipped int, err error) {
	for line, long := range scan(data) {
		if long {
			skipped++
			continue
		}
		e, ok := ParseUnixLine(line, now)
		if !ok {
			e, ok = ParseDOSLine(line)
		}
		if !ok {
			skipped++
			continue
		}
		if e.Name == "." || e.Name == ".." {
			continue
		}
		if len(ents) >= maxEntries {
			return nil, skipped, ErrTooMany
		}
		if ents == nil {
			ents = make([]Entry, 0, capHint(data, maxEntries))
		}
		ents = append(ents, e)
	}
	return ents, skipped, nil
}

// ParseNames parses NLST output: one name per line. Lines longer than 8 KiB
// are left out. A name with a slash
// keeps only its last element, since some servers send the path given.
func ParseNames(data []byte, maxEntries int) ([]Entry, error) {
	var ents []Entry
	for line, long := range scan(data) {
		if long {
			continue
		}
		if i := strings.LastIndexByte(line, '/'); i >= 0 {
			line = line[i+1:]
		}
		if line == "" || line == "." || line == ".." {
			continue
		}
		if len(ents) >= maxEntries {
			return nil, ErrTooMany
		}
		if ents == nil {
			ents = make([]Entry, 0, capHint(data, maxEntries))
		}
		ents = append(ents, Entry{Name: line})
	}
	return ents, nil
}

// monthNames lists the English month abbreviations, in lower case.
const monthNames = "janfebmaraprmayjunjulaugsepoctnovdec"

// parseMonth returns the month named by a three-letter English
// abbreviation in any letter case, without allocating.
func parseMonth(s string) (time.Month, bool) {
	if len(s) != 3 {
		return 0, false
	}
	var lower [3]byte
	for i := range lower {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	for i := 0; i < len(monthNames); i += 3 {
		if string(lower[:]) == monthNames[i:i+3] {
			return time.Month(i/3 + 1), true
		}
	}
	return 0, false
}

// field is one whitespace-separated token and where it ends in the line.
type field struct {
	s   string
	end int
}

// fields splits line at runs of spaces and tabs, keeping positions, up to
// limit fields. It appends to out, so a caller with a small array on its
// stack allocates nothing.
func fields(line string, out []field, limit int) []field {
	i := 0
	for i < len(line) && len(out) < limit {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i == len(line) {
			break
		}
		j := i
		for j < len(line) && line[j] != ' ' && line[j] != '\t' {
			j++
		}
		out = append(out, field{s: line[i:j], end: j})
		i = j
	}
	return out
}

// joinFields returns the fields fs of line joined by single spaces. When
// the line already has them that way it is a substring of line, which
// saves an allocation; otherwise it is built. It takes two or three fields.
func joinFields(line string, fs []field) string {
	for i := 1; i < len(fs); i++ {
		start := fs[i].end - len(fs[i].s)
		if start != fs[i-1].end+1 || line[fs[i-1].end] != ' ' {
			if len(fs) == 2 {
				return fs[0].s + " " + fs[1].s
			}
			return fs[0].s + " " + fs[1].s + " " + fs[2].s
		}
	}
	last := fs[len(fs)-1]
	return line[fs[0].end-len(fs[0].s) : last.end]
}

// ParseUnixLine parses one line of ls -l output:
//
//	drwxr-xr-x   2 owner group      4096 Jan  2 15:04 name
//	-rw-r--r--   1 owner group   1234567 Mar 10  2019 name with spaces
//	lrwxrwxrwx   1 owner group         7 Jan  2 15:04 link -> target
//
// The group column may be missing, and devices show "major, minor" instead
// of a size, so the date is found by its month name. Times are read as UTC
// and marked approximate; a date without a year gets the latest year that
// does not put it more than a day after now.
func ParseUnixLine(line string, now time.Time) (Entry, bool) {
	if len(line) < 10 {
		return Entry{}, false
	}
	var e Entry
	switch line[0] {
	case '-':
		e.Type = TypeFile
	case 'd':
		e.Type = TypeDir
	case 'l':
		e.Type = TypeLink
	case 'b', 'c', 'p', 's', 'D':
		e.Type = TypeOther
	default:
		return Entry{}, false
	}
	mode, ok := unixPerm(line[1:10])
	if !ok {
		return Entry{}, false
	}
	e.Mode, e.HasMode = mode, true
	var buf [9]field
	fs := fields(line, buf[:0], len(buf))
	// Find "size Mmm dd time-or-year" with the month at index m >= 3.
	m := -1
	for i := 3; i+2 < len(fs); i++ {
		if _, ok := parseMonth(fs[i].s); ok && isNum(fs[i-1].s) && isNum(fs[i+1].s) {
			m = i
			break
		}
	}
	if m < 0 || fs[m+2].end >= len(line) {
		return Entry{}, false
	}
	t, ok := unixTime(fs[m].s, fs[m+1].s, fs[m+2].s, now)
	if !ok {
		return Entry{}, false
	}
	e.ModTime, e.Approx = t, true
	e.ModRaw = joinFields(line, fs[m:m+3])
	if e.Type != TypeOther {
		n, err := strconv.ParseInt(fs[m-1].s, 10, 64)
		if err != nil || n < 0 {
			return Entry{}, false
		}
		e.Size, e.HasSize = n, true
	}
	if m >= 3 {
		e.Owner = fs[2].s
	}
	if m >= 5 {
		e.Group = fs[3].s
	}
	// The name starts after exactly one separator following the date;
	// further spaces belong to the name.
	name := line[fs[m+2].end+1:]
	if e.Type == TypeLink {
		if n, target, ok := strings.Cut(name, " -> "); ok {
			name, e.Target = n, target
		}
	}
	if name == "" || strings.ContainsRune(name, '/') {
		return Entry{}, false
	}
	e.Name = name
	return e, true
}

// unixPerm parses the nine permission characters of ls -l.
func unixPerm(s string) (uint32, bool) {
	var m uint32
	for i := range 9 {
		c := s[i]
		bit := uint32(1) << (8 - i)
		switch {
		case c == '-':
		case c == "rwxrwxrwx"[i]:
			m |= bit
		case i%3 == 2 && (c == 's' || c == 't'):
			m |= bit | specialBit(i)
		case i%3 == 2 && (c == 'S' || c == 'T'):
			m |= specialBit(i)
		default:
			return 0, false
		}
	}
	return m, true
}

// specialBit returns setuid, setgid or sticky for the x column i.
func specialBit(i int) uint32 {
	switch i {
	case 2:
		return 0o4000
	case 5:
		return 0o2000
	}
	return 0o1000
}

func unixTime(mon, day, tail string, now time.Time) (time.Time, bool) {
	month, _ := parseMonth(mon)
	d, err := strconv.Atoi(day)
	if err != nil || d < 1 || d > 31 {
		return time.Time{}, false
	}
	if h, mi, ok := strings.Cut(tail, ":"); ok {
		hh, err1 := strconv.Atoi(h)
		mm, err2 := strconv.Atoi(mi)
		if err1 != nil || err2 != nil || hh > 23 || mm > 59 || hh < 0 || mm < 0 {
			return time.Time{}, false
		}
		now = now.UTC()
		t := time.Date(now.Year(), month, d, hh, mm, 0, 0, time.UTC)
		if t.After(now.Add(24 * time.Hour)) {
			t = time.Date(now.Year()-1, month, d, hh, mm, 0, 0, time.UTC)
		}
		return t, true
	}
	y, err := strconv.Atoi(tail)
	if err != nil || len(tail) != 4 {
		return time.Time{}, false
	}
	return time.Date(y, month, d, 0, 0, 0, 0, time.UTC), true
}

// ParseDOSLine parses one line of DOS/IIS LIST output:
//
//	01-15-21  03:04PM       <DIR>          Music
//	01-15-2021  15:04             1234567 song name.mp3
func ParseDOSLine(line string) (Entry, bool) {
	var buf [3]field
	fs := fields(line, buf[:0], len(buf))
	if len(fs) < 3 || fs[2].end >= len(line) {
		return Entry{}, false
	}
	t, ok := dosTime(fs[0].s, fs[1].s)
	if !ok {
		return Entry{}, false
	}
	e := Entry{ModTime: t, Approx: true, ModRaw: joinFields(line, fs[:2])}
	if strings.EqualFold(fs[2].s, "<DIR>") {
		e.Type = TypeDir
	} else {
		n, err := strconv.ParseInt(strings.ReplaceAll(fs[2].s, ",", ""), 10, 64)
		if err != nil || n < 0 {
			return Entry{}, false
		}
		e.Type, e.Size, e.HasSize = TypeFile, n, true
	}
	name := strings.TrimLeft(line[fs[2].end:], " \t")
	if name == "" || strings.ContainsAny(name, `/\`) {
		return Entry{}, false
	}
	e.Name = name
	return e, true
}

func dosTime(date, clock string) (time.Time, bool) {
	// Exactly three parts, month-day-year.
	ms, rest, ok1 := strings.Cut(date, "-")
	ds, ys, ok2 := strings.Cut(rest, "-")
	if !ok1 || !ok2 || strings.Contains(ys, "-") {
		return time.Time{}, false
	}
	mo, err1 := strconv.Atoi(ms)
	d, err2 := strconv.Atoi(ds)
	y, err3 := strconv.Atoi(ys)
	if err1 != nil || err2 != nil || err3 != nil || mo < 1 || mo > 12 || d < 1 || d > 31 || y < 0 {
		return time.Time{}, false
	}
	switch len(ys) {
	case 2:
		if y < 70 {
			y += 2000
		} else {
			y += 1900
		}
	case 4:
	default:
		return time.Time{}, false
	}
	var pm, am bool
	if n := len(clock); n >= 2 {
		suffix := clock[n-2:]
		pm = strings.EqualFold(suffix, "PM")
		am = strings.EqualFold(suffix, "AM")
		if pm || am {
			clock = clock[:n-2]
		}
	}
	h, mi, ok := strings.Cut(clock, ":")
	if !ok {
		return time.Time{}, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(mi)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return time.Time{}, false
	}
	if pm || am {
		if hh < 1 || hh > 12 {
			return time.Time{}, false
		}
		hh %= 12
		if pm {
			hh += 12
		}
	}
	return time.Date(y, time.Month(mo), d, hh, mm, 0, 0, time.UTC), true
}

func isNum(s string) bool {
	s = strings.TrimSuffix(s, ",")
	return s != "" && len(s) <= 20 && digits(s)
}
