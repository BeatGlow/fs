// Package list parses FTP directory listings: the machine-readable MLSD and
// MLST facts of RFC 3659, and, as a best effort, the LIST output of Unix and
// DOS/IIS servers, which no standard defines. All input is untrusted: the
// parsers never panic, bound what they keep, and skip lines they do not
// understand.
package list

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Type is the kind of a listed entry.
type Type int

// Entry types.
const (
	// TypeUnknown is an entry whose type the listing did not say.
	TypeUnknown Type = iota
	// TypeFile is a regular file.
	TypeFile
	// TypeDir is a directory.
	TypeDir
	// TypeLink is a symbolic link.
	TypeLink
	// TypeOther is a device, pipe or anything else.
	TypeOther
	// TypeCurrent is the listed directory itself (MLSD cdir).
	TypeCurrent
	// TypeParent is the parent directory (MLSD pdir).
	TypeParent
)

// Entry is one listed name with what the listing said about it.
type Entry struct {
	// Name is the entry's name as sent, without any directory part.
	Name string

	// Type is the entry's type.
	Type Type

	// Size is the size in bytes when HasSize is set.
	Size    int64
	HasSize bool

	// SizeExact says the size came from a SIZE reply, which is exact for
	// the transfer (RFC 3659 §4). The size fact of MLSD and MLST may be
	// approximate (§7.5.7), and the size of a LIST line is whatever the
	// server printed.
	SizeExact bool

	// ModTime is the modification time when it is not the zero time. It is
	// UTC for MLSD; for LIST it is read as UTC with an unknown real zone,
	// and Approx is set.
	ModTime time.Time

	// ModRaw is the time as the server sent it.
	ModRaw string

	// Approx says ModTime comes from a LIST line: zone unknown, and the
	// year guessed when the line gave none.
	Approx bool

	// Unique is the MLSD unique fact, or "".
	Unique string

	// Perm is the MLSD perm fact, or "".
	Perm string

	// Mode holds Unix permission bits when HasMode is set: the UNIX.mode
	// fact, or the permission string of a Unix LIST line.
	Mode    uint32
	HasMode bool

	// Target is the link target of a symbolic link, when the listing gave
	// it.
	Target string

	// Owner and Group are as listed (UNIX.owner, UNIX.uid and so on, or
	// the LIST columns).
	Owner string
	Group string

	// HasFacts says the entry came from MLSD or MLST, so RawFacts and
	// FactMap are meaningful. It is false for LIST.
	HasFacts bool

	// RawFacts is the fact list as sent, "type=file;size=1;" without the
	// name. It shares memory with Name; FactMap parses it on demand, so a
	// large listing does not hold a map per entry.
	RawFacts string
}

// FactMap parses RawFacts into a new map: every fact, names in lower case,
// later duplicates replacing earlier ones. It returns nil unless HasFacts
// is set. The caller owns the map.
func (e Entry) FactMap() map[string]string {
	if !e.HasFacts {
		return nil
	}
	m := make(map[string]string, strings.Count(e.RawFacts, ";"))
	for f := range strings.SplitSeq(e.RawFacts, ";") {
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" {
			continue
		}
		m[factName(k)] = v
	}
	return m
}

// Limits on one MLSD line.
const (
	maxFacts     = 64
	maxFactBytes = 1024
)

// ErrSyntax matches lines that can't be parsed.
var ErrSyntax = errors.New("ftp: listing line not understood")

// ParseMLSDLine parses one line of MLSD data or of an MLST reply (RFC 3659
// §7.2): "fact=value;fact=value; name". The facts end at the first space;
// the name is everything after it, spaces included, so a line without
// facts starts with the space.
func ParseMLSDLine(line string) (Entry, error) {
	line = strings.TrimSuffix(line, "\r")
	facts, name, ok := strings.Cut(line, " ")
	if !ok || name == "" {
		return Entry{}, fmt.Errorf("%w: no name", ErrSyntax)
	}
	if len(facts) > maxFactBytes {
		return Entry{}, fmt.Errorf("%w: facts too long", ErrSyntax)
	}
	e := Entry{Name: name, HasFacts: true, RawFacts: facts}
	n := 0
	for f := range strings.SplitSeq(facts, ";") {
		if f == "" {
			continue
		}
		if n++; n > maxFacts {
			return Entry{}, fmt.Errorf("%w: too many facts", ErrSyntax)
		}
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" {
			return Entry{}, fmt.Errorf("%w: fact without '='", ErrSyntax)
		}
		k = factName(k)
		if err := e.apply(k, v); err != nil {
			return Entry{}, err
		}
	}
	return e, nil
}

// knownFacts are the fact names the parser reads, plus the common
// standard ones, in lower case.
var knownFacts = [...]string{
	"type", "size", "modify", "create", "unique", "perm", "charset",
	"media-type", "lang", "unix.mode", "unix.owner", "unix.group",
	"unix.uid", "unix.gid",
}

// factName returns the lower-case form of the fact name k. A name that
// matches a known one in ASCII case-insensitively returns the shared
// constant, which avoids the allocation strings.ToLower makes for a name
// such as "UNIX.mode".
func factName(k string) string {
	for _, name := range knownFacts {
		if asciiEqualFold(k, name) {
			return name
		}
	}
	return strings.ToLower(k)
}

// asciiEqualFold reports whether s equals the lower-case ASCII string
// lower, ignoring the case of ASCII letters only.
func asciiEqualFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// apply stores one fact in e.
func (e *Entry) apply(k, v string) error {
	switch k {
	case "type":
		e.Type, e.Target = mlsdType(v)
	case "size":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("%w: size %q", ErrSyntax, clip(v))
		}
		e.Size, e.HasSize = n, true
	case "modify":
		t, err := ParseTime(v)
		if err != nil {
			return err
		}
		e.ModTime, e.ModRaw = t, v
	case "unique":
		e.Unique = v
	case "perm":
		e.Perm = v
	case "unix.mode":
		n, err := strconv.ParseUint(v, 8, 32)
		if err != nil {
			return fmt.Errorf("%w: UNIX.mode %q", ErrSyntax, clip(v))
		}
		e.Mode, e.HasMode = uint32(n)&0o7777, true
	case "unix.owner", "unix.uid":
		if e.Owner == "" || k == "unix.owner" {
			e.Owner = v
		}
	case "unix.group", "unix.gid":
		if e.Group == "" || k == "unix.group" {
			e.Group = v
		}
	}
	return nil
}

// mlsdType maps the type fact (RFC 3659 §7.5.1) and the OS.unix
// extensions that servers use for links.
func mlsdType(v string) (Type, string) {
	switch lv := strings.ToLower(v); {
	case lv == "file":
		return TypeFile, ""
	case lv == "dir":
		return TypeDir, ""
	case lv == "cdir":
		return TypeCurrent, ""
	case lv == "pdir":
		return TypeParent, ""
	case lv == "os.unix=symlink":
		return TypeLink, ""
	case strings.HasPrefix(lv, "os.unix=slink:"):
		return TypeLink, v[len("os.unix=slink:"):]
	}
	return TypeOther, ""
}

// ParseTime parses the time-val of RFC 3659 §2.3: YYYYMMDDHHMMSS with an
// optional fraction, in UTC.
func ParseTime(v string) (time.Time, error) {
	main, frac, _ := strings.Cut(v, ".")
	if len(main) != 14 || len(frac) > 9 || !digits(main) || !digits(frac) {
		return time.Time{}, fmt.Errorf("%w: time %q", ErrSyntax, clip(v))
	}
	// main is 14 digits; time.Parse would do the same checks, slower.
	num := func(i, n int) int {
		x := 0
		for j := i; j < i+n; j++ {
			x = x*10 + int(main[j]-'0')
		}
		return x
	}
	year, mon, day := num(0, 4), time.Month(num(4, 2)), num(6, 2)
	hour, minute, sec := num(8, 2), num(10, 2), num(12, 2)
	if mon < time.January || mon > time.December || day < 1 || day > daysIn(mon, year) ||
		hour > 23 || minute > 59 || sec > 59 {
		return time.Time{}, fmt.Errorf("%w: time %q", ErrSyntax, clip(v))
	}
	t := time.Date(year, mon, day, hour, minute, sec, 0, time.UTC)
	if frac != "" {
		ns, _ := strconv.Atoi(frac + strings.Repeat("0", 9-len(frac)))
		t = t.Add(time.Duration(ns))
	}
	return t, nil
}

// daysIn returns the number of days in month m of the given year.
func daysIn(m time.Month, year int) int {
	switch m {
	case time.February:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case time.April, time.June, time.September, time.November:
		return 30
	}
	return 31
}

// ParseMLSD parses MLSD data. Lines that can't be parsed, and lines longer
// than 8 KiB, are skipped and counted. cdir and pdir entries are dropped. At most max entries are
// returned; more is an error.
func ParseMLSD(data []byte, maxEntries int) (ents []Entry, skipped int, err error) {
	for line, long := range scan(data) {
		if long {
			skipped++
			continue
		}
		e, err := ParseMLSDLine(line)
		if err != nil {
			skipped++
			continue
		}
		if e.Type == TypeCurrent || e.Type == TypeParent {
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

// ParseMLST parses the lines of a 250 reply to MLST (RFC 3659 §7.2): the
// first and last lines are free text, and the one in between, which starts
// with a space, describes the object.
func ParseMLST(lines []string) (Entry, error) {
	for _, l := range lines {
		if strings.HasPrefix(l, " ") {
			return ParseMLSDLine(l[1:])
		}
	}
	return Entry{}, fmt.Errorf("%w: MLST reply without facts", ErrSyntax)
}

// ErrTooMany matches a listing with more entries than allowed.
var ErrTooMany = errors.New("ftp: too many directory entries")

func digits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func clip(s string) string {
	const n = 32
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
