package index

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// refTimeAt is the reference reader that parseTimeAt must agree with.
func refTimeAt(words []string, loc *time.Location) (time.Time, int, bool) {
	for _, l := range []struct {
		layout string
		words  int
	}{
		{"02-Jan-2006 15:04", 2},
		{"2006-01-02 15:04", 2},
		{"2006-Jan-02 15:04:05", 2},
		{"2006-01-02 15:04:05", 2},
		{"2006-01-02T15:04:05Z", 1},
		{"2006-01-02T15:04:05Z07:00", 1},
	} {
		if l.words > len(words) {
			continue
		}
		if tm, err := time.ParseInLocation(l.layout, strings.Join(words[:l.words], " "), loc); err == nil {
			return tm.UTC(), l.words, true
		}
	}
	return time.Time{}, 0, false
}

func TestParseTimeAtMatchesTimeParse(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("x", 3600)
	dates := []string{
		"02-Jan-2006", "2-Jan-2006", "31-Feb-2024", "29-Feb-2024", "29-Feb-2023", "00-Jan-2024", "15-jan-2024", "15-JAN-2024",
		"15-Foo-2024", "2024-01-02", "2024-1-02", "2024-13-02", "2024-02-30", "2024-Jan-02", "2024-jan-02", "2024-Xyz-02",
		"0000-01-01", "2024-01-0a", "2024-01-02T10:00:00Z", "2024-01-02T10:00:00+02:00", "2024-01-02T10:00:00.5Z",
		"2024-01-02T25:00:00Z", "2024/01/02", "02-Jan-24", "-",
	}
	clocks := []string{
		"15:04", "5:04", "05:04", "24:00", "23:59", "23:60", "15:04:05", "15:04:60", "15:04:05.123", "15:04:05,5",
		"15:04:5", "15:4", "1504", "15:04:", "", "ab:cd", "15:04:05Z", "9:05:07",
	}
	var cases [][]string
	for _, d := range dates {
		cases = append(cases, []string{d})
		for _, c := range clocks {
			cases = append(cases, []string{d, c}, []string{"junk", d, c})
		}
	}
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test input
	const alphabet = "0123456789-:TZJanFebMr.+ "
	for range 20000 {
		n := 1 + r.IntN(3)
		ws := make([]string, n)
		for i := range ws {
			var b strings.Builder
			for range 1 + r.IntN(12) {
				b.WriteByte(alphabet[r.IntN(len(alphabet))])
			}
			ws[i] = strings.TrimSpace(b.String())
			if ws[i] == "" {
				ws[i] = "x"
			}
		}
		cases = append(cases, ws)
	}
	for _, ws := range cases {
		wb := make([][]byte, len(ws))
		for i, w := range ws {
			wb[i] = []byte(w)
		}
		gt, gn, gok := parseTimeAt(wb, loc)
		wt, wn, wok := refTimeAt(ws, loc)
		if gok != wok || gn != wn || !gt.Equal(wt) {
			t.Fatalf("%q: got (%v, %d, %v), want (%v, %d, %v)", ws, gt, gn, gok, wt, wn, wok)
		}
	}
}

func TestSplitWordsMatchesFields(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"", "  ", "a", " a b ", "a b", "-  ", "x\u0085y z", "\xffa b", "a\tb\nc\vd"} {
		got := splitWords(nil, []byte(s))
		want := strings.Fields(s)
		if len(got) != len(want) {
			t.Fatalf("%q: got %q, want %q", s, got, want)
		}
		for i := range got {
			if string(got[i]) != want[i] {
				t.Fatalf("%q: got %q, want %q", s, got, want)
			}
		}
	}
}

func TestParseJSONStringEdgeCases(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, name string }{
		{`[{"name":"abc","type":"file"}]`, "abc"},
		{`[{"name":"x","type":"file"}]`, "x"},
		{"[{\"name\":\"a\xffb\"}]", "a�b"},
		{`[{"name":"q\"uote"}]`, `q"uote`},
		{`[{"name":"d","type":"DIR"}]`, "d"},
	} {
		es, err := ParseJSON(strings.NewReader(tc.in), Limits{})
		if err != nil || len(es) != 1 || es[0].Name != tc.name {
			t.Errorf("%q: got %+v, %v; want name %q", tc.in, es, err, tc.name)
		}
	}
}
