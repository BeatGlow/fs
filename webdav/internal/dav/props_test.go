package dav

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestParseDateFastPathMatchesLayouts checks that the hand-written IMF-fixdate
// parser accepts and rejects exactly what the layout parser does.
func TestParseDateFastPathMatchesLayouts(t *testing.T) {
	t.Parallel()
	var inputs []string
	for ts := time.Date(1969, 12, 31, 23, 59, 59, 0, time.UTC); ts.Year() < 2041; ts = ts.Add(31*time.Hour + 17*time.Minute + 13*time.Second) {
		inputs = append(inputs, ts.Format(http.TimeFormat))
	}
	inputs = append(inputs,
		"Mon, 30 Feb 2026 08:00:00 GMT", // no such day
		"Mon, 29 Feb 2027 08:00:00 GMT", // not a leap year
		"Mon, 29 Feb 2028 08:00:00 GMT",
		"Mon, 00 Nov 2026 08:00:00 GMT",
		"Mon, 32 Nov 2026 08:00:00 GMT",
		"Mon, 02 Nov 2026 24:00:00 GMT",
		"Mon, 02 Nov 2026 08:60:00 GMT",
		"Mon, 02 Nov 2026 08:00:60 GMT",
		"Mon, 02 nov 2026 08:00:00 GMT", // case
		"Mon, 02 NOV 2026 08:00:00 GMT",
		"Xxx, 02 Nov 2026 08:00:00 GMT",
		"mon, 02 Nov 2026 08:00:00 GMT",
		"Mon, 2 Nov 2026 08:00:00 GMT",
		"Mon, 02 Nov 26 08:00:00 GMT",
		"Mon, 02 Nov 2026 08:00:00 UTC",
		"Mon, 02 Nov 2026 08:00:00 gmt",
		"Mon, 02 Nov 2026 08:00:00 +0000",
		"Mon, 02 Nov 2026 08:00:0x GMT",
		"Mon, 02 Nov 2026 08:00:00GMT ",
		"Mon, +2 Nov 2026 08:00:00 GMT",
		"Mon, 02 Nov -026 08:00:00 GMT",
		"Mon,  02 Nov 2026 08:00:00 GMT",
		"Mon; 02 Nov 2026 08:00:00 GMT",
		"Mon, 02 Nov 2026 08:00:00 GMT\x00",
		"Mon, 02 Nov 0000 08:00:00 GMT",
		"Mon, 02 Nov 9999 08:00:00 GMT",
		"2026-11-02T08:00:00Z",
		"2026-11-02T08:00:00+01:00",
		"2026-11-02 08:00:00",
		"1234",
		"",
	)
	for _, in := range inputs {
		got, gotErr := ParseDate(in)
		want, wantErr := parseDateLayouts(strings.TrimSpace(in))
		if (gotErr == nil) != (wantErr == nil) || !got.Equal(want) || got.Location() != want.Location() {
			t.Fatalf("ParseDate(%q) = %v, %v; layouts give %v, %v", in, got, gotErr, want, wantErr)
		}
	}
}

// TestParseDateDigitsFirstSkipsDayNameLayouts checks the shortcut for inputs
// that start with a digit against the full layout list.
func TestParseDateDigitsFirstSkipsDayNameLayouts(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"2026-11-02T08:00:00Z", "1994-11-06T09:49:37+01:00", "06 Nov 1994 08:49:37 GMT", "0", "9Mon", "2026-13-02T08:00:00Z"} {
		got, gotErr := ParseDate(in)
		var want time.Time
		wantErr := ErrBadValue
		for _, layout := range dateLayouts {
			if tm, err := time.Parse(layout, in); err == nil {
				want, wantErr = tm.UTC(), nil
				break
			}
		}
		if (gotErr == nil) != (wantErr == nil) || !got.Equal(want) {
			t.Errorf("ParseDate(%q) = %v, %v; all layouts give %v, %v", in, got, gotErr, want, wantErr)
		}
	}
}

// statusViaFields is the previous implementation of ParseStatus.
func statusViaFields(s string) (int, bool) {
	f := strings.Fields(s)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") || len(f[1]) != 3 {
		return 0, false
	}
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 100 || code > 599 {
		return 0, false
	}
	return code, true
}

func TestParseStatusMatchesFields(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"HTTP/1.1 200 OK", "HTTP/1.1\t404\tNot Found", "  HTTP/1.1   200  ", "\nHTTP/1.1 200\r\n", "HTTP/1.1 200",
		"HTTP/1.1 200 OK", "HTTP/1.1\u0085200 OK", "HTTP/1.1 200 OK", "HTTP/1.1 　200", "HTTP/1.1\xff200 OK",
		"HTTP/2 204", "HTTP/ 200", "HTTP/1.1", "HTTP/1.1 ", "HTTP/1.1 2000", "HTTP/1.1 +20", "HTTP/1.1 0x1", "HTTP/1.1 099",
		"HTTP/1.1 600", "HTTP/1.1 100", "HTTP/1.1 599", "http/1.1 200", "200 OK", "OK", " ", "",
	} {
		got, err := ParseStatus(in)
		want, ok := statusViaFields(in)
		if got != want || (err == nil) != ok {
			t.Errorf("ParseStatus(%q) = %d, %v; Fields version gives %d, ok=%t", in, got, err, want, ok)
		}
	}
}
