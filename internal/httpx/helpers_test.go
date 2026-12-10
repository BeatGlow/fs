package httpx

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/BeatGlow/fs"
)

func TestParseHTTPDate(t *testing.T) {
	t.Parallel()
	want := time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC)
	tests := []struct {
		name, in string
		ok       bool
	}{
		{"imf", "Sun, 06 Nov 1994 08:49:37 GMT", true},
		{"rfc850", "Sunday, 06-Nov-94 08:49:37 GMT", true},
		{"asctime", "Sun Nov  6 08:49:37 1994", true},
		{"spaces", "  Sun, 06 Nov 1994 08:49:37 GMT ", true},
		{"garbage", "yesterday", false},
		{"empty", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseHTTPDate(tc.in)
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
			if tc.ok && !got.Equal(want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

func TestParseETag(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		tag  string
		weak bool
		ok   bool
	}{
		{`"abc"`, `"abc"`, false, true},
		{`W/"abc"`, `"abc"`, true, true},
		{` "ab" `, `"ab"`, false, true},
		{`"a b"`, "", false, false},
		{`""`, `""`, false, true},
		{`abc`, "", false, false},
		{`"abc`, "", false, false},
		{`"a"b"`, "", false, false},
		{`W/abc`, "", false, false},
		{"", "", false, false},
		{`"`, "", false, false},
		{"\"a\x01\"", "", false, false},
	}
	for _, tc := range tests {
		tag, weak, ok := ParseETag(tc.in)
		if tag != tc.tag || weak != tc.weak || ok != tc.ok {
			t.Errorf("ParseETag(%q) = %q, %v, %v; want %q, %v, %v", tc.in, tag, weak, ok, tc.tag, tc.weak, tc.ok)
		}
	}
}

func TestParseContentRange(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in                string
		first, last, size int64
		ok                bool
	}{
		{"bytes 0-9/100", 0, 9, 100, true},
		{"BYTES 5-5/6", 5, 5, 6, true},
		{"bytes 0-9/*", 0, 9, -1, true},
		{"bytes */100", -1, -1, 100, true},
		{"bytes 9-0/100", 0, 0, 0, false},
		{"bytes 0-100/100", 0, 0, 0, false},
		{"bytes */*", 0, 0, 0, false},
		{"items 0-9/100", 0, 0, 0, false},
		{"bytes 0-9", 0, 0, 0, false},
		{"bytes -1-9/100", 0, 0, 0, false},
		{"bytes +1-9/100", 0, 0, 0, false},
		{"bytes 0-9/99999999999999999999", 0, 0, 0, false},
		{"bytes a-b/c", 0, 0, 0, false},
		{"bytes 0-9/", 0, 0, 0, false},
		{"", 0, 0, 0, false},
		{"bytes", 0, 0, 0, false},
	}
	for _, tc := range tests {
		f, l, s, err := ParseContentRange(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("ParseContentRange(%q) err = %v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && (f != tc.first || l != tc.last || s != tc.size) {
			t.Errorf("ParseContentRange(%q) = %d,%d,%d; want %d,%d,%d", tc.in, f, l, s, tc.first, tc.last, tc.size)
		}
	}
}

func FuzzParseContentRange(f *testing.F) {
	for _, s := range []string{"bytes 0-9/100", "bytes */5", "bytes 1-2/*", "", "bytes", "x y/z", "bytes 9223372036854775807-9223372036854775807/*"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		first, last, size, err := ParseContentRange(s)
		if err != nil {
			return
		}
		if size < -1 || (first >= 0 && (last < first || (size >= 0 && last >= size))) || (first < 0 && (first != -1 || last != -1 || size < 0)) {
			t.Fatalf("ParseContentRange(%q) = %d,%d,%d: inconsistent", s, first, last, size)
		}
	})
}

func TestLimitBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		src   string
		limit int64
		err   error
	}{
		{"under", "hello", 10, nil},
		{"exact", "hello", 5, nil},
		{"over", "hello!", 5, ErrTooLarge},
		{"zero empty", "", 0, nil},
		{"zero non-empty", "x", 0, ErrTooLarge},
		{"negative", "x", -3, ErrTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := io.ReadAll(LimitBody(strings.NewReader(tc.src), tc.limit))
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if tc.err == nil && string(got) != tc.src {
				t.Errorf("got %q, want %q", got, tc.src)
			}
			if tc.err != nil && int64(len(got)) > max(tc.limit, 0) {
				t.Errorf("read %d bytes past the limit %d", len(got), tc.limit)
			}
		})
	}
}

func TestLimitBodySticky(t *testing.T) {
	t.Parallel()
	r := LimitBody(strings.NewReader("abcdef"), 3)
	if _, err := io.ReadAll(r); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("first err = %v", err)
	}
	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("second err = %v, want ErrTooLarge", err)
	}
	if n, err := LimitBody(strings.NewReader("a"), 1).Read(nil); n != 0 || err != nil {
		t.Errorf("empty read = %d, %v", n, err)
	}
	// A source that returns an error before the limit passes it through.
	boom := errors.New("boom")
	if _, err := io.ReadAll(LimitBody(iotest.ErrReader(boom), 0)); !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
	if _, err := io.ReadAll(LimitBody(iotest.DataErrReader(strings.NewReader("ab")), 10)); err != nil {
		t.Errorf("DataErrReader: %v", err)
	}
	// A reader that returns (0, nil) before data must not spin forever.
	if _, err := io.ReadAll(LimitBody(iotest.OneByteReader(strings.NewReader("abc")), 3)); err != nil {
		t.Errorf("OneByteReader: %v", err)
	}
}

func TestStatusError(t *testing.T) {
	t.Parallel()
	req, _ := http.NewRequest("GET", "https://user:secret@example.com/x", nil)
	tests := []struct {
		status int
		is     error
		isNot  error
	}{
		{404, fs.ErrNotExist, fs.ErrPermission},
		{410, fs.ErrNotExist, fs.ErrPermission},
		{401, fs.ErrPermission, fs.ErrNotExist},
		{403, fs.ErrPermission, fs.ErrNotExist},
		{500, nil, fs.ErrNotExist},
	}
	for _, tc := range tests {
		err := StatusError(&http.Response{StatusCode: tc.status, Request: req})
		var he *Error
		if !errors.As(err, &he) || he.Status != tc.status || he.Method != "GET" {
			t.Fatalf("StatusError = %#v", err)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("password leaked: %v", err)
		}
		if tc.is != nil && !errors.Is(err, tc.is) {
			t.Errorf("%d: want Is %v", tc.status, tc.is)
		}
		if errors.Is(err, tc.isNot) {
			t.Errorf("%d: unexpected Is %v", tc.status, tc.isNot)
		}
	}
	if err := StatusError(&http.Response{StatusCode: 502}); err == nil {
		t.Error("nil request: no error")
	}
}

func TestParseHTTPDateMatchesNetHTTP(t *testing.T) {
	t.Parallel()
	cases := []string{
		"Wed, 03 Jan 2024 10:01:00 GMT", "Sun, 29 Feb 2004 23:59:59 GMT", "Wed, 29 Feb 2023 00:00:00 GMT",
		"Wed, 31 Apr 2024 10:01:00 GMT", "Wed, 00 Jan 2024 10:01:00 GMT", "Wed, 03 Jan 2024 24:01:00 GMT",
		"Wed, 03 Jan 2024 10:60:00 GMT", "Wed, 03 Jan 2024 10:01:60 GMT", "wed, 03 jan 2024 10:01:00 gmt",
		"Foo, 03 Jan 2024 10:01:00 GMT", "Wed, 03 Foo 2024 10:01:00 GMT", "Wed, 03 Jan 2024 10:01:00 UTC",
		"Wed, 3 Jan 2024 10:01:00 GMT", "Wed, 03 Jan 0000 00:00:00 GMT", "Wed, 03 Jan 9999 23:59:59 GMT",
		"Wednesday, 03-Jan-24 10:01:00 GMT", "Wed Jan  3 10:01:00 2024", " Wed, 03 Jan 2024 10:01:00 GMT ",
		"Mon, 03 Jan 2024 10:01:00 GMT", "", "garbage", "Wed, 03 Jan 2024 10:01:00 GMT\x00",
		"Wed, 0a Jan 2024 10:01:00 GMT", "Wed, 03 Jan 20x4 10:01:00 GMT",
	}
	for _, s := range cases {
		got, gerr := ParseHTTPDate(s)
		want, werr := http.ParseTime(strings.TrimSpace(s))
		if (gerr == nil) != (werr == nil) || (gerr == nil && !got.Equal(want.UTC())) {
			t.Errorf("%q: got (%v, %v), net/http says (%v, %v)", s, got, gerr, want, werr)
		}
	}
}
