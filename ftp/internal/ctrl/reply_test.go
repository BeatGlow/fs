package ctrl

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestParseReply(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", MaxLineLength)
	tests := []struct {
		name      string
		in        string
		maxLines  int
		wantCode  int
		wantLines []string
		wantErr   error
	}{
		{name: "single", in: "220 Ready\r\n", wantCode: 220, wantLines: []string{"Ready"}},
		{name: "bare LF", in: "200 OK\n", wantCode: 200, wantLines: []string{"OK"}},
		{name: "code only", in: "200\r\n", wantCode: 200, wantLines: []string{""}},
		{name: "code and space", in: "200 \r\n", wantCode: 200, wantLines: []string{""}},
		{
			name: "multi-line", in: "211-Features:\r\n UTF8\r\n211 End\r\n",
			wantCode: 211, wantLines: []string{"Features:", " UTF8", "End"},
		},
		{
			name: "inner lines with other codes", in: "220-a\r\n230 not the end\r\n220-still not\r\n220 end\r\n",
			wantCode: 220, wantLines: []string{"a", "230 not the end", "220-still not", "end"},
		},
		{name: "no code", in: "hello\r\n", wantErr: ErrMalformed},
		{name: "bad separator", in: "200xOK\r\n", wantErr: ErrMalformed},
		{name: "code out of range", in: "999 no\r\n", wantErr: ErrMalformed},
		{name: "too long", in: "200 " + long + "\r\n", wantErr: ErrMalformed},
		{name: "too many lines", in: "211-a\r\nb\r\nc\r\n211 d\r\n", maxLines: 3, wantErr: ErrMalformed},
		{name: "empty", in: "", wantErr: io.EOF},
		{name: "no line end", in: "200 OK", wantErr: io.ErrUnexpectedEOF},
		{name: "unterminated multi-line", in: "211-a\r\nb\r\n", wantErr: io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, err := ParseReply([]byte(tc.in), tc.maxLines)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("ParseReply(%q) error = %v, want %v", tc.in, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseReply(%q) error = %v", tc.in, err)
			}
			if r.Code != tc.wantCode || !slices.Equal(r.Lines, tc.wantLines) {
				t.Errorf("ParseReply(%q) = %d %q, want %d %q", tc.in, r.Code, r.Lines, tc.wantCode, tc.wantLines)
			}
		})
	}
}

func TestReplyHelpers(t *testing.T) {
	t.Parallel()
	r := Reply{Code: 550, Lines: []string{"a", "b"}}
	if got := r.Msg(); got != "a b" {
		t.Errorf("Msg() = %q, want %q", got, "a b")
	}
	if r.Class() != 5 || r.Positive() {
		t.Errorf("Class() = %d, Positive() = %v, want 5, false", r.Class(), r.Positive())
	}
	if got := r.String(); got != "550 a b" {
		t.Errorf("String() = %q", got)
	}
}

func TestParseFeatures(t *testing.T) {
	t.Parallel()
	r := Reply{Code: 211, Lines: []string{
		"Features:", " UTF8", " mlst type*;size*;modify;", " REST STREAM", " AUTH TLS", " AUTH SSL", "", " EPSV", "End",
	}}
	f := ParseFeatures(r)
	if !f.Has("UTF8") || !f.Has("MLST") || !f.Has("EPSV") || f.Has("SIZE") {
		t.Errorf("ParseFeatures() = %v", f)
	}
	if !f.RestStream() {
		t.Error("RestStream() = false, want true")
	}
	if !f.AuthTLS() {
		t.Error("AuthTLS() = false, want true")
	}
	if got, want := f.MLSTFacts(), []string{"type", "size", "modify"}; !slices.Equal(got, want) {
		t.Errorf("MLSTFacts() = %q, want %q", got, want)
	}
	if f := ParseFeatures(Reply{Code: 502, Lines: []string{"no"}}); f != nil {
		t.Errorf("ParseFeatures(502) = %v, want nil", f)
	}
	if f := ParseFeatures(Reply{Code: 211, Lines: []string{"x"}}); f == nil || len(f) != 0 {
		t.Errorf("ParseFeatures(one line) = %v, want empty", f)
	}
	var none Features
	if none.AuthTLS() || none.RestStream() || none.MLSTFacts() != nil {
		t.Error("nil Features reports features")
	}
}

func TestValidArg(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"a\rb", "a\nRETR x", "a\x00"} {
		if !errors.Is(ValidArg(s), ErrInvalidArg) {
			t.Errorf("ValidArg(%q) = nil, want ErrInvalidArg", s)
		}
	}
	if err := ValidArg("/music/a b.flac"); err != nil {
		t.Errorf("ValidArg(plain) = %v", err)
	}
}

func FuzzParseReply(f *testing.F) {
	for _, s := range []string{
		"220 Ready\r\n", "211-Features:\r\n UTF8\r\n211 End\r\n", "200\n", "abc", "211-\r\n", "999 x\r\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseReply(b, 16)
		if err != nil {
			return
		}
		if r.Code < 100 || r.Code > 599 || len(r.Lines) == 0 || len(r.Lines) > 16 {
			t.Fatalf("ParseReply(%q) = %+v", b, r)
		}
		for _, l := range r.Lines {
			if len(l) > MaxLineLength || strings.ContainsAny(l, "\n") {
				t.Fatalf("ParseReply(%q) line %q", b, l)
			}
		}
	})
}
