package ctrl

import (
	"strings"
	"testing"
	"time"
)

func TestParseFeaturesRepeatedNames(t *testing.T) {
	t.Parallel()
	lines := []string{"Features:"}
	// One shared string keeps the test's own memory small; the parser
	// sees 65,534 lines either way.
	line := " AUTH " + strings.Repeat("x", 4096)
	for range 65534 {
		lines = append(lines, line)
	}
	lines = append(lines, "End")

	// The quadratic merge took over 40s here; the capped one takes a few
	// hundred milliseconds at most, even for 386 on a busy CI runner. The
	// bound sits far from both, so it fails only on the regression.
	start := time.Now()
	f := ParseFeatures(Reply{Code: 211, Lines: lines})
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("ParseFeatures took %v for %d repeated lines, want under 5s", d, len(lines))
	}
	if n := len(f["AUTH"]); n == 0 || n > maxFeatureParams {
		t.Errorf("len(AUTH) = %d, want 1..%d", n, maxFeatureParams)
	}
}

func TestParseFeaturesMergesMechanisms(t *testing.T) {
	t.Parallel()
	f := ParseFeatures(Reply{Code: 211, Lines: []string{"Features:", " AUTH TLS", " auth SSL", "End"}})
	if got := f["AUTH"]; got != "TLS;SSL" {
		t.Errorf("AUTH = %q, want %q", got, "TLS;SSL")
	}
	if !f.AuthTLS() {
		t.Error("AuthTLS() = false after a merged AUTH")
	}
}

func FuzzParseFeatures(f *testing.F) {
	f.Add("211-Features:\r\n UTF8\r\n MLST type*;size*;\r\n REST STREAM\r\n AUTH TLS\r\n211 End\r\n")
	f.Add("211-Features:\r\n AUTH TLS\r\n AUTH SSL\r\n AUTH TLS-C\r\n211 End\r\n")
	f.Add("211-Features:\r\n\r\n \r\n  \r\n211 End\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		r, err := ParseReply([]byte(in), 1024)
		if err != nil {
			return
		}
		ft := ParseFeatures(r)
		if len(ft) > maxFeatures {
			t.Fatalf("%d features, limit %d", len(ft), maxFeatures)
		}
		for name, p := range ft {
			if len(p) > maxFeatureParams {
				t.Fatalf("%s has %d bytes of parameters, limit %d", name, len(p), maxFeatureParams)
			}
		}
		_ = ft.AuthTLS()
		_ = ft.RestStream()
		_ = ft.MLSTFacts()
	})
}
