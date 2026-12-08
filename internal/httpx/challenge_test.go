package httpx

import (
	"reflect"
	"testing"
)

func TestParseChallenges(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   []string
		want []challenge
	}{
		{"basic", []string{`Basic realm="x"`}, []challenge{{"basic", "", map[string]string{"realm": "x"}}}},
		{"case", []string{`BASIC REALM="x"`}, []challenge{{"basic", "", map[string]string{"realm": "x"}}}},
		{"two in one header", []string{`Digest realm="a", nonce="n", Basic realm="b"`}, []challenge{
			{"digest", "", map[string]string{"realm": "a", "nonce": "n"}},
			{"basic", "", map[string]string{"realm": "b"}},
		}},
		{"two headers", []string{`Basic realm="a"`, `Bearer realm="b"`}, []challenge{
			{"basic", "", map[string]string{"realm": "a"}},
			{"bearer", "", map[string]string{"realm": "b"}},
		}},
		{"comma in quotes", []string{`Digest qop="auth, auth-int", realm="a,b"`}, []challenge{
			{"digest", "", map[string]string{"qop": "auth, auth-int", "realm": "a,b"}},
		}},
		{"escapes", []string{`Basic realm="a\"b\\c"`}, []challenge{{"basic", "", map[string]string{"realm": `a"b\c`}}}},
		{"unquoted value", []string{`Digest algorithm=SHA-256, stale=true`}, []challenge{
			{"digest", "", map[string]string{"algorithm": "SHA-256", "stale": "true"}},
		}},
		{"bare scheme then scheme", []string{`Negotiate, Basic realm="x"`}, []challenge{
			{"negotiate", "", map[string]string{}},
			{"basic", "", map[string]string{"realm": "x"}},
		}},
		{"token68", []string{`Negotiate YIIabc==, Basic realm="x"`}, []challenge{
			{"negotiate", "YIIabc==", map[string]string{}},
			{"basic", "", map[string]string{"realm": "x"}},
		}},
		{"space around equals", []string{`Basic realm = "x"`}, []challenge{{"basic", "", map[string]string{"realm": "x"}}}},
		{"first param wins", []string{`Basic realm="a", realm="b"`}, []challenge{{"basic", "", map[string]string{"realm": "a"}}}},
		{"unterminated quote", []string{`Basic realm="abc`}, []challenge{{"basic", "", map[string]string{"realm": "abc"}}}},
		{"empty", []string{""}, nil},
		{"junk", []string{`@@@ ,,, ""`}, nil},
		{"param without scheme", []string{`realm="x"`}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := parseChallenges(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

func TestParseChallengesLimits(t *testing.T) {
	t.Parallel()
	var s string
	for i := 0; i < 100; i++ {
		s += "X, "
	}
	if got := len(parseChallenges([]string{s})); got != maxChallenges {
		t.Errorf("challenges = %d, want %d", got, maxChallenges)
	}
	s = "Basic "
	for i := 0; i < 100; i++ {
		s += "k" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "=v,"
	}
	if got := len(parseChallenges([]string{s})[0].params); got != maxParams {
		t.Errorf("params = %d, want %d", got, maxParams)
	}
}

func FuzzParseChallenges(f *testing.F) {
	for _, s := range []string{
		`Basic realm="x"`, `Digest realm="a", nonce="n", Basic realm="b"`, `Negotiate abc==`,
		`a=b`, `"`, `\`, `X ==`, `X =,`, `Basic realm="a\`, ``,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := parseChallenges([]string{s, s})
		if len(got) > maxChallenges {
			t.Fatalf("too many challenges: %d", len(got))
		}
		for _, c := range got {
			if c.scheme == "" || len(c.params) > maxParams {
				t.Fatalf("bad challenge %#v", c)
			}
		}
	})
}
