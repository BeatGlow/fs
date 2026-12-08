package httpx

import "testing"

// RFC 7616 §3.9.1: Mufasa requests /dir/index.html.
func TestDigestRFC7616Vectors(t *testing.T) {
	t.Parallel()
	const (
		nonce   = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
		opaque  = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"
		cnonce  = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
		wantMD5 = "8ca523f5e9506fed4657c9700eebdbec"
		wantSHA = "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
	)
	tests := []struct {
		alg, want string
	}{
		{"MD5", wantMD5},
		{"SHA-256", wantSHA},
	}
	for _, tc := range tests {
		t.Run(tc.alg, func(t *testing.T) {
			t.Parallel()
			ch := challenge{scheme: "digest", params: map[string]string{
				"realm": "http-auth@example.org", "qop": "auth, auth-int", "algorithm": tc.alg,
				"nonce": nonce, "opaque": opaque,
			}}
			d, ok := digestFromChallenge(ch)
			if !ok {
				t.Fatal("challenge not usable")
			}
			got := digestResponse(d, "Mufasa", "Circle of Life", "GET", "/dir/index.html", cnonce, 1)
			if got != tc.want {
				t.Errorf("response = %s, want %s", got, tc.want)
			}
			hdr := digestHeader(d, "Mufasa", "Circle of Life", "GET", "/dir/index.html", cnonce, 1)
			for _, part := range []string{
				`username="Mufasa"`, `uri="/dir/index.html"`, "algorithm=" + tc.alg, "nc=00000001",
				`qop=auth`, `response="` + tc.want + `"`, `opaque="` + opaque + `"`,
			} {
				if !contains(hdr, part) {
					t.Errorf("header %q lacks %q", hdr, part)
				}
			}
		})
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestDigestFromChallenge(t *testing.T) {
	t.Parallel()
	mk := func(kv ...string) challenge {
		c := challenge{scheme: "digest", params: map[string]string{}}
		for i := 0; i+1 < len(kv); i += 2 {
			c.params[kv[i]] = kv[i+1]
		}
		return c
	}
	tests := []struct {
		name string
		c    challenge
		ok   bool
		alg  string
		qop  bool
	}{
		{"default md5 with qop", mk("nonce", "n", "qop", "auth"), true, "MD5", true},
		{"rfc2069 no qop", mk("nonce", "n"), true, "MD5", false},
		{"sha256-sess", mk("nonce", "n", "qop", "auth", "algorithm", "sha-256-sess"), true, "SHA-256-sess", true},
		{"sha512-256", mk("nonce", "n", "qop", "auth", "algorithm", "SHA-512-256"), true, "SHA-512-256", true},
		{"auth-int only", mk("nonce", "n", "qop", "auth-int"), false, "", false},
		{"unknown algorithm", mk("nonce", "n", "qop", "auth", "algorithm", "SHA-3"), false, "", false},
		{"sess without qop", mk("nonce", "n", "algorithm", "MD5-sess"), false, "", false},
		{"no nonce", mk("qop", "auth"), false, "", false},
		{"stale", mk("nonce", "n", "qop", "auth", "stale", "TRUE"), true, "MD5", true},
	}
	for _, tc := range tests {
		d, ok := digestFromChallenge(tc.c)
		if ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v", tc.name, ok, tc.ok)
			continue
		}
		if ok && (d.alg.name != tc.alg || d.qop != tc.qop) {
			t.Errorf("%s: alg=%s qop=%v, want %s %v", tc.name, d.alg.name, d.qop, tc.alg, tc.qop)
		}
	}
}

func TestDigestAlgorithms(t *testing.T) {
	t.Parallel()
	// Every algorithm yields a distinct, stable response; the -sess forms
	// depend on the cnonce.
	seen := map[string]string{}
	for _, a := range digestAlgs {
		d := digestChallenge{realm: "r", nonce: "n", alg: a, qop: true}
		r1 := digestResponse(d, "u", "p", "GET", "/", "c1", 1)
		r2 := digestResponse(d, "u", "p", "GET", "/", "c1", 1)
		if r1 != r2 {
			t.Errorf("%s: not deterministic", a.name)
		}
		if prev, dup := seen[r1]; dup {
			t.Errorf("%s collides with %s", a.name, prev)
		}
		seen[r1] = a.name
	}
	legacy := digestHeader(digestChallenge{realm: `a"b`, nonce: "n", alg: digestAlgs[len(digestAlgs)-1]}, "u", "p", "GET", "/", "", 0)
	if contains(legacy, "cnonce") || contains(legacy, "qop") || !contains(legacy, `realm="a\"b"`) {
		t.Errorf("legacy header = %s", legacy)
	}
}

func TestNewCnonce(t *testing.T) {
	t.Parallel()
	a, err := newCnonce()
	if err != nil || len(a) != 32 {
		t.Fatalf("newCnonce = %q, %v", a, err)
	}
	if b, _ := newCnonce(); a == b {
		t.Error("cnonce repeated")
	}
}
