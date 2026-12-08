package httpx

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func BenchmarkParseChallenges(b *testing.B) {
	cases := map[string][]string{
		"basic":  {`Basic realm="files", charset="UTF-8"`},
		"digest": {`Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41", algorithm=SHA-256`},
		"multi":  {`Bearer realm="x", error="invalid_token"`, `Digest realm="r", nonce="n", qop="auth", algorithm=MD5, stale=false`, `Basic realm="b"`},
	}
	for name, v := range cases {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				parseChallenges(v)
			}
		})
	}
}

func BenchmarkDigestResponse(b *testing.B) {
	for _, alg := range []string{"MD5", "SHA-256", "SHA-512-256-sess"} {
		chs := parseChallenges([]string{`Digest realm="r", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", qop="auth", algorithm=` + alg})
		d, ok := digestFromChallenge(chs[0])
		if !ok {
			b.Fatal(alg)
		}
		b.Run(alg, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				digestResponse(d, "user", "secret", "GET", "/dir/file.bin", "0a4f113b0a4f113b", 1)
			}
		})
		b.Run(alg+"/header", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				digestHeader(d, "user", "secret", "GET", "/dir/file.bin", "0a4f113b0a4f113b", 1)
			}
		})
	}
}

func BenchmarkParseHTTPDate(b *testing.B) {
	for name, s := range map[string]string{
		"imf":     "Wed, 03 Jan 2024 10:01:00 GMT",
		"rfc850":  "Wednesday, 03-Jan-24 10:01:00 GMT",
		"asctime": "Wed Jan  3 10:01:00 2024",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ParseHTTPDate(s); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkParseETag(b *testing.B) {
	for name, s := range map[string]string{"strong": `"5d8c72a5edda8d6a"`, "weak": `W/"0815-abcdef0123456789"`} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				ParseETag(s)
			}
		})
	}
}

func BenchmarkParseContentRange(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, _, _, err := ParseContentRange("bytes 1048576-2097151/123456789"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLimitBody(b *testing.B) {
	data := bytes.Repeat([]byte("x"), 1<<20)
	buf := make([]byte, 32<<10)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		r := LimitBody(bytes.NewReader(data), int64(len(data)))
		if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{r}, buf); err != nil {
			b.Fatal(err)
		}
	}
}

// benchRangeServer serves data with Range support.
func benchRangeServer(data []byte) *httptest.Server {
	mod := time.Date(2024, 1, 3, 10, 1, 0, 0, time.UTC)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		http.ServeContent(w, r, "f", mod, bytes.NewReader(data))
	}))
}

func BenchmarkRangeReaderReadAt(b *testing.B) {
	data := make([]byte, 4<<20)
	srv := benchRangeServer(data)
	defer srv.Close()
	c, err := New(Config{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }})
	if err != nil {
		b.Fatal(err)
	}
	defer c.CloseIdleConnections()
	u, _ := url.Parse(srv.URL + "/f")
	rr := NewRangeReader(c, u, int64(len(data)), Validator{ETag: `"v1"`})
	for _, sz := range []int{64 << 10, 1 << 20} {
		b.Run(strconv.Itoa(sz>>10)+"KiB", func(b *testing.B) {
			p := make([]byte, sz)
			b.ReportAllocs()
			b.SetBytes(int64(sz))
			for i := 0; b.Loop(); i++ {
				if _, err := rr.ReadAtContext(context.Background(), p, int64(i%3)*int64(sz)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkClientDoHead(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "10")
	}))
	defer srv.Close()
	c, err := New(Config{Proxy: func(*http.Request) (*url.URL, error) { return nil, nil }})
	if err != nil {
		b.Fatal(err)
	}
	defer c.CloseIdleConnections()
	b.ReportAllocs()
	for b.Loop() {
		req, _ := http.NewRequest(http.MethodHead, srv.URL+"/x", nil)
		resp, err := c.Do(context.Background(), req)
		if err != nil {
			b.Fatal(err)
		}
		_ = resp.Body.Close()
	}
}

// stubTransport answers every request with a canned 206 reply for bytes
// 0..n-1 of a resource of total bytes, so a benchmark measures the Client and
// the RangeReader without a network or a server.
type stubTransport struct {
	data []byte
	hdr  http.Header
	body stubBody
	n    int
}

type stubBody struct{ r bytes.Reader }

func (*stubBody) Close() error                 { return nil }
func (b *stubBody) Read(p []byte) (int, error) { return b.r.Read(p) }

func newStub(n int, total int64, data []byte) *stubTransport {
	return &stubTransport{
		n: n, data: data[:n],
		hdr: http.Header{
			"Content-Range": {"bytes 0-" + strconv.Itoa(n-1) + "/" + strconv.FormatInt(total, 10)},
			"Etag":          {`"v1"`},
		},
		body: stubBody{},
	}
}

func (s *stubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	s.body.r.Reset(s.data)
	return &http.Response{
		Status: "206 Partial Content", StatusCode: http.StatusPartialContent, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: s.hdr, Body: &s.body, ContentLength: int64(s.n), Request: req,
	}, nil
}

func BenchmarkRangeReaderStub(b *testing.B) {
	data := make([]byte, 1<<20)
	for _, sz := range []int{64 << 10, 1 << 20} {
		b.Run(strconv.Itoa(sz>>10)+"KiB", func(b *testing.B) {
			st := newStub(sz, 4<<20, data)
			c, err := New(Config{Transport: st})
			if err != nil {
				b.Fatal(err)
			}
			u, _ := url.Parse("http://example.test/dir/f.bin")
			rr := NewRangeReader(c, u, 4<<20, Validator{ETag: `"v1"`})
			p := make([]byte, sz)
			b.ReportAllocs()
			b.SetBytes(int64(sz))
			for b.Loop() {
				if _, err := rr.ReadAtContext(context.Background(), p, 0); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkClientDoStub(b *testing.B) {
	st := newStub(1, 10, []byte{'x'})
	c, err := New(Config{Transport: st})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		req, _ := http.NewRequest(http.MethodGet, "http://example.test/x", nil)
		resp, err := c.Do(context.Background(), req)
		if err != nil {
			b.Fatal(err)
		}
		_ = resp.Body.Close()
	}
}
