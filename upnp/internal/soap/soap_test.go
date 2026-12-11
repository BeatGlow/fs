package soap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

const st = "urn:schemas-upnp-org:service:ContentDirectory:1"

func envelope(body string) string {
	return `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Header><x/></s:Header><s:Body>` + body + `</s:Body></s:Envelope>`
}

func TestEnvelope(t *testing.T) {
	t.Parallel()
	b := Envelope(st, "Browse", []Arg{{"ObjectID", `a<b&"c"`}, {"Filter", "*"}})
	got, err := ParseResponse(bytes.NewReader([]byte(strings.Replace(string(b), "<u:Browse ", "<u:BrowseResponse ", 1)[:0]+
		envelope(`<u:BrowseResponse xmlns:u="`+st+`"><ObjectID>a&lt;b&amp;&quot;c&quot;</ObjectID></u:BrowseResponse>`))), "Browse", "", 0)
	if err != nil || got["ObjectID"] != `a<b&"c"` {
		t.Errorf("round trip = %v, %v", got, err)
	}
	s := string(b)
	for _, want := range []string{`<u:Browse xmlns:u="` + st + `">`, `<ObjectID>a&lt;b&amp;&#34;c&#34;</ObjectID>`, `s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"`} {
		if !strings.Contains(s, want) {
			t.Errorf("envelope lacks %q:\n%s", want, s)
		}
	}
}

func TestParseResponse(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("x", 5000)
	for _, tc := range []struct {
		name    string
		doc     string
		want    map[string]string
		code    int
		wantErr error
	}{
		{"ok", envelope(`<u:BrowseResponse xmlns:u="x"><Result>r</Result><NumberReturned>1</NumberReturned><Extra><nested/></Extra></u:BrowseResponse>`), map[string]string{"Result": "r", "NumberReturned": "1", "Extra": ""}, 0, nil},
		{"other prefix", `<E:Envelope xmlns:E="http://schemas.xmlsoap.org/soap/envelope/"><E:Body><m:BrowseResponse xmlns:m="x"><Result>r</Result></m:BrowseResponse></E:Body></E:Envelope>`, map[string]string{"Result": "r"}, 0, nil},
		{"big arg allowed", envelope(`<u:BrowseResponse><Result>` + big + `</Result></u:BrowseResponse>`), map[string]string{"Result": big}, 0, nil},
		{"small arg too long", envelope(`<u:BrowseResponse><Other>` + big + `</Other></u:BrowseResponse>`), nil, 0, xmlx.ErrLimit},
		{"fault", envelope(`<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode> 701 </errorCode><errorDescription>No such object</errorDescription></UPnPError></detail></s:Fault>`), nil, 701, nil},
		{"fault without code", envelope(`<s:Fault><faultstring>x</faultstring></s:Fault>`), nil, -1, nil},
		{"empty body", envelope(``), nil, 0, ErrMalformed},
		{"other action", envelope(`<u:SearchResponse/>`), nil, 0, ErrMalformed},
		{"not soap", `<Envelope><Body/></Envelope>`, nil, 0, ErrMalformed},
		{"truncated", envelope(`<u:BrowseResponse><Result>r`)[:150], nil, 0, ErrMalformed},
		{"truncated fault", envelope(`<s:Fault><detail>`)[:140], nil, 0, ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseResponse(strings.NewReader(tc.doc), "Browse", "Result", 10000)
			var f *Fault
			switch {
			case tc.code != 0:
				if !errors.As(err, &f) {
					t.Fatalf("err = %v, want a *Fault", err)
				}
				if tc.code > 0 && (f.Code != tc.code || f.Description == "" || !strings.Contains(f.Error(), "701")) {
					t.Errorf("fault = %+v", f)
				}
				if tc.code < 0 && f.Error() != "UPnP error 0" {
					t.Errorf("fault = %q", f.Error())
				}
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %v, want %v", err, tc.wantErr)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != len(tc.want) {
					t.Errorf("got %v, want %v", got, tc.want)
				}
				for k, v := range tc.want {
					if got[k] != v {
						t.Errorf("%s = %q, want %q", k, got[k], v)
					}
				}
			}
		})
	}
}

func TestFaultDescriptionSanitised(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, desc, want string
	}{
		{"newline and override", "a\nb\u202e", "ab"},
		{"bidi and zero width", "a\u202eb\u200bc\u2066", "abc"},
		{"line and paragraph separators", "a\u2028b\u2029c", "a b c"},
		{"entity newline", "x&#10;y", "xy"},
		{"plain", "No such object", "No such object"},
		{"non-ASCII text kept", "Fehler: überlauf 日本", "Fehler: überlauf 日本"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := envelope(`<s:Fault><detail><UPnPError><errorCode>701</errorCode><errorDescription>` + tc.desc + `</errorDescription></UPnPError></detail></s:Fault>`)
			_, err := ParseResponse(strings.NewReader(doc), "Browse", "Result", 10000)
			var f *Fault
			if !errors.As(err, &f) {
				t.Fatalf("err = %v, want a *Fault", err)
			}
			if f.Description != tc.want {
				t.Errorf("Description = %q, want %q", f.Description, tc.want)
			}
			for _, r := range err.Error() {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					t.Errorf("error %q contains %U", err, r)
				}
			}
		})
	}
}

// The XML decoder already rejects ESC, so stripUnsafe is checked directly.
func TestStripUnsafe(t *testing.T) {
	t.Parallel()
	got := stripUnsafe("\x1b[2J\n\u202e")
	if got != "[2J" {
		t.Errorf("stripUnsafe = %q, want %q", got, "[2J")
	}
	f := &Fault{Code: 1, Description: got}
	if strings.ContainsAny(f.Error(), "\x1b\n\u202e") {
		t.Errorf("error %q has unsafe characters", f)
	}
}

func TestParseResponseAttributeBomb(t *testing.T) {
	t.Parallel()
	doc := `<s:Envelope xmlns:s="` + envNS + `"><s:Body><r ` + strings.Repeat(`a="" `, 1<<20/5) + `/></s:Body></s:Envelope>`
	_, err := ParseResponse(strings.NewReader(doc), "Browse", "Result", 10000)
	if !errors.Is(err, xmlx.ErrLimit) {
		t.Errorf("err = %v, want xmlx.ErrLimit", err)
	}
}

func TestCall(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Header.Get("SOAPACTION") != `"`+st+`#Browse"` || r.Header.Get("Content-Type") != `text/xml; charset="utf-8"`:
			w.WriteHeader(http.StatusBadRequest)
		case strings.Contains(string(body), "<ObjectID>fault</ObjectID>"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, envelope(`<s:Fault><detail><UPnPError><errorCode>720</errorCode></UPnPError></detail></s:Fault>`))
		case strings.Contains(string(body), "<ObjectID>500</ObjectID>"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "oops")
		case strings.Contains(string(body), "<ObjectID>404</ObjectID>"):
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(string(body), "<ObjectID>big</ObjectID>"):
			_, _ = io.WriteString(w, envelope(`<u:BrowseResponse><Result>`+strings.Repeat("y", 3000)+`</Result></u:BrowseResponse>`))
		default:
			_, _ = io.WriteString(w, envelope(`<u:BrowseResponse><Result>ok</Result></u:BrowseResponse>`))
		}
	}))
	defer srv.Close()
	client, err := httpx.New(httpx.Config{})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL + "/ctl")
	call := func(id string) (map[string]string, error) {
		c := Call{Client: client, URL: u, ServiceType: st, Action: "Browse", Args: []Arg{{"ObjectID", id}}, MaxBody: 2048, BigArg: "Result", MaxBigArg: 1024}
		return c.Do(context.Background())
	}
	if out, err := call("x"); err != nil || out["Result"] != "ok" {
		t.Errorf("Do = %v, %v", out, err)
	}
	var f *Fault
	if _, err := call("fault"); !errors.As(err, &f) || f.Code != 720 {
		t.Errorf("fault = %v", err)
	}
	var he *httpx.Error
	if _, err := call("500"); !errors.As(err, &he) || he.Status != 500 {
		t.Errorf("500 without fault = %v", err)
	}
	if _, err := call("404"); !errors.As(err, &he) || he.Status != 404 {
		t.Errorf("404 = %v", err)
	}
	if _, err := call("big"); !errors.Is(err, xmlx.ErrLimit) {
		t.Errorf("oversized response = %v", err)
	}
}

func FuzzSOAPResponse(f *testing.F) {
	f.Add([]byte(envelope(`<u:BrowseResponse><Result>r</Result></u:BrowseResponse>`)))
	f.Add([]byte(envelope(`<s:Fault><detail><UPnPError><errorCode>701</errorCode></UPnPError></detail></s:Fault>`)))
	f.Fuzz(func(t *testing.T, b []byte) {
		out, err := ParseResponse(bytes.NewReader(b), "Browse", "Result", 1024)
		if err == nil && out == nil {
			t.Error("nil result without error")
		}
		for k, v := range out {
			if k != "Result" && len(v) > maxSmallArg || len(v) > 1024 {
				t.Errorf("%s is %d bytes", k, len(v))
			}
		}
	})
}
