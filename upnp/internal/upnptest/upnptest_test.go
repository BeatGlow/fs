package upnptest

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

func TestFromFSAndMedia(t *testing.T) {
	t.Parallel()
	root, err := FromFS(fstest.MapFS{
		"Artist/Album/01 Song.flac": {Data: []byte("flacdata")},
		"top.mp3":                   {Data: []byte("mp3")},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := New(root)
	defer s.Close()
	if len(root.Children) != 2 || !root.Children[0].Container || root.Children[1].Title != "top" {
		t.Fatalf("tree = %+v", root.Children)
	}
	song := root.Children[0].Children[0].Children[0]
	if song.MIME != "audio/flac" && song.MIME != "audio/x-flac" {
		t.Errorf("MIME = %q", song.MIME)
	}
	get := func(method, path string, hdr map[string]string) (*http.Response, string) {
		req, _ := http.NewRequestWithContext(t.Context(), method, s.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	if resp, body := get("GET", song.ResPath, map[string]string{"Range": "bytes=4-"}); resp.StatusCode != 206 || body != "data" {
		t.Errorf("range GET = %d %q", resp.StatusCode, body)
	}
	if resp, _ := get("GET", "/nope", nil); resp.StatusCode != 404 {
		t.Errorf("unknown path = %d", resp.StatusCode)
	}
	if resp, _ := get("GET", "/media/nope", nil); resp.StatusCode != 404 {
		t.Errorf("unknown media = %d", resp.StatusCode)
	}
	s.Lock()
	s.RejectHead = true
	s.Unlock()
	if resp, _ := get("HEAD", song.ResPath, nil); resp.StatusCode != 405 {
		t.Errorf("HEAD = %d", resp.StatusCode)
	}
	if resp, _ := get("POST", s.ControlPath, nil); resp.StatusCode != 400 && resp.StatusCode != 500 {
		t.Errorf("empty control request = %d", resp.StatusCode)
	}
	body := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Search xmlns:u="` + s.ServiceType + `"/></s:Body></s:Envelope>`
	req, _ := http.NewRequestWithContext(t.Context(), "POST", s.URL+s.ControlPath, strings.NewReader(body))
	req.Header.Set("SOAPACTION", `"`+s.ServiceType+`#Search"`)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 500 {
		t.Errorf("unknown action = %d", resp.StatusCode)
	}
	if _, err := FromFS(fstest.MapFS{"a": {Data: nil, Mode: 0}}); err != nil {
		t.Error(err)
	}
}
