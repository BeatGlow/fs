package dav

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func FuzzMultistatus(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.xml")
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`<multistatus xmlns="DAV:"><response><href>/a</href><status>HTTP/1.1 200 OK</status></response></multistatus>`))
	f.Add([]byte(`<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>`))
	f.Add([]byte(`<!DOCTYPE a [<!ENTITY b "c">]><a/>`))
	cfg := Config{MaxBytes: 1 << 16, MaxResponses: 50, MaxDepth: 12, MaxField: 256, Extra: ocProps}
	f.Fuzz(func(t *testing.T, data []byte) {
		d := NewDecoder(bytes.NewReader(data), cfg)
		n := 0
		for {
			r, err := d.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				if _, err2 := d.Next(); err2 == nil {
					t.Fatalf("Next() succeeded after error %v", err)
				}
				break
			}
			if n++; n > cfg.MaxResponses {
				t.Fatalf("decoded %d responses, limit %d", n, cfg.MaxResponses)
			}
			if r.Href == "" && len(r.Hrefs) > 0 && r.Hrefs[0] != "" {
				t.Fatalf("Href %q does not match Hrefs %q", r.Href, r.Hrefs)
			}
			if len(r.Href) > cfg.MaxField {
				t.Fatalf("href of %d bytes exceeds MaxField", len(r.Href))
			}
			if p, err := r.Props(); err == nil && p.HasSize && p.Size < 0 {
				t.Fatalf("negative size %d accepted", p.Size)
			}
		}
		_, _ = ReadError(bytes.NewReader(data), cfg)
	})
}
