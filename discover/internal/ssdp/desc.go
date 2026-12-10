package ssdp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BeatGlow/fs/internal/httpx"
)

// Limits on a device description.
const (
	maxXMLDepth  = 32
	maxXMLTokens = 20000
	maxFieldLen  = 256
)

// description holds the fields of a device description that we report.
type description struct {
	udn              string
	friendlyName     string
	deviceType       string
	manufacturer     string
	modelName        string
	contentDirectory bool
}

var errDescription = errors.New("ssdp: unusable description")

// parseDescription reads a UPnP device description with a token loop, never
// a reflective unmarshal. Only the root device's own fields are taken;
// embedded devices are skipped, but a ContentDirectory service counts
// wherever it is.
func parseDescription(r io.Reader) (description, error) {
	var d description
	dec := xml.NewDecoder(r)
	var stack []string
	var field string // the root device field being collected, or "serviceType"
	var text []byte
	for tokens := 0; ; tokens++ {
		if tokens > maxXMLTokens {
			return d, errDescription
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return d, fmt.Errorf("ssdp: description: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxXMLDepth {
				return d, errDescription
			}
			stack = append(stack, t.Name.Local)
			field, text = "", text[:0]
			switch {
			case t.Name.Local == "serviceType":
				field = "serviceType"
			case len(stack) == 3 && stack[0] == "root" && stack[1] == "device":
				switch t.Name.Local {
				case "UDN", "friendlyName", "deviceType", "manufacturer", "modelName":
					field = t.Name.Local
				}
			}
		case xml.CharData:
			if field != "" && len(text) < maxFieldLen*4 {
				text = append(text, t...)
			}
		case xml.EndElement:
			if field != "" && len(stack) > 0 && stack[len(stack)-1] == field {
				d.set(field, clean(string(text), maxFieldLen))
			}
			field, text = "", text[:0]
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if d.udn == "" || d.friendlyName == "" {
		return d, errDescription
	}
	return d, nil
}

func (d *description) set(field, v string) {
	switch field {
	case "UDN":
		d.udn = v
	case "friendlyName":
		d.friendlyName = v
	case "deviceType":
		d.deviceType = v
	case "manufacturer":
		d.manufacturer = v
	case "modelName":
		d.modelName = v
	case "serviceType":
		if strings.Contains(strings.ToLower(v), ":service:contentdirectory:") {
			d.contentDirectory = true
		}
	}
}

// clean makes s safe to show: valid UTF-8, no control characters, trimmed,
// at most limit bytes.
func clean(s string, limit int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > limit {
		s = s[:limit]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// fetchURL builds the URL to fetch from the packet's source address, not
// from the LOCATION text, so the request goes to the announcing host.
func fetchURL(src netip.Addr, loc location) string {
	u := url.URL{Scheme: loc.scheme, Host: netip.AddrPortFrom(src, loc.port).String()}
	return u.String() + loc.uri
}

// fetch downloads and parses the description at rawURL.
func (r *run) fetch(ctx context.Context, rawURL string) (description, error) {
	ctx, cancel := context.WithTimeout(ctx, r.o.DescTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return description{}, err
	}
	resp, err := r.client.Do(ctx, req)
	if err != nil {
		return description{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return description{}, fmt.Errorf("ssdp: description status %d", resp.StatusCode)
	}
	return parseDescription(httpx.LimitBody(resp.Body, r.o.MaxDescription))
}
