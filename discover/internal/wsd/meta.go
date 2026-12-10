package wsd

import (
	"bytes"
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

// metadata is what a Get response tells us about a computer.
type metadata struct {
	computer     string // pub:Computer text, "NAME/Workgroup:WG"
	friendlyName string
	manufacturer string
	modelName    string
}

var errMetadata = errors.New("wsd: unusable metadata")

// parseMetadata reads a WS-Transfer GetResponse with a token loop and picks
// the first pub:Computer, wsdp:FriendlyName, wsdp:Manufacturer and
// wsdp:ModelName elements.
func parseMetadata(r io.Reader) (metadata, error) {
	var md metadata
	dec := xml.NewDecoder(r)
	depth := 0
	var field *string
	var text []byte
	for tokens := 0; ; tokens++ {
		if tokens > maxMetaTokens {
			return md, errMetadata
		}
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return md, errMetadata
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth++; depth > maxXMLDepth*2 {
				return md, errMetadata
			}
			field, text = nil, text[:0]
			switch {
			case t.Name.Space == nsPub && t.Name.Local == "Computer" && md.computer == "":
				field = &md.computer
			case t.Name.Space == nsDevprof && t.Name.Local == "FriendlyName" && md.friendlyName == "":
				field = &md.friendlyName
			case t.Name.Space == nsDevprof && t.Name.Local == "Manufacturer" && md.manufacturer == "":
				field = &md.manufacturer
			case t.Name.Space == nsDevprof && t.Name.Local == "ModelName" && md.modelName == "":
				field = &md.modelName
			}
		case xml.CharData:
			if field != nil && len(text) < maxText*4 {
				text = append(text, t...)
			}
		case xml.EndElement:
			if field != nil {
				*field = clean(string(text), 256)
			}
			field, text = nil, text[:0]
			depth--
		}
	}
	return md, nil
}

const maxMetaTokens = 20000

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

// parseComputer splits the pub:Computer text "NAME/Workgroup:WG" or
// "NAME/Domain:DOM" into a host name and a domain. A part that is not a
// plain host name is dropped, because the host goes into a URL.
func parseComputer(s string) (host, domain string) {
	name, rest, _ := strings.Cut(s, "/")
	if isHostName(name) && !strings.Contains(name, ".") {
		host = name
	}
	if kind, dom, ok := strings.Cut(rest, ":"); ok {
		kind = strings.ToLower(strings.TrimSpace(kind))
		dom = strings.TrimSpace(dom)
		if (kind == "workgroup" || kind == "domain") && isHostName(dom) {
			domain = dom
		}
	}
	return host, domain
}

// isHostName accepts letters, digits, '-', '_' and '.', up to 253 bytes.
func isHostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// getURL builds the metadata URL from the packet's source address.
func getURL(src netip.Addr, x xaddr) string {
	u := url.URL{Scheme: x.scheme, Host: netip.AddrPortFrom(src, x.port).String()}
	return u.String() + x.uri
}

// fetchMetadata sends a WS-Transfer Get for the device with endpoint
// address epr to rawURL and parses the response.
func (r *run) fetchMetadata(ctx context.Context, rawURL string, d dialect, epr string) (metadata, error) {
	ctx, cancel := context.WithTimeout(ctx, r.o.FetchTimeout)
	defer cancel()
	body := getMessage(d, epr, newMessageID())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return metadata{}, err
	}
	req.Header.Set("Content-Type", `application/soap+xml; charset=utf-8`)
	resp, err := r.client.Do(ctx, req)
	if err != nil {
		return metadata{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return metadata{}, fmt.Errorf("wsd: metadata status %d", resp.StatusCode)
	}
	return parseMetadata(httpx.LimitBody(resp.Body, r.o.MaxMetadata))
}
