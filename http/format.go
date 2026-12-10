package http

import (
	"fmt"
	"strings"

	"github.com/beatglow/fs/http/internal/index"
)

// Format is a listing syntax. The zero value, FormatAuto, lets the client
// negotiate with an Accept header and sniff the response.
type Format int

// Listing formats.
const (
	// FormatAuto negotiates and sniffs. It is the default.
	FormatAuto Format = iota

	// FormatJSON is nginx "autoindex_format json" (and lighttpd "?json").
	FormatJSON

	// FormatXML is nginx "autoindex_format xml".
	FormatXML

	// FormatHTML is any HTML listing.
	FormatHTML
)

// String returns "auto", "json", "xml" or "html".
func (f Format) String() string {
	switch f {
	case FormatAuto:
		return "auto"
	case FormatJSON:
		return "json"
	case FormatXML:
		return "xml"
	case FormatHTML:
		return "html"
	}
	return fmt.Sprintf("Format(%d)", int(f))
}

// MarshalText implements encoding.TextMarshaler.
func (f Format) MarshalText() ([]byte, error) {
	if f < FormatAuto || f > FormatHTML {
		return nil, fmt.Errorf("http: invalid Format %d", int(f))
	}
	return []byte(f.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler for the URL form. It
// accepts "auto" (or empty), "json", "xml" and "html", in any case.
func (f *Format) UnmarshalText(text []byte) error {
	switch strings.ToLower(string(text)) {
	case "", "auto":
		*f = FormatAuto
	case "json":
		*f = FormatJSON
	case "xml":
		*f = FormatXML
	case "html":
		*f = FormatHTML
	default:
		return fmt.Errorf("http: unknown format %q (want auto, json, xml or html)", text)
	}
	return nil
}

func (f Format) kind() index.Kind {
	switch f {
	case FormatJSON:
		return index.KindJSON
	case FormatXML:
		return index.KindXML
	case FormatHTML:
		return index.KindHTML
	}
	return index.KindUnknown
}

func formatOf(k index.Kind) Format {
	switch k {
	case index.KindJSON:
		return FormatJSON
	case index.KindXML:
		return FormatXML
	case index.KindHTML:
		return FormatHTML
	}
	return FormatAuto
}

// accept returns the Accept header for listing requests.
func (f Format) accept() string {
	switch f {
	case FormatJSON:
		return "application/json"
	case FormatXML:
		return "text/xml, application/xml;q=0.9"
	case FormatHTML:
		return "text/html"
	}
	return "application/json, text/xml;q=0.9, text/html;q=0.8"
}
