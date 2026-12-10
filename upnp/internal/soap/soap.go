// Package soap is the UPnP control client: SOAP 1.1 over HTTP as the UPnP
// Device Architecture 1.1 §3.2 uses it, with RPC-style bodies and UPnPError
// faults.
//
// A request is "POST <control URL>" with a SOAPACTION header naming the
// service type and action, and an envelope whose body holds one element per
// action with one child per in argument. The response body holds
// "<actionResponse>" with the out arguments, or a Fault whose detail carries
// a UPnPError with an error code. Responses are read with a token loop under
// a byte limit (the caller's) and an element limit (this package's).
package soap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/BeatGlow/fs/internal/httpx"
	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

// Arg is one action argument.
type Arg struct {
	Name  string
	Value string
}

// Fault is a UPnP error returned by an action (DA 1.1 §3.2.2, table 3-3).
type Fault struct {
	// Code is errorCode, or 0 if the fault had none.
	Code int

	// Description is errorDescription, possibly empty.
	Description string
}

func (f *Fault) Error() string {
	if f.Description == "" {
		return fmt.Sprintf("UPnP error %d", f.Code)
	}
	return fmt.Sprintf("UPnP error %d (%s)", f.Code, f.Description)
}

// ErrMalformed reports a response that is not a usable SOAP reply.
var ErrMalformed = errors.New("malformed SOAP response")

const (
	envNS = "http://schemas.xmlsoap.org/soap/envelope/"
	encNS = "http://schemas.xmlsoap.org/soap/encoding/"

	// maxArgs bounds the out arguments kept from one response.
	maxArgs = 32
	// maxSmallArg bounds every out argument except the one named in
	// Call.BigArg.
	maxSmallArg = 4096
)

// Envelope returns the request body for action of serviceType with args, in
// order. Argument values are escaped as XML text.
func Envelope(serviceType, action string, args []Arg) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	b.WriteString(`<s:Envelope xmlns:s="` + envNS + `" s:encodingStyle="` + encNS + `"><s:Body><u:`)
	b.WriteString(action)
	b.WriteString(` xmlns:u="`)
	_ = xml.EscapeText(&b, []byte(serviceType))
	b.WriteString(`">`)
	for _, a := range args {
		b.WriteByte('<')
		b.WriteString(a.Name)
		b.WriteByte('>')
		_ = xml.EscapeText(&b, []byte(a.Value))
		b.WriteString("</")
		b.WriteString(a.Name)
		b.WriteByte('>')
	}
	b.WriteString(`</u:`)
	b.WriteString(action)
	b.WriteString(`></s:Body></s:Envelope>`)
	return b.Bytes()
}

// Call is one action invocation.
type Call struct {
	// Client sends the request.
	Client *httpx.Client

	// URL is the control URL.
	URL *url.URL

	// ServiceType is the service type from the description, with its
	// version.
	ServiceType string

	// Action is the action name, for example "Browse".
	Action string

	// Args are the in arguments in the order of the service description.
	Args []Arg

	// MaxBody bounds the response body in bytes.
	MaxBody int64

	// BigArg names the out argument allowed to be up to MaxBigArg bytes
	// (Browse's Result); others are cut at 4 KiB.
	BigArg string

	// MaxBigArg bounds BigArg in bytes.
	MaxBigArg int
}

// Do invokes the action and returns its out arguments by name. A fault comes
// back as a *Fault; HTTP failures as httpx errors.
func (c *Call) Do(ctx context.Context) (map[string]string, error) {
	body := Envelope(c.ServiceType, c.Action, c.Args)
	req := &http.Request{
		Method: http.MethodPost,
		URL:    c.URL,
		Host:   c.URL.Host,
		Header: http.Header{
			"Content-Type": {`text/xml; charset="utf-8"`},
			"Soapaction":   {`"` + c.ServiceType + "#" + c.Action + `"`},
		},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		GetBody:       func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil },
	}
	// net/http canonicalises header keys; SOAPACTION is matched without
	// regard to case (DA 1.1 §3.2.1: "field names are not case sensitive").
	resp, err := c.Client.Do(ctx, req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusInternalServerError {
		return nil, httpx.StatusError(resp)
	}
	r := httpx.LimitBody(resp.Body, c.MaxBody)
	out, err := ParseResponse(r, c.Action, c.BigArg, c.MaxBigArg)
	if err != nil {
		if errors.Is(err, httpx.ErrTooLarge) {
			return nil, fmt.Errorf("%w: %s response is larger than %d bytes", xmlx.ErrLimit, c.Action, c.MaxBody)
		}
		var f *Fault
		if resp.StatusCode == http.StatusInternalServerError && !errors.As(err, &f) {
			return nil, httpx.StatusError(resp)
		}
		return nil, err
	}
	return out, nil
}

// ParseResponse reads a SOAP response envelope for action. It returns the
// out arguments, or a *Fault. bigArg may be up to maxBig bytes; other
// arguments are cut at 4 KiB. A body without "<actionResponse>" or a Fault is
// ErrMalformed: some servers answer 200 with an empty envelope.
func ParseResponse(r io.Reader, action, bigArg string, maxBig int) (map[string]string, error) {
	x := xmlx.NewReader(r, xmlx.Limits{}, false)
	var (
		out   map[string]string
		fault *Fault
	)
	for {
		tok, err := x.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		depth := x.Depth()
		switch {
		case depth == 1:
			if se.Name.Local != "Envelope" || se.Name.Space != envNS {
				return nil, fmt.Errorf("%w: document element is not a SOAP Envelope", ErrMalformed)
			}
		case depth == 2 && se.Name.Local != "Body":
			if err := x.Skip(); err != nil { // Header
				return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
			}
		case depth == 3 && se.Name.Local == action+"Response":
			out = map[string]string{}
			if err := readArgs(x, out, bigArg, maxBig); err != nil {
				return nil, err
			}
		case depth == 3 && se.Name.Local == "Fault":
			if fault, err = readFault(x); err != nil {
				return nil, err
			}
		case depth == 3:
			if err := x.Skip(); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
			}
		}
	}
	switch {
	case fault != nil:
		return nil, fault
	case out == nil:
		return nil, fmt.Errorf("%w: no %sResponse element", ErrMalformed, action)
	}
	return out, nil
}

// readArgs reads the children of the response element.
func readArgs(x *xmlx.Reader, out map[string]string, bigArg string, maxBig int) error {
	depth := x.Depth()
	for {
		tok, err := x.Token()
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, unexpectedEOF(err))
		}
		switch t := tok.(type) {
		case xml.StartElement:
			limit := maxSmallArg
			if t.Name.Local == bigArg {
				limit = maxBig
			}
			v, err := textOrLimit(x, limit)
			if err != nil {
				return err
			}
			if len(out) < maxArgs {
				out[t.Name.Local] = v
			}
		case xml.EndElement:
			if x.Depth() < depth {
				return nil
			}
		}
	}
}

// textOrLimit reads an element's text and fails if it is longer than limit,
// so a truncated Result is never parsed as if it were whole.
func textOrLimit(x *xmlx.Reader, limit int) (string, error) {
	v, err := x.Text(limit + 1)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if len(v) > limit {
		return "", fmt.Errorf("%w: argument longer than %d bytes", xmlx.ErrLimit, limit)
	}
	return v, nil
}

// readFault reads a Fault element and returns its UPnPError.
func readFault(x *xmlx.Reader) (*Fault, error) {
	f := &Fault{}
	depth := x.Depth()
	for {
		tok, err := x.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, unexpectedEOF(err))
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "errorCode":
				v, err := x.Text(64)
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
				}
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					f.Code = n
				}
			case "errorDescription":
				v, err := x.Text(256)
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
				}
				f.Description = strings.TrimSpace(v)
			}
		case xml.EndElement:
			if x.Depth() < depth {
				return f, nil
			}
		}
	}
}

func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
