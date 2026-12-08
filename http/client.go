package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	nethttp "net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// client is the HTTP layer the file system needs. The implementation here is
// a small stand-in built on net/http; it is replaced by internal/httpx, which
// adds retries, authentication and the stall timer, without changing callers.
type client interface {
	// do sends req, following redirects. The caller closes the body.
	do(ctx context.Context, req *nethttp.Request) (*nethttp.Response, error)

	// readAt reads len(p) bytes at off from u, which has size bytes, failing
	// with ErrChanged if validator no longer matches. It returns io.EOF
	// when fewer bytes were available.
	readAt(ctx context.Context, u *url.URL, size int64, v validator, p []byte, off int64) (int, error)

	// closeIdle closes idle connections.
	closeIdle()
}

// validator identifies the version of a file.
type validator struct {
	etag         string
	lastModified time.Time
}

type stdClient struct {
	hc *nethttp.Client
	ua string
}

func newClient(s settings) client {
	rt := s.Transport
	if rt == nil {
		proxy := s.Proxy
		if proxy == nil {
			proxy = nethttp.ProxyFromEnvironment
		}
		rt = &nethttp.Transport{
			Proxy:                 proxy,
			DialContext:           (&net.Dialer{Timeout: s.DialTimeout}).DialContext,
			TLSClientConfig:       s.TLSConfig,
			TLSHandshakeTimeout:   s.TLSHandshakeTimeout,
			ResponseHeaderTimeout: s.ResponseHeaderTimeout,
			MaxConnsPerHost:       s.MaxConnsPerHost,
			MaxIdleConnsPerHost:   s.MaxConnsPerHost,
			IdleConnTimeout:       90 * time.Second,
		}
	}
	maxRedirects := s.MaxRedirects
	hc := &nethttp.Client{
		Transport: rt,
		CheckRedirect: func(req *nethttp.Request, via []*nethttp.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("http: stopped after %d redirects", maxRedirects)
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("http: refusing redirect from https to http")
			}
			return nil
		},
	}
	return &stdClient{hc: hc, ua: s.UserAgent}
}

func (c *stdClient) do(ctx context.Context, req *nethttp.Request) (*nethttp.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", c.ua)
	return c.hc.Do(req)
}

func (c *stdClient) closeIdle() { c.hc.CloseIdleConnections() }

func (c *stdClient) readAt(ctx context.Context, u *url.URL, size int64, v validator, p []byte, off int64) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= size {
		return 0, io.EOF
	}
	want := int64(len(p))
	if off+want > size {
		want = size - off
	}
	req, err := nethttp.NewRequestWithContext(ctx, nethttp.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Range", "bytes="+strconv.FormatInt(off, 10)+"-"+strconv.FormatInt(off+want-1, 10))
	req.Header.Set("Accept-Encoding", "identity")
	switch {
	case v.etag != "" && !strings.HasPrefix(v.etag, "W/"):
		req.Header.Set("If-Match", v.etag)
	case !v.lastModified.IsZero():
		req.Header.Set("If-Unmodified-Since", v.lastModified.UTC().Format(nethttp.TimeFormat))
	}
	resp, err := c.do(ctx, req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case nethttp.StatusPartialContent:
		first, ok := contentRangeStart(resp.Header.Get("Content-Range"))
		if !ok || first != off {
			return 0, fmt.Errorf("http: unexpected Content-Range %q for offset %d", resp.Header.Get("Content-Range"), off)
		}
	case nethttp.StatusOK:
		if off != 0 {
			return 0, ErrRangeUnsupported
		}
	case nethttp.StatusPreconditionFailed:
		return 0, ErrChanged
	case nethttp.StatusRequestedRangeNotSatisfiable:
		return 0, io.EOF
	default:
		return 0, statusError(resp)
	}
	n, err := io.ReadFull(resp.Body, p[:want])
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		if n == 0 {
			return 0, io.ErrUnexpectedEOF
		}
		return n, io.ErrUnexpectedEOF
	}
	if err != nil {
		return n, err
	}
	if int64(n) < int64(len(p)) {
		return n, io.EOF
	}
	return n, nil
}

// contentRangeStart returns the first byte of a "bytes first-last/size" value.
func contentRangeStart(s string) (int64, bool) {
	rest, ok := strings.CutPrefix(s, "bytes ")
	if !ok {
		return 0, false
	}
	first, _, ok := strings.Cut(rest, "-")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(first, 10, 64)
	return n, err == nil && n >= 0
}

// contentRangeTotal returns the total size of a "bytes a-b/total" value.
func contentRangeTotal(s string) (int64, bool) {
	_, total, ok := strings.Cut(s, "/")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(total, 10, 64)
	return n, err == nil && n >= 0
}
