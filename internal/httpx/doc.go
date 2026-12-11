// Package httpx implements the HTTP transport that the http, webdav and upnp
// packages share.
//
// It wraps [net/http] with the policy those file systems need: redirects that
// keep the method and body, retries with Retry-After, a limit on concurrent
// requests, a stall timer on response bodies, authentication (Basic, Digest
// and Bearer) and a ReaderAt over HTTP Range requests.
package httpx
