// Package httpx implements the HTTP transport that the http, webdav and upnp
// packages share.
//
// It wraps [net/http] with the policy those file systems need: redirects that
// keep the method and body, retries with Retry-After, a limit on concurrent
// requests, a stall timer on response bodies, authentication (Basic, Digest
// and Bearer) and a ReaderAt over HTTP Range requests.
//
// # Timeouts
//
// The client sets no [net/http.Client] Timeout, which would cut a long
// playback body. The caller's context bounds an operation, and a stall timer
// bounds an idle body: a body that delivers under 64 KiB in
// Config.StallTimeout of read time fails with [ErrStalled]. Time between
// reads does not count, so a paused player never stalls.
//
// # Redirects
//
// Do follows 301, 302, 307 and 308 with the same method and body (the body is
// sent again from GetBody), and 303 as GET; HEAD stays HEAD, and a 303 to
// another method is returned as is. At most Config.MaxRedirects are followed.
// Only http and https targets are allowed, an https to http downgrade is
// always refused, and a cross-origin target is refused unless
// Config.AllowCrossOrigin is set, in which case the credentials are dropped.
// An http to https move on the same host (port 80 to 443, or equal ports) is
// not cross-origin, and credentials are looked up for the new origin. A
// refused redirect matches [ErrRedirect].
//
// # Retries
//
// GET, HEAD, OPTIONS, PROPFIND and REPORT are retried after a connection
// reset before the response headers, and after 429, 502, 503 and 504. The
// wait is Retry-After (seconds or a date, capped at 24 hours) or exponential
// backoff with jitter. A Retry-After that ends after Config.RetryTimeout
// ends the retries, as do 8 sends of one hop. Other methods are sent once.
//
// # Concurrency
//
// Config.MaxInFlight caps the requests between the call to Do and the
// arrival of the response headers; a waiting call leaves when its context
// ends. Bodies are read outside the gate.
//
// # Authentication
//
// Auth answers 401 challenges. It prefers Bearer, then Digest, then Basic.
// Digest supports MD5, SHA-256 and SHA-512/256, each with and without -sess,
// with qop=auth or the RFC 2069 form without qop; auth-int is not supported.
// Basic and Bearer travel over https only unless Auth.AllowInsecureAuth is
// set; Digest is allowed over http. A server that offers nothing usable gives
// [ErrAuthUnsupported], and refused or rejected credentials give
// [ErrAuthFailed]. Both match [io/fs.ErrPermission].
//
// Sessions are cached per origin and realm, and the last confirmed one is sent
// with the next request to the origin before any challenge. Calls to the
// credentials provider and the Bearer hook run one at a time per origin and
// realm, and a waiting request gives up when its context ends. A server
// cannot make the client prompt without bound: the provider is called at most
// 3 times per realm since the last 2xx answer, 16 times per origin over the
// client's lifetime, and for at most 8 realms per origin. One request goes
// through at most 4 challenge rounds.
//
// # Ranges
//
// [RangeReader] sends If-Range with the strong ETag, else Last-Modified. A 206
// reply must have a Content-Range that starts at the requested offset and
// fits the buffer, and an ETag, Last-Modified and total length that match the
// validator; otherwise the read fails with [ErrBadRange] or [ErrChanged]. A
// 200 reply means the resource changed or the server ignores Range. For a
// server that ignores Range the reader discards the prefix when the offset is
// at most 1 MiB, and fails with [ErrRangeUnsupported] beyond that. Eight short
// 206 replies in a row are an error. A 206 body that is cut off part-way (an
// unexpected EOF, a connection error or [ErrStalled]) is retried once from
// where it stopped, but only because If-Range guards the new request; a second
// cut in a row fails, and so does a 200 answer to the retry. The transport never negotiates a content
// coding, because offsets address file bytes.
//
// # Untrusted input
//
// [LimitBody] caps a body before parsing and fails with [ErrTooLarge]. URLs
// in errors and logs lose their userinfo, query and fragment, and credentials
// are never logged. Header parsing is by hand, without reflection. For a
// certificate that fails verification, [Trust] sets the order: normal
// verification, then pinned fingerprints, then the provider, then failure.
package httpx
