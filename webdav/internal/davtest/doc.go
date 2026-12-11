// Package davtest implements a fake WebDAV server for tests.
//
// It is read-only, serves an [io/fs.FS] over [net/http/httptest] and speaks the
// subset of RFC 4918, RFC 6578 and RFC 9110 that a read-only client uses:
// OPTIONS, PROPFIND (Depth 0 and 1), GET and HEAD with ranges and validators,
// and the sync-collection REPORT.
//
// The server also injects faults (error statuses, stalls, truncated or
// oversized bodies, a wrong Content-Range, a changing ETag, dropped
// connections) and can require Basic or Digest authentication.
//
// The served tree must change only through [Server.Update], which keeps the
// sync-collection change log in step with the content. The server never
// serves a method outside OPTIONS, GET, HEAD, PROPFIND and REPORT; [Stats]
// records everything it received so a test can assert that.
package davtest
