// Package webdav implements a WebDAV client.
//
// The client is read-only and implements the file system interfaces of
// [github.com/BeatGlow/fs].
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
//
// [Dial] connects to a collection on a WebDAV server and returns an [*FS] that
// serves names relative to it. The package registers the kinds "webdav" (HTTP)
// and "webdavs" (HTTPS), so after importing it
// [github.com/BeatGlow/fs.Open](ctx, "webdavs://host/dav/music/") works. Only
// OPTIONS, PROPFIND, REPORT (for sync-collection) and GET are ever sent.
//
// # Paths
//
// Names follow [io/fs.ValidPath]. The client percent-encodes each segment
// once when it builds a request URL, and it never fetches a URL the server
// supplies, such as an href or a Location header, without checking it first.
//
// # Reading
//
// Open does not download anything. The first read sends a GET with a Range
// header, and every read carries If-Range with the validator seen at Open (a
// strong ETag, else Last-Modified). If the file changed in between, reads
// fail with an error that matches [ErrChanged] and [io/fs.ErrInvalid]. A read
// whose body is cut off part-way is retried once from where it stopped, with
// the same If-Range, so the two parts never come from different versions.
//
// Sequential reads are served from a read-ahead buffer of 256 KiB by default.
// A server that ignores Range and answers 200 gets its body read and thrown
// away up to the offset, which is allowed for offsets up to 1 MiB. A read
// further in fails with an error that matches [errors.ErrUnsupported]. A
// multistatus reply or a Changes call may hold 100000 entries by default.
//
// # Incremental sync
//
// [FS.Changes] asks a collection what changed since a sync token, using the
// sync-collection report of RFC 6578. It costs time in proportion to the
// change, not the collection size, so an indexer can rescan a large library
// quickly. The server must advertise the report in DAV:supported-report-set;
// otherwise Changes returns [ErrSyncUnsupported] and the caller lists the
// collection instead. Apache mod_dav and nginx do not support the report;
// SabreDAV, Nextcloud and ownCloud do. The package is tested against the
// davtest fake server only, because no real server with the report runs in
// the integration setup.
//
// Tokens belong to one collection, and a change deeper in the tree does not
// have to change the parent's token, so a full incremental scan makes one
// call per directory.
//
// # Watching
//
// [FS.Watch] implements [github.com/BeatGlow/fs.Watcher] by polling
// [FS.Changes] every Options.WatchInterval (default 10s). It reports created,
// modified and removed members of one directory. A rename shows up as a
// removal plus a creation, and a lost sync token as a rescan. A server
// without sync-collection gives an error that matches [errors.ErrUnsupported].
//
// # Authentication
//
// A 401 challenge is answered with Bearer, Digest or Basic, in that order of
// preference. Digest offers SHA-512/256, SHA-256 and MD5, and prefers them in
// that order. MD5 is the algorithm of a challenge that names none, and a server
// that offers only MD5 gets it. Under GODEBUG=fips140=only, where Go refuses
// MD5, the client skips MD5 challenges: a server must offer a SHA-2 algorithm,
// Basic or Bearer, or authentication fails as unsupported.
//
// Once a request that carried credentials gets any answer other than 401, the
// client sends the same credentials, Basic included, with every later request
// to that origin without waiting for a challenge.
//
// # Versions
//
// [github.com/BeatGlow/fs.IdentityInfo.Version] of a file is its ETag as the
// server sent it. ETags are only comparable within one server: two servers, or
// one server reached under two names, can give the same file different tokens.
//
// # Errors
//
// Failures are [*io/fs.PathError] values. A server status is reported as an
// [*Error] that matches [io/fs.ErrNotExist] (404, 410), [io/fs.ErrPermission]
// (401, 403) or [errors.ErrUnsupported] (405, 501).
//
// # URLs
//
// The registered opener accepts
//
//	webdavs://host[:port]/path/?retrytimeout=30s&maxconns=4
//
// The schemes "http" and "https" are accepted too, as aliases of "webdav" and
// "webdavs" when passed to [Dial].
//
// Each [Options] field with a url tag has a query parameter of that name.
// Unknown and repeated parameters are errors. A password in the URL is used
// as a static credential when the caller passes no credentials provider.
// Settings that could weaken security (TLS configuration, insecure Basic and
// Bearer, proxy) are not available from a URL.
//
// # Options
//
// Every [Options] field also has a With function, for example [WithTimeouts] or
// [WithTLSConfig]. [Dial] and [github.com/BeatGlow/fs.Open] accept them next to
// [github.com/BeatGlow/fs.WithCredentials] and
// [github.com/BeatGlow/fs.WithLogger], which this package does not duplicate.
// The precedence is the defaults, then the URL query, then the With options in
// the order given.
//
// # State
//
// With [github.com/BeatGlow/fs.WithStateFunc] the function hears the state of
// the server as the last request saw it. This package keeps no connection, so
// there is no reconnecting state. Opening reports connecting, then connected
// (or the state the failure implies, then closed). After that every request
// reports its final outcome once, retries and redirects included: any HTTP
// answer is connected, except a 401 that authentication could not resolve
// (auth-required); an untrusted certificate is trust-required; a failure to
// reach the server, a timeout and a body cut off for good are unreachable.
// A request the caller cancelled reports nothing. [FS.Ping] sends an OPTIONS request for the collection. Close reports closed
// once.
//
// # Logging
//
// Without [github.com/BeatGlow/fs.WithLogger] nothing is logged. With it, the
// package logs protocol events at Debug and warnings ([WithInsecure],
// [WithInsecureAuth]) at Warn. Logs never contain passwords, tokens or URL
// userinfo.
package webdav
