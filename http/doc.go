// Package http implements a file system over web server directory listings.
//
// The file system is read-only. A URL that ends in "/" is a directory, found by
// parsing the listing the server produces. Any other URL is a file, read with
// GET and Range requests.
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
//
// No standard defines a listing. The package understands nginx
// (autoindex_format json, xml and html), Apache mod_autoindex, lighttpd
// mod_dirlisting (HTML and ?json), Caddy's file_server browse (JSON and
// HTML), IIS directory browsing, LiteSpeed autoindex and, as a fallback, any
// HTML page of links to children of the directory: relative, path-absolute,
// or full URLs on the page's own scheme, host and port. The parsers are best-effort: a server that hides entries, sorts
// them oddly or truncates the page looks like a smaller directory.
//
// # Opening
//
// Both http and https URLs are registered with the [github.com/BeatGlow/fs]
// registry:
//
//	fsys, err := fs.Open(ctx, "https://mirror.example.org/pub/?format=json&tz=Europe/Amsterdam")
//
// The query parameters are the url tags of [Options], and the URL path is the
// directory to serve. [Dial] takes the same URL and treats it as [fs.Open]
// does; settings are [Option] values such as [WithTimeouts], which apply after
// the query in the order given. Passwords belong in an [fs.CredentialsProvider]
// ([fs.WithCredentials], for [Dial] and [fs.Open] alike), which is called only
// when the server asks for a login. [fs.WithLogger] turns logging on: without
// it nothing is logged.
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
// A request the caller cancelled reports nothing. [FS.Ping] sends a HEAD request for the served directory. Close reports closed
// once.
//
// # What a listing does not say
//
//   - HTML listings carry times at minute precision and without a zone;
//     [Options.HTMLTimeZone] names the zone. Sizes in HTML may be rounded
//     ("1.2K"), and some pages show none; [Attr.SizeExact] says whether a size
//     can be trusted. Stat and Open give exact values from the server's
//     headers. [Options.StatMissing] makes DirEntry.Info fetch them, at the
//     cost of one HEAD request per file. [fs.EntryInfoContext] sends that
//     request under a context.
//   - A directory has no size, modification time, change token or file ID.
//     Files have no file ID, permissions or symlink information.
//   - Entries that nginx calls "other" are hidden.
//   - Names that are not valid UTF-8, contain a slash or NUL, or exceed 1 KiB
//     are dropped.
//
// # Reading
//
// File content comes from Range requests. The ETag, or else Last-Modified,
// seen when the file was opened guards every later read, so a file that
// changes mid-read fails with [ErrChanged] instead of returning a mix of
// versions. A read cut off part-way through its body is retried once from
// where it stopped, under the same guard; a file with no ETag or
// Last-Modified is not retried. A server that ignores Range can serve reads in
// the first megabyte; beyond that reads fail with [ErrRangeUnsupported].
//
// Redirects stay on the same origin and never downgrade https to http.
// Listings are read under [Options.MaxListingBytes] and [Options.MaxEntries].
package http
