// Package http reads a web server's directory listing as a read-only file
// system. A URL that ends in "/" is a directory, found by parsing the
// listing the server produces; any other URL is a file, read with plain GET
// and Range requests.
//
// No standard defines a listing. The package understands nginx
// (autoindex_format json, xml and html), Apache mod_autoindex, lighttpd
// mod_dirlisting and, as a fallback, any HTML page of links to children of the
// directory. The parsers are best-effort. A server that hides entries, sorts
// them oddly or truncates the page looks like a smaller directory.
//
// The package is named http and imports net/http as nethttp.
//
// # Opening
//
// Both http and https URLs are registered with the personal/fs registry:
//
//	fsys, err := fs.Open(ctx, "https://mirror.example.org/pub/?format=json&tz=Europe/Amsterdam")
//
// The query parameters are the url tags of [Options]. The URL path is the
// directory to serve. [Dial] takes the same URL without parameters and an
// *Options.
//
// # Limits of what a listing says
//
//   - HTML listings carry times at minute precision and without a zone;
//     [Options.HTMLTimeZone] names the zone. Sizes in HTML may be rounded
//     ("1.2K"); [Attr.SizeExact] says which. Opening a file or calling Stat
//     on it gives the exact values from the server's headers.
//   - A directory has no size, no modification time, no change token and no
//     file ID. Files have no
//     file ID, no permissions and no symlink information.
//   - Entries a server calls "other" (nginx) are hidden.
//   - Names that are not valid UTF-8, contain a slash or NUL, or exceed 1 KiB
//     are dropped.
//
// File content is fetched with Range requests. The ETag, or else
// Last-Modified, seen when the file was opened guards every later read, so a
// file that changes mid-read fails with [ErrChanged] instead of returning a
// mix of versions.
package http
