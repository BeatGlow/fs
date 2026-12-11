# HTTP directory index reference

Reference material for a small read-only client that treats an ordinary web server's
directory listing as a file system (`http://` and `https://` in `github.com/BeatGlow/fs`). No standard
defines directory listings over HTTP. Each server invents its own page, so this folder holds
the HTTP specs the client depends on (by link) and notes on the listing formats of the common
servers.

## HTTP RFCs (not duplicated)

The HTTP RFCs are shared references and live in [`../`](../README.md). Do not copy them here.

| RFC | Title | Pri | Used for |
|---|---|---|---|
| [9110](../rfc9110.txt) | HTTP Semantics | P1 | HEAD, GET, Range (§14), `If-Match`, ETag and `Last-Modified`, redirects (§15.4), `Retry-After`, `Accept` negotiation. |
| [9112](../rfc9112.txt) | HTTP/1.1 | P2 | Connection reuse and chunked coding. |
| [9111](../rfc9111.txt) | HTTP Caching | P3 | Intermediary behavior. |
| [3986](../rfc3986.txt) | URI: Generic Syntax | P1 | Resolving and percent-decoding `href` values from HTML listings. |
| [7617](../rfc7617.txt) | Basic authentication | P1 | Optional credentials. |
| [7616](../rfc7616.txt) | Digest authentication | P2 | Optional credentials (shared `internal/httpx` code). |
| [6750](../rfc6750.txt) | Bearer tokens | P2 | Optional credentials. |

## HTML

The HTML Living Standard is too large to mirror and its license differs. Linked only:

- <https://html.spec.whatwg.org/multipage/parsing.html>: the tokenizer and tree construction
  rules that `golang.org/x/net/html` implements. Read this when a listing page parses oddly.
- <https://html.spec.whatwg.org/multipage/text-level-semantics.html#the-a-element>: the `a`
  element and `href` attribute.

## Autoindex formats (non-standard)

| Server | Module | Formats | Pri | Reference |
|---|---|---|---|---|
| nginx | `ngx_http_autoindex_module` | HTML (default), `xml`, `json`, `jsonp` (`autoindex_format`, since 1.7.9) | P1 (json), P2 (xml), P2 (html) | `autoindex/SOURCES.sha256` (URL and hash only) |
| Apache httpd | `mod_autoindex` | HTML only (table or preformatted). No JSON | P2 | [`autoindex/apache-mod_autoindex.html`](autoindex/apache-mod_autoindex.html) |
| lighttpd | `mod_dirlisting` | HTML; JSON with `?json` from 1.4.79 (1.4.74 sends `{[...]}`) | P2 | `autoindex/SOURCES.sha256` (URL and hash only) |
| Caddy | `file_server browse` | HTML; JSON when the request sends `Accept: application/json` | P3 | <https://caddyserver.com/docs/caddyfile/directives/file_server> (link only, not fetched) |
| nginx | `ngx_http_dav_module` | Not a listing format. Listed because nginx without `dav_ext` cannot do PROPFIND, so nginx is an autoindex server, not a WebDAV one | P3 | `autoindex/SOURCES.sha256` |
| LiteSpeed, OpenLiteSpeed | autoindex (`autoIndex 1` in the virtual host's `index` block) | HTML only: a `<table id="table-content">` with name, time and size cells, each with a `data-sort` value. 1.9 builds it natively and marks rows `class="entry"`; 1.7 to 1.9.0 use a PHP script (`/_autoindex/default.php`) with absolute hrefs | P3 | none; `real_litespeed*.html` are captures from OpenLiteSpeed 1.9.5, 1.9.0 and 1.8.4 |
| IIS | directory browsing (`directoryBrowse`) | HTML only: a `<pre>` whose lines end in `<br>`, with the date, time and size (or `<dir>`) before each link, in the server's locale | P3 | none; `real_iis.html` and `real_iis_files.html` are captures from servers, the other `iis*.html` follow its form |

IIS writes dates in the server's locale. The parser reads the en-US forms (`12/11/2026  5:30 PM`,
`Friday, December 11, 2026 5:30 PM` with `LongDate`, AM and PM in any case) and a 24-hour clock
after a numeric date with the year first (`2026-12-11 17:30`) or last (`11.12.2026 17:30`,
`11/12/2026 17:30:09`). A year-last date with a 24-hour clock is read day first, and month first
when that gives a month over 12. A 24-hour line counts only on a page already known to be IIS (by
its `[To Parent Directory]` link, its title `host - /path/`, or an earlier line) or before `<dir>`,
because the same text follows links in other listings. Other date forms leave the time unknown and
keep the name and size. An empty root, with no parent link and no lines, is recognized by its title.

LiteSpeed's cell text is to the minute, in the server's zone, and its size is in rounded-up kilobytes
(`4k`). The `data-sort` values hold more: the time in Unix seconds (a directory's is 50 years of 365
days less than its time) and the size in bytes. 1.9.5 gives the file's length there, so the parser
marks it exact. The PHP script's value is the disk space the file takes when that exceeds its length (a
13-byte file reads as 4096), so rows without `class="entry"` are marked inexact and `Stat` asks the
server. Both forms leave out dotfiles and special files, and the 1.9 page skips a name that is not valid
UTF-8. The vendor's apt repository carries 1.9.5 for Debian 11 to 13 and Ubuntu 22.04 and 24.04, and
1.9.0 for Ubuntu 20.04; neither distribution's own archive packages it.

Other servers a user may meet (Python `http.server`, Go `http.FileServer`, S3 website endpoints,
Apache `IndexOptions` variants) get the generic HTML fallback.

The generic fallback, like every HTML flavor, takes a link as an entry when it names a direct child
of the listed directory: a relative link (`song.flac`, `./sub/`), a path-absolute one under the
directory's path (`/music/song.flac`), or a full or scheme-relative URL with the page's own scheme,
host and port (`http://host/music/song.flac`), default ports counting as equal. Links with userinfo,
another origin, a query or a fragment are never entries, so a script that links through itself
(`index.php?dir=sub`, `download.php?file=song.flac`) yields no entries and is not read.

A header or readme the admin adds (Apache `HeaderName` and `ReadmeName`, lighttpd `show-header` and
`show-readme`, nginx `add_before_body` and `add_after_body`, IIS and Caddy templates) is arbitrary
HTML and may hold its own `<pre>`, `<table>`, `<ul>` or `<ol>` of links; custom listing templates
(Caddy's `browse` template, nginx fancyindex themes) often list files in a `<ul>`. The parser reads
the block with a listing marker (Apache's `indexlist` table, sort links or icons, lighttpd's
`class="n"` cells, IIS's parent link and lines), else the one with the most links that carry a time
or size, else the one with the most links, the earlier one on a tie. A header that imitates a
listing, with dates and sizes and more rows than the directory, can still win. Caddy answers the
client's JSON request whatever its template, so a templated Caddy is read in full unless HTML is
forced.

### What the vendor documentation says

- **nginx:** `autoindex_format html | xml | json | jsonp`. For JSONP the callback name is the
  `callback` request argument, and an empty value gives plain JSON. `autoindex_exact_size`
  and `autoindex_localtime` apply to the HTML format only. The XML output can be post-processed by
  the xslt module.
- **lighttpd:** `?json` produces JSON from 1.4.79 (the vendor page says 1.4.72; 1.4.74's output is not valid JSON). `dir-listing.hide-dotfiles`, `exclude`,
  `show-readme`, `sort` (1.4.74), `cache` (1.4.60) and encoding options change what appears.
- **Apache:** `IndexOptions` (FancyIndexing, HTMLTable, SuppressColumnSorting, NameWidth,
  SuppressLastModified, SuppressSize, ...) changes the page layout. Column sorting uses
  query strings of the form `?C=N;O=D`. `IndexIgnore` hides entries.

### Field shapes the client will parse (from observed server output, not in the vendor pages)

The vendor pages do not spell out the JSON and XML schemas. The plan treats the following as
a working hypothesis and captures real output from the Docker servers as golden test data
before the parsers are finalized.

| Format | Shape |
|---|---|
| nginx JSON | Array of objects with `name`, `type` (`file`, `directory`, `other`), `mtime` (HTTP-date, UTC) and `size` (files only). |
| nginx XML | `<list>` of `<file mtime="..." size="...">name</file>`, `<directory mtime="...">name</directory>`, `<other>`. |
| nginx HTML | `<pre>` block: `<a href="name">name</a>`, then mtime as `02-Jan-2006 15:04` and size in bytes, or rounded (`1.2K`) when `autoindex_exact_size off`. Long names are truncated in the link text, so use `href`. Directories end with `/` and have size `-`. |
| Apache HTML | Table or `<pre>`: icon `alt` text (`[DIR]`), link, `Last modified` as `2006-01-02 15:04`, size as `1.2K` or bytes, description. |
| lighttpd HTML | `<table summary="Directory Listing">` with cells `class="n"` (link), `"m"` (mtime as `2006-Jan-02 15:04:05`, in the server's local zone), `"s"` (size as `0.1K` to `1.2G`, one decimal, so rounded: 1 byte shows as `0.1K`) and `"t"` (MIME type, or `Directory`). Since 1.4.79 the size cell also has `data-value="<bytes>"`, which the parser reads as the exact size. Only that table's rows are entries, so the header and readme around it add none. 1.4.74 ends every href with a slash, files too, so the type cell tells directories from files. Dot files are hidden unless `dir-listing.hide-dotfiles = "disable"`. Captured from 1.4.55 to 1.4.85. |
| lighttpd JSON | `?json`: array of `name`, `type` (`file`, `dir`), `size` (4096 for a directory) and `mtime` (epoch seconds). 1.4.69 and earlier answer with the HTML page, 1.4.74 with `{[...]}`, which is not JSON, so the client falls back to HTML. From 1.4.79 the bytes 0x80 to 0x9F of a name are written as `\u00XX`, which splits UTF-8 characters such as `日本`; the parser puts them back together. |

## Licensing conclusion

- The nginx.org pages end with "© F5, Inc. All rights reserved" and the lighttpd wiki page
  states no license, so neither is redistributed. `autoindex/SOURCES.sha256` records each URL
  and the SHA-256 of the page as fetched on 2026-12-08, so a later reader can tell when a page
  changed.
- The Apache page is licensed under the Apache License 2.0 (footer of the page) and is stored
  as fetched.
- Only documentation pages were fetched. No server source code was read.

## How this set was assembled

1. Fetched the module documentation pages for nginx (autoindex, dav), Apache (mod_autoindex)
   and lighttpd (mod_dirlisting) with `curl` on 2026-12-08, hashed them, and deleted the copies
   whose license does not permit redistribution.
2. Linked the HTTP RFCs in `docs/` instead of duplicating them. The RFC status and
   `updated-by` checks are recorded in `../webdav/README.md` and `../README.md`.
3. Recorded the HTML Living Standard as links only.
