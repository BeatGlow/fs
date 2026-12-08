# WebDAV and HTTP standards reference

Reference material for a pure-Go, read-only WebDAV client for `personal/fs`
(`webdav://` and `webdavs://`). The HTTP layer is Go's `net/http`, so the HTTP
RFCs here are for behavior we rely on (ranges, conditional requests, redirects,
authentication), not for reimplementation. Protocol layers above HTTP
(WebDAV XML, sync-collection, Digest) are written clean-room from these files.
`docs/http/` and `docs/s3/` link to the HTTP RFCs in this folder instead of
copying them.

All documents are plain-text RFCs downloaded from <https://www.rfc-editor.org/>
(redistributable under the IETF Trust license). Errata for any RFC:
`https://www.rfc-editor.org/errata/rfcNNNN`.

Priority column: **P1** = needed for the read-only client, **P2** = needed for a
specific feature (Digest, sync, quota, bearer tokens), **P3** = background.

## WebDAV

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [4918](rfc4918.txt) | HTTP Extensions for Web Distributed Authoring and Versioning (WebDAV) | PS, 2007 | P1 | Obsoletes 2518. Updated by 5689 (MKCOL only, write side). PROPFIND (§9.1), multistatus (§13), live properties (§15), `DAV:` header classes (§10.1), Depth (§10.2). |
| [6578](rfc6578.txt) | Collection Synchronization for WebDAV | PS, 2012 | P2 | `sync-collection` REPORT and `sync-token`. Detection is through `DAV:supported-report-set` (§3.2), not the `DAV` header. |
| [4331](rfc4331.txt) | Quota and Size Properties for DAV Collections | PS, 2006 | P3 | `quota-used-bytes` and `quota-available-bytes`. Optional display property. |
| [8144](rfc8144.txt) | Use of the Prefer Header Field in WebDAV | PS, 2017 | P2 | `Prefer: return=minimal` shrinks PROPFIND replies by dropping 404 propstats. Updates 7240. |
| [7240](rfc7240.txt) | Prefer Header for HTTP | PS, 2014 | P2 | Base for 8144. Updated by 8144. |

## HTTP (shared with `docs/http` and `docs/s3`)

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [9110](rfc9110.txt) | HTTP Semantics | Internet Std, 2022 | P1 | Obsoletes 2818, 7230 to 7235, 7538, 7615, 7694. Range (§14), conditional requests (§13), redirects (§15.4), auth framework (§11), HTTP-date (§5.6.7), Retry-After (§10.2.3). |
| [9111](rfc9111.txt) | HTTP Caching | Internet Std, 2022 | P3 | We bypass caches (`Cache-Control: no-cache` on listings); read for intermediary behavior. |
| [9112](rfc9112.txt) | HTTP/1.1 | Internet Std, 2022 | P2 | Wire format, chunked coding, connection reuse. Updated by 9931. |
| [9931](rfc9931.txt) | Security Considerations for Optimistic Protocol Transitions in HTTP/1.1 | PS, 2026 | P3 | Updates 9112 and 9298. Found while checking `updated-by`. |
| [3986](rfc3986.txt) | URI: Generic Syntax | Internet Std, 2005 | P1 | Percent-encoding and reference resolution for `href` values. Updated by 7320, 8820 (URI design guidance, not fetched). |
| [6265](rfc6265.txt) | HTTP State Management Mechanism | PS, 2011 | P3 | Cookies. We keep no cookie jar by default; some gateways need one. |

## Authentication

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [7617](rfc7617.txt) | The 'Basic' HTTP Authentication Scheme | PS, 2015 | P1 | Obsoletes part of 2617. Only over TLS by default. |
| [7616](rfc7616.txt) | HTTP Digest Access Authentication | PS, 2015 | P2 | Obsoletes part of 2617. MD5 and SHA-256, `qop=auth`, `nc` counter. We skip `auth-int`. |
| [6750](rfc6750.txt) | OAuth 2.0 Bearer Token Usage | PS, 2012 | P2 | `Authorization: Bearer`. Updated by 8996 (TLS 1.0/1.1 deprecation) and 9700 (OAuth security BCP). Neither is fetched. |

## Supporting specifications

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [3339](rfc3339.txt) | Date and Time on the Internet: Timestamps | PS, 2002 | P3 | Format of `DAV:creationdate`. Updated by 9557 (not fetched). |
| [3629](rfc3629.txt) | UTF-8 | Internet Std, 2003 | P3 | Names in `href` and `displayname`. |
| [5234](rfc5234.txt) | ABNF | Internet Std, 2008 | P3 | Reading the grammar in the HTTP RFCs. Updated by 7405. |
| [8174](rfc8174.txt) | Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words | BCP, 2017 | P3 | MUST/SHOULD interpretation. |

## Evaluated and excluded

These are downloaded because the task asked for them, but the client does not
implement them.

| RFC | Title | Pri | Why excluded |
|---|---|---|---|
| [5323](rfc5323.txt) | WebDAV SEARCH | P3 | Server-side query. Servers that support it are rare, and indexing happens client-side. Revisit only if a server needs it for huge trees. |
| [3253](rfc3253.txt) | Versioning Extensions to WebDAV (DeltaV) | P3 | Version control. We only borrow the `DAV:supported-report-set` and `REPORT` definitions that 6578 builds on (§3.1.5 and §3.6). |
| [5689](rfc5689.txt) | Extended MKCOL for WebDAV | P3 | Write side (creates collections). Updates 4918. |

## Not included (and why)

- **Obsolete RFCs:** 2518 (to 4918); 2616, 7230 to 7235, 2818 (to 9110/9112); 7234 (to 9111); 2617 (to 7616/7617); 2396, 1808 (to 3986).
- **WebDAV extensions for writing or other domains:** 3744 (ACL), 3648 (ordered collections), 5842 (BIND), 5995 (POST to add members), 5789 (PATCH), 4791 (CalDAV), 6352 (CardDAV), 6638 (CalDAV scheduling). A read-only file client does not use them.
- **General dependencies:** TLS 8446, HTTP/2 9113 and HTTP/3 9114 (handled by `net/http` and `crypto/tls`), UUID 4122, charset and language 2277, 2781, XML media types 3023, 2291.

## Non-RFC references (linked, not copied)

- **Nextcloud and ownCloud WebDAV extensions** (`oc:fileid`, `oc:size`, `oc:permissions`,
  `nc:` properties, ETag propagation up the tree):
  <https://docs.nextcloud.com/server/latest/developer_manual/client_apis/WebDAV/basic.html>.
  Non-standard. We use `oc:fileid` only as an optional property.
- **SabreDAV** (the server library behind Nextcloud): <https://sabre.io/dav/>. Documents what
  its sync-collection supports.
- **Apache `mod_dav`**: <https://httpd.apache.org/docs/2.4/mod/mod_dav.html>. Test server.
- **nginx `ngx_http_dav_module`**: <https://nginx.org/en/docs/http/ngx_http_dav_module.html>. It
  implements write methods only. PROPFIND needs the third-party module
  `nginx-dav-ext-module` (<https://github.com/arut/nginx-dav-ext-module>). Read its README
  for directives, not its source.
- Their pages are third-party documentation under their own terms, so only the links are
  recorded here.

## Observations from the RFCs that shape the plan

- RFC 6578 §3.2 says servers advertise `sync-collection` in the
  `DAV:supported-report-set` property of a collection. The `DAV` header from OPTIONS lists
  compliance classes only (`1`, `2`, `3`, `access-control`, `calendar-access`, ...). The
  client therefore needs a PROPFIND for `supported-report-set` to detect sync support.
- Sync tokens are per collection. `DAV:sync-level` may be `1` or `infinite`, and servers
  may support only `1`.
- RFC 8144 `return=minimal` is optional, so the client must still handle 404 propstats.

## How this set was assembled

1. Downloaded the RFCs named in the task from `https://www.rfc-editor.org/rfc/rfcNNNN.txt`
   and checked each one's `obsoleted-by`, `updated-by`, `obsoletes` and `updates` in
   `https://www.rfc-editor.org/rfc/rfcNNNN.json`. That check found 9931 (updates 9112), 5689
   (updates 4918), 8144 (updates 7240), 8996 and 9700 (update 6750), 9557 (updates 3339).
2. Swept the references sections of 4918, 6578, 4331, 8144, 9111 and 9112 for cited RFCs and
   triaged each (tables above). 3339, 3629, 5234, 8174, 9931 and 6265 were added from the sweep.
3. Snapshot date: 2026-12-08. Internet-Drafts were not collected. Check
   <https://datatracker.ietf.org/wg/httpbis/documents/> and the datatracker for new WebDAV drafts
   before relying on details marked by errata.
