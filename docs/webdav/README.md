# WebDAV and HTTP standards reference

Reference material for a pure-Go, read-only WebDAV client for `github.com/beatglow/fs`
(`webdav://` and `webdavs://`). The HTTP layer is Go's `net/http`, so the HTTP
RFCs here are for behavior we rely on (ranges, conditional requests, redirects,
authentication), not for reimplementation. Protocol layers above HTTP
(WebDAV XML, sync-collection, Digest) are written clean-room from these files.
The HTTP, auth and URI RFCs are shared with other protocols and live in `docs/`.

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
| [8144](rfc8144.txt) | Use of the Prefer Header Field in WebDAV | PS, 2017 | P2 | `Prefer: return=minimal` shrinks PROPFIND replies by dropping 404 propstats. Updates 7240 (in `docs/`). |

## Shared references

These serve WebDAV, the HTTP index, S3 and other protocols, so they live in `docs/`
(see [`../README.md`](../README.md)) and are linked from here, not copied.

| Topic | Files | Pri | What WebDAV takes from it |
|---|---|---|---|
| HTTP | [9110](../rfc9110.txt), [9112](../rfc9112.txt), [9111](../rfc9111.txt), [9931](../rfc9931.txt) | P1 (9110), P2 (9112), P3 | Ranges, conditional requests, redirects, auth framework, HTTP-date, Retry-After. We bypass caches. |
| URI | [3986](../rfc3986.txt) | P1 | Percent-encoding and reference resolution for `href` values. Updated by 7320 and 8820 (not fetched). |
| Basic, Digest, Bearer | [7617](../rfc7617.txt) (P1), [7616](../rfc7616.txt) (P2), [6750](../rfc6750.txt) (P2) | | Credentials. Digest: MD5 and SHA-256, `qop=auth`, `nc`; no `auth-int`. |
| Prefer | [7240](../rfc7240.txt) | P2 | Base for 8144 above. |
| Timestamps, UTF-8, ABNF, key words, cookies | [3339](../rfc3339.txt), [3629](../rfc3629.txt), [5234](../rfc5234.txt), [8174](../rfc8174.txt), [6265](../rfc6265.txt) | P3 | `DAV:creationdate`, names, reading grammars. |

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

1. Downloaded the RFCs named (shared ones went to `docs/` after the repo rule on shared references) in the task from `https://www.rfc-editor.org/rfc/rfcNNNN.txt`
   and checked each one's `obsoleted-by`, `updated-by`, `obsoletes` and `updates` in
   `https://www.rfc-editor.org/rfc/rfcNNNN.json`. That check found 9931 (updates 9112), 5689
   (updates 4918), 8144 (updates 7240), 8996 and 9700 (update 6750), 9557 (updates 3339).
2. Swept the references sections of 4918, 6578, 4331, 8144, 9111 and 9112 for cited RFCs and
   triaged each (tables above). 3339, 3629, 5234, 8174, 9931 and 6265 were added from the sweep.
3. Snapshot date: 2026-12-08. Internet-Drafts were not collected. Check
   <https://datatracker.ietf.org/wg/httpbis/documents/> and the datatracker for new WebDAV drafts
   before relying on details marked by errata.
