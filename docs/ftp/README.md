# FTP standards reference

Reference material for a pure-Go, read-only FTP/FTPS client for `github.com/beatglow/fs`.
All RFCs are plain text from <https://www.rfc-editor.org/>. Errata for any
RFC: `https://www.rfc-editor.org/errata/rfcNNNN`.

Priority column: **P1** = needed for a read-only client, **P2** = needed for a
specific feature (TLS, IPv6, virtual hosts), **P3** = background.

## `core/`: base protocol

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [959](core/rfc959.txt) | File Transfer Protocol | Internet Std, 1985 | P1 | Commands, reply codes, passive mode (`PASV`), `REST`, `RETR`, `LIST`, `NLST`, `TYPE`, `QUIT`. Updated by 2228, 2640, 2773, 3659, 5797, 7151. |
| [1123](core/rfc1123.txt) | Requirements for Internet Hosts: Application and Support | Internet Std, 1989 | P1 | §4 covers FTP: required behavior, `PASV` reply parsing, Telnet end-of-line, `LIST` expectations. Only §4 matters here. |
| [5797](core/rfc5797.txt) | FTP Command and Extension Registry | PS, 2010 | P3 | Defines the IANA registry (copy in `registry/`) and the FEAT codes. |

## `extensions/`: negotiation and feature extensions

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [3659](extensions/rfc3659.txt) | Extensions to FTP | PS, 2007 | P1 | `MLST`/`MLSD` machine-readable listings and facts (`type`, `size`, `modify`, `unique`, `perm`), `SIZE`, `MDTM`, `REST STREAM`. |
| [2389](extensions/rfc2389.txt) | Feature negotiation mechanism for FTP | PS, 1998 | P1 | `FEAT`, `OPTS`. |
| [2428](extensions/rfc2428.txt) | FTP Extensions for IPv6 and NATs | PS, 1998 | P1 | `EPSV` (preferred), `EPRT` (active mode, not used). |
| [2640](extensions/rfc2640.txt) | Internationalization of FTP | PS, 1999 | P1 | UTF-8 pathnames, `OPTS UTF8 ON`, `LANG`. |
| [2228](extensions/rfc2228.txt) | FTP Security Extensions | PS, 1997 | P2 | `AUTH`, `PBSZ`, `PROT`, `CCC`. Framework that 4217 profiles. Only the TLS profile is implemented. |
| [7151](extensions/rfc7151.txt) | FTP HOST Command for Virtual Hosts | PS, 2014 | P2 | `HOST`, sent before login on shared servers. |

## `security/`: TLS and threat model

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [4217](security/rfc4217.txt) | Securing FTP with TLS | PS, 2005 | P1 | Explicit `AUTH TLS`, `PBSZ 0`, `PROT P`; data-channel handling, session reuse. Updated by 8996. Implicit FTPS (port 990) is a deployment convention not defined here. |
| [2577](security/rfc2577.txt) | FTP Security Considerations | Info, 1999 | P1 | Bounce attacks, passive-address validation, brute-force limits. |
| [8996](../rfc8996.txt) | Deprecating TLS 1.0 and TLS 1.1 | BCP, 2021 | P2 | Shared reference at the top of `docs/`. Updates 4217: TLS 1.2 is the floor. |

## `registry/`

| File | Source | Notes |
|---|---|---|
| [ftp-commands-extensions.xhtml](registry/ftp-commands-extensions.xhtml) | <https://www.iana.org/assignments/ftp-commands-extensions/> | IANA FTP Commands and Extensions registry, snapshot 2026-12-08. The CSV export returned 404, so the page is stored as served. Lists each command, its FEAT code, and the defining RFC. |

## Facts that shape the client

- Implicit FTPS (TLS from the first byte, usually port 990) has no RFC. Treat
  it as "TLS handshake first, then ordinary FTP", with `PROT P` assumed.
- RFC 959 does not define a directory listing format. `LIST` output is
  server-specific, which is why RFC 3659 `MLSD` exists and why fallback parsing
  is best effort.
- RFC 3659 defines restart for stream mode only (`REST` with a byte offset),
  which is the basis for range reads.
- RFC 2428 `EPSV` reply carries only a port (`|||port|`); the client reuses the
  control connection's peer address. This sidesteps most passive-address
  rewriting problems.

## Shared references

- [`../rfc3986.txt`](../rfc3986.txt): URI syntax for `ftp://` and `ftps://` URLs.
- [`../iana-service-names-port-numbers.csv`](../iana-service-names-port-numbers.csv): default ports (ftp 21, ftps 990).
- [`../rfc8996.txt`](../rfc8996.txt): TLS 1.0/1.1 deprecation.

## Licensing

RFCs are distributed under the IETF Trust license (older RFCs such as 959 and
1123 predate it and carry no restriction on verbatim copies, and the RFC Editor
publishes them for unmodified redistribution). The IANA registry is public
domain data (IANA registries are CC0). Files are stored unmodified.

## Not included (and why)

- **Obsolete or superseded RFCs:** none of the downloaded RFCs is obsoleted. RFC 1123 is partly superseded elsewhere (5321, 2181 and others update unrelated sections).
- **RFC 2773** (encryption using KEA, experimental) and **RFC 2228 mechanisms** other than TLS: unused in practice.
- **RFC 1545, 1639** (`LPRT`/`LPSV`): historic, replaced by 2428.
- **RFC 6384** (FTP64, the `ALGS` command, cited by the IANA registry): NAT64 application layer gateways, out of scope.
- **Active mode** (`PORT`, `EPRT`): we only dial out. Defined in 959 and 2428, not planned.
- **Write commands** (`STOR`, `APPE`, `DELE`, `MKD`, `RNFR` ...): the library is read-only.
- **General dependencies:** Telnet (854), TCP (793/9293), TLS 1.2/1.3 (5246, 8446), UTF-8 (3629), URI (3986, shared copy in `docs/`), IPv6 (2373 and successors), ABNF (2234/4234/5234), HTTP/1.1 for HOST context (2616), SNI (6066).
- **FTP drafts:** the `ftpext` working group is closed, and extensions such as `RANG`, `HASH` and `XCRC` exist only as expired drafts or vendor conventions. They are not mirrored.

## How this set was assembled

1. Downloaded the requested RFCs from `www.rfc-editor.org`; status and
   `obsoleted-by` / `updated-by` came from
   `https://www.rfc-editor.org/rfc/rfcNNNN.json`. Following `updated-by` added
   5797 (registry) and 8996 (TLS floor). 2773 was reviewed and skipped.
2. Swept the references of every downloaded RFC for cited RFCs and triaged
   them (above).
3. Snapshot date: 2026-12-08.
