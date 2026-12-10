# Discovery standards reference

Reference material for `github.com/BeatGlow/fs/discover`: finding shares and servers on
the local network so the user can pick one. SSDP is part of the UPnP Device
Architecture and lives in [`docs/upnp`](../upnp/README.md); it is not copied
here.

All RFCs are plain text from <https://www.rfc-editor.org/> (IETF Trust
licence, redistributable). The DNS RFCs (1034, 1035, 2181, 2782, 6335) and the
IANA registry are shared with other protocols and live at the top of `docs/`
(see [`../README.md`](../README.md)); the table links to them. HTTP and URI
RFCs are also at the top level and are linked, not copied. Priority: **P1** = needed, **P2** = feature,
**P3** = background. Errata: `https://www.rfc-editor.org/errata/rfcNNNN`.

## `rfc/`

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [6762](rfc/rfc6762.txt) | Multicast DNS | PS, 2013 | P1 | Port 5353, 224.0.0.251 / ff02::fb, query and response rules, known-answer suppression (§7.1), duplicate suppression, TTL and cache refresh at 80/85/90/95% (§5.2), goodbye records (TTL 0), unicast-response bit (QU), `.local`. |
| [6763](rfc/rfc6763.txt) | DNS-Based Service Discovery | PS, 2013 | P1 | `_service._proto.local` PTR to instance, SRV, TXT; TXT key=value rules (§6); `_services._dns-sd._udp` meta-query (§9); subtypes (§7.1). |
| [1001](rfc/rfc1001.txt) | NetBIOS over TCP/UDP: Concepts and Methods | Std 19, 1987 | P2 | NetBIOS name service concepts; node types; why name queries are broadcast. |
| [1002](rfc/rfc1002.txt) | NetBIOS over TCP/UDP: Detailed Specifications | Std 19, 1987 | P1 | NBNS packet format (§4.2), first-level name encoding (§4.1), NODE STATUS request/response (§4.2.17-18) on UDP 137. Used read-only for SMB host discovery. |
| [1035](../rfc1035.txt) | Domain Names: Implementation and Specification | Std 13, 1987 | P1 | Message format and name compression. Also read RFC 1034 for concepts. |
| [1034](../rfc1034.txt) | Domain Names: Concepts and Facilities | Std 13, 1987 | P3 | Background. |
| [2782](../rfc2782.txt) | A DNS RR for specifying the location of services (DNS SRV) | PS, 2000 | P1 | SRV rdata: priority, weight, port, target. |
| [2181](../rfc2181.txt) | Clarifications to the DNS Specification | PS, 1997 | P2 | RRset and TTL rules that RFC 6762 relies on (TTL is 31 bit, case-insensitive name compare). |
| [6335](../rfc6335.txt) | IANA Procedures for Service Names and Port Numbers | BCP 165, 2011 | P2 | Service name syntax (15 chars, `[a-z0-9-]`), which names are registered. |
| [8766](rfc/rfc8766.txt) | Discovery Proxy for Multicast DNS-Based Service Discovery | PS, 2020 | P3 | Reference. A proxy can answer unicast DNS-SD for a remote link. Out of scope for the first release, but a unicast DNS-SD browse of a configured domain is a possible later feature. |

## IANA registry (shared)

The service-names and port-numbers registry is the shared copy
[`../iana-service-names-port-numbers.csv`](../iana-service-names-port-numbers.csv)
(IANA, <https://www.iana.org/assignments/service-names-port-numbers/>). The
rows we need:


| Service type | Port | Registered TXT keys | Meaning for us |
|---|---|---|---|
| `_smb._tcp` | none registered (445 in practice) | `u`, `p`, `path` | SMB file server. Port 445 is `microsoft-ds`. |
| `_nfs._tcp` | 2049 | `path` | NFS export or server. Maps to `nfs://`. |
| `_webdav._tcp`, `_webdavs._tcp` | none | `u`, `p`, `path` | WebDAV over HTTP / HTTPS. |
| `_sftp-ssh._tcp` | none | `u`, `p`, `path` | SFTP. |
| `_ftp._tcp` | 21 | `u`, `p`, `path` | FTP. |
| `_adisk._tcp` | none | `sys`, `dkN` | Apple Time Capsule / AFP disk advertisement; `dkN` names share volumes. Hint for `_afpovertcp._tcp` and `_smb._tcp` hosts. |
| `_device-info._tcp` | none | `model` (not in the registry, convention) | "Not a service type". Companion record that carries the host model. Never browsed for its own sake. |
| `_afpovertcp._tcp` | 548 | `u`, `p`, `path` | AFP. Listed so the UI can show it. We have no AFP backend. |
| `_ssdp` / `_mdns` / `_ws-discovery` | 1900 / 5353 / 3702 | | The port numbers for the other discovery protocols below. |

Passwords in TXT (`p=`) are registered but must never be used or logged.

## `ws-discovery/`: candidate, decision below

| Document | Pri | Notes |
|---|---|---|
| [`wsdd-discovery-1.1-spec-os.pdf`](ws-discovery/wsdd-discovery-1.1-spec-os.pdf) | P3 | OASIS Web Services Dynamic Discovery 1.1 (Standard, 2009-07-01). Source: <https://docs.oasis-open.org/ws-dd/discovery/1.1/os/wsdd-discovery-1.1-spec-os.pdf>. OASIS notice: the document "may be copied and furnished to others ... in whole or in part, without restriction of any kind, provided that the above copyright notice and this section are included", but may not be modified. Redistribution is allowed, so the file is committed unmodified. |

WS-Discovery is a UDP multicast protocol (239.255.255.250 and ff02::c, port
3702, SOAP-over-UDP, `Probe`/`ProbeMatches`/`Hello`/`Bye`). Windows 10 and
later hide SMB1 and NetBIOS browsing and publish themselves through the
Function Discovery Resource Publication service using WS-Discovery with
device type `pub:Computer`. Samba hosts do the same via `wsdd`. The Microsoft
extension for `pub:Computer` is documented by Microsoft separately and is not part of the
OASIS text.

**Decision:** not in scope for the first release; Phase 4 of the plan
reserves it as an optional, off-by-default probe. Reasons: the Windows
profile is a Microsoft extension we cannot read from the OASIS document, the
result is a host name and not a share, and the user can type a Windows host
name directly. Revisit if users ask for Windows host browsing.

## Not included (and why)

- **SSDP**: defined in the UPnP Device Architecture. See `docs/upnp/da`.
  The UDA PDFs there are the single copy.
- **NetBIOS name service and browsing** (RFC 1001/1002, MS-BRWS): legacy;
  needs privileged-looking UDP 137/138 behaviour and SMB1. Not planned.
- **Apple's mDNSResponder behavior docs and Bonjour Overview**: not RFCs, not
  needed. RFC 6762/6763 are normative.
- **DNS Push (RFC 8765) and DNS-SD over unicast (RFC 7558 requirements)**:
  relevant only with a discovery proxy. Deferred with RFC 8766.
- **DNS libraries' source**: `golang.org/x/net/dns/dnsmessage` is used as a
  dependency, per the plan. The clean-room rule applies to protocol layers, and
  this package is allowed by AGENTS.md. We read only its public documentation.

## How this set was assembled

1. Fetched the RFCs named in the task from the RFC Editor, plus RFC 1034 and
   2181 because RFC 6762 and 1035 cite them for rules we need.
2. Used the shared IANA registry copy at the top of `docs/` for service names.
3. Fetched the OASIS WS-Discovery 1.1 PDF (the HTML twin was dropped to avoid
   storing two copies).
4. Snapshot date: 2026-12-08. Hashes are in `SHA256SUMS`.

## WS-Discovery 2005/04 and Windows publication metadata

Windows and Samba `wsdd` answer the April 2005 WS-Discovery dialect more often than OASIS 1.1, so
the `wsd` backend sends both.

| Document | Where | Notes |
|---|---|---|
| WS-Discovery, April 2005 (BEA, Canon, Intel, Microsoft, webMethods) | [`ws-discovery/ws-discovery-2005-04.pdf`](ws-discovery/ws-discovery-2005-04.pdf), from <http://specs.xmlsoap.org/ws/2005/04/discovery/ws-discovery.pdf> | Namespace `http://schemas.xmlsoap.org/ws/2005/04/discovery`. The copyright notice permits copying and distribution, so it is committed. |
| [MS-PBSD] Publication Services Data Structure | Link only: <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pbsd/>, PDF sha256 `c6a072352a0c84b71c767960c3730cf0e9697c5171afa427ba510ec6f0420b44` | Defines the `pub:Computer` metadata (`NAME/Workgroup:WG`, `NAME/Domain:DOM`) and the namespace `http://schemas.microsoft.com/windows/pub/2005/07`. Microsoft Open Specifications notice, same as `docs/smb`: not redistributed here. |
