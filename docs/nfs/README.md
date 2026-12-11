# NFS standards reference

Reference material for building a pure-Go, read-only, unprivileged NFS client
for `github.com/BeatGlow/fs`. All documents are plain-text RFCs downloaded from
<https://www.rfc-editor.org/> (redistributable under the IETF Trust license).
Errata for any RFC: `https://www.rfc-editor.org/errata/rfcNNNN`.

Priority column: **P1** = needed for a read-only client, **P2** = needed for a
specific feature (Kerberos, TLS, NFSv3 fallback), **P3** = background.

## `rpc/` — ONC RPC, XDR and RPC security (shared by v3 and v4)

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [4506](rpc/rfc4506.txt) | XDR: External Data Representation Standard | Internet Std, 2006 | P1 | Wire encoding for everything. |
| [5531](rpc/rfc5531.txt) | RPC: Remote Procedure Call Protocol Specification Version 2 | Draft Std, 2009 | P1 | Call/reply messages, AUTH_SYS (App. A), record marking over TCP (§11). Updated by 9289. |
| [5665](rpc/rfc5665.txt) | RPC Network Identifiers and Universal Address Formats | PS, 2010 | P2 | netid/uaddr strings (v4 `fs_locations`, rpcbind). |
| [9289](rpc/rfc9289.txt) | Towards Remote Procedure Call Encryption by Default | PS, 2022 | P2 | RPC-over-TLS (`AUTH_TLS` probe, STARTTLS-style). |
| [2203](rpc/rfc2203.txt) | RPCSEC_GSS Protocol Specification | PS, 1997 | P2 | Kerberos/GSS flavor. Updated by 5403. |
| [5403](rpc/rfc5403.txt) | RPCSEC_GSS Version 2 | PS, 2009 | P3 | Channel bindings. Updated by 7861. |
| [7861](rpc/rfc7861.txt) | Remote Procedure Call (RPC) Security Version 3 | PS, 2016 | P3 | RPCSEC_GSSv3 (labels, compound auth). |
| [2743](rpc/rfc2743.txt) | GSS-API Version 2, Update 1 | PS, 2000 | P2 | Abstract API used by RPCSEC_GSS. |
| [4121](rpc/rfc4121.txt) | Kerberos V5 GSS-API Mechanism: Version 2 | PS, 2005 | P2 | Token formats for krb5/krb5i/krb5p. |
| [4120](rpc/rfc4120.txt) | The Kerberos Network Authentication Service (V5) | PS, 2005 | P2 | Ticket acquisition (many later updates; see index). |

## `v4/` — NFS version 4.0 / 4.1 / 4.2

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [7530](v4/rfc7530.txt) | NFS Version 4 Protocol (4.0) | PS, 2015 | P1 | Obsoletes 3530/3010. Updated by 7931, 8587. Anonymous-stateid READ needs no client ID. |
| [7531](v4/rfc7531.txt) | NFSv4.0 XDR Description | PS, 2015 | P1 | Extracted to `xdr/nfs4_prot.x`. |
| [7931](v4/rfc7931.txt) | NFSv4.0 Migration: Specification Update | PS, 2016 | P3 | Client ID / migration semantics. |
| [8587](v4/rfc8587.txt) | NFS Version 4.0 Trunking Update | PS, 2019 | P3 | |
| [8881](v4/rfc8881.txt) | NFS Version 4 Minor Version 1 Protocol (4.1) | PS, 2020 | P1 | Obsoletes 5661. Sessions: EXCHANGE_ID, CREATE_SESSION, SEQUENCE. |
| [5662](v4/rfc5662.txt) | NFSv4.1 XDR Description | PS, 2010 | P1 | Extracted to `xdr/nfs4_1_prot.x`. Still current (8881 did not replace it). |
| [7862](v4/rfc7862.txt) | NFS Version 4 Minor Version 2 Protocol (4.2) | PS, 2016 | P2 | READ_PLUS, SEEK, etc. Updated by 8178. |
| [7863](v4/rfc7863.txt) | NFSv4.2 XDR Description | PS, 2016 | P2 | Extracted to `xdr/nfs4_2_prot.x`. |
| [8178](v4/rfc8178.txt) | Rules for NFSv4 Extensions and Minor Versions | PS, 2017 | P2 | How optional features are detected/negotiated. |
| [2624](v4/rfc2624.txt) | NFS Version 4 Design Considerations | Info, 1999 | P3 | Rationale. |

## `v4-extensions/` — NFSv4 extensions and deployment

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [8276](v4-extensions/rfc8276.txt) | File System Extended Attributes in NFSv4 | PS, 2017 | P3 | GETXATTR/LISTXATTRS (read-only subset). XDR in `xdr/xattr_prot.x`. |
| [9754](v4-extensions/rfc9754.txt) | Extensions for Opening and Delegating Files in NFSv4.2 | PS, 2025 | P3 | XDR in `xdr/rfc9754_open_deleg.x`. |
| [8275](v4-extensions/rfc8275.txt) | Inheritable NFSv4 ACEs Overriding the Umask | PS, 2017 | P3 | Write-side; listed for completeness. |
| [6641](v4-extensions/rfc6641.txt) | Using DNS SRV to Specify a Global File Namespace with NFSv4 | PS, 2012 | P3 | `_nfs-domainroot._tcp` SRV lookups. |
| [8000](v4-extensions/rfc8000.txt) | Requirements for NFSv4 Multi-Domain Namespace Deployment | PS, 2016 | P3 | owner/group `user@domain` mapping. |
| [7204](v4-extensions/rfc7204.txt) | Requirements for Labeled NFS | Info, 2014 | P3 | Security labels (4.2 `sec_label`). |

## `v3/` — NFS version 3 (and the protocols it depends on)

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [1813](v3/rfc1813.txt) | NFS Version 3 Protocol Specification | Info, 1995 | P1 (v3) | Includes MOUNT v3 (App. I) and NLM v4 (App. II). XDR extracted to `xdr/nfs3_prot.x`, `xdr/mount3_prot.x`, `xdr/nlm4_prot.x`. |
| [1833](v3/rfc1833.txt) | Binding Protocols for ONC RPC Version 2 | PS, 1995 | P1 (v3) | Portmapper v2 / rpcbind v3–4: v3 clients must look up the MOUNT port. Updated by 5665. Portmapper XDR in `xdr/portmap_prot.x`. |
| [1094](v3/rfc1094.txt) | NFS: Network File System Protocol Specification (v2) | Info, 1989 | P3 | Base that 1813 refers to. |
| [2623](v3/rfc2623.txt) | NFS v2/v3 Security Issues and Use of RPCSEC_GSS and Kerberos V5 | PS, 1999 | P2 | Also documents the privileged-port ("secure") convention. |
| [2224](v3/rfc2224.txt) | NFS URL Scheme | Info, 1997 | P1 | `nfs://server[:port]/path` syntax; basis for our `fs.Open("nfs://…")`. |
| [2054](v3/rfc2054.txt) | WebNFS Client Specification | Info, 1996 | P3 | Public filehandle, multi-component LOOKUP. |
| [2055](v3/rfc2055.txt) | WebNFS Server Specification | Info, 1996 | P3 | |
| [2755](v3/rfc2755.txt) | Security Negotiation for WebNFS | Info, 2000 | P3 | Precursor of NFSv4 SECINFO. |

## `xdr/` — machine-readable protocol definitions

| File | Source | How produced |
|---|---|---|
| `nfs4_prot.x` | RFC 7531 | Official `///` extraction recipe from the RFC. |
| `nfs4_1_prot.x` | RFC 5662 | Official `///` extraction. |
| `nfs4_2_prot.x` | RFC 7863 | Official `///` extraction. |
| `xattr_prot.x`, `rfc9754_open_deleg.x`, `rfc8275_umask.x` | RFC 8276, 9754, 8275 | `///` extraction (fragments that extend the 4.2 XDR). |
| `rpcsec_gss_v2.x`, `rpcsec_gss_v3.x` | RFC 5403, 7861 | `///` extraction. |
| `rpc_prot.x` | RFC 5531 §8–9, App. A | Heuristic extraction of the RPC message and AUTH_SYS types. |
| `nfs3_prot.x`, `mount3_prot.x`, `nlm4_prot.x` | RFC 1813 | Heuristic extraction. **Review before use.** `FSINFOargs` (an RFC typo) renamed to `FSINFO3args`. In `mount3_prot.x`, `case MNT_OK` (an RFC typo) is `MNT3_OK`, and the `mountlist`, `groups` and `exports` typedefs of pointers became optional fields (`mountbody *ml_next`), as RFC 4506 writes linked lists. NLM v4 appendix only gives v4 data types; procedures are described in prose and XNFS. |
| `portmap_prot.x` | RFC 1833 §3 | Heuristic extraction. The RFC writes `struct *pmaplist`, which is not valid RPC language; here `pmaplist` is a plain struct with `pmaplist *next`. rpcbind v3/v4 (§2) is not extracted. |

## Not included (and why)

- **Obsolete RFCs:** 3010, 3530 (→ 7530); 5661 (→ 8881); 1057, 1831 (→ 5531); 1014, 1832 (→ 4506); 1510 (→ 4120).
- **pNFS layout types** (out of scope for a plain read-only client; a client need not request layouts): 5663, 5664, 6688, 8154, 8434, 8435, 9561, 9737, 9766.
- **RPC-over-RDMA:** 5532, 5666/8166, 5667/8267, 8167, 8797 — TCP only.
- **Federated FS admin/NSDB:** 5716, 7532, 7533 — server-side administration.
- **Legacy auth:** 2695 (AUTH_DH/AUTH_KERB4), 1964 (Kerberos GSS v1 mech; superseded in practice by 4121), 2847 (LIPKEY/SPKM, never deployed).
- **General dependencies** cited by the specs but not NFS-specific: UTF-8 (3629), stringprep/IDNA (3454, 3490–3492, 5890–5891), URI (3986), DNS/SRV (1034/1035, 2782), TLS (8446), TCP (9293).

## Non-RFC specifications (linked, not copied)

- **The Open Group, *Protocols for Interworking: XNFS, Version 3W* (C702, 1998)** —
  <https://pubs.opengroup.org/onlinepubs/9629799/toc.htm>. Normative for NLM v1–v4
  procedures, NSM (Network Status Monitor, program 100024), and MOUNT v1/v3 details.
  Cited by RFC 1813 and RFC 7530 as `[X/OpenNFS]`/`[xnfs]`. Copyright The Open Group,
  all rights reserved, so it is not mirrored here. Only relevant for NFSv3 locking.

## How this set was assembled

1. Searched the RFC Editor index (`rfc-index.xml`) for titles matching NFS, Network
   File System, RPC/RPCSEC/ONC, XDR and pNFS, and followed `obsoleted-by` / `updated-by`.
2. Swept the references sections of every downloaded RFC (roots: 1813, 7530, 8881,
   7862, 5531) for cited RFCs and Internet-Drafts, and triaged each (above).
3. Snapshot date: 2026-12-08. Internet-Drafts were not collected; check
   <https://datatracker.ietf.org/wg/nfsv4/documents/> for in-progress work
   (e.g. NFSv4.1/4.0 bis documents) before relying on details marked by errata.
