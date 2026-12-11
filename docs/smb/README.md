# SMB standards reference

Reference material for a pure-Go, read-only, unprivileged SMB 2/3 client for
`github.com/BeatGlow/fs`. Three kinds of sources:

- **IETF RFCs** live at the top of `docs/` or in `../nfs/rpc/` (see
  [`../README.md`](../README.md)), because other protocols share them. They are
  plain text from <https://www.rfc-editor.org/>, redistributable under the IETF
  Trust license, and committed.
- **Microsoft Open Specifications** in `ms/`, PDFs from learn.microsoft.com's
  "Published Version" links. They are **not committed**; see [Licensing](#licensing).
  Run `scripts/fetch-smb-specs.sh` to download them and verify the SHA-256 in
  [`ms/MANIFEST.sha256`](ms/MANIFEST.sha256). PDFs are git-ignored.
- **The Open Group C706** (DCE 1.1 RPC) in `opengroup/`, fetched and checked the
  same way against [`opengroup/MANIFEST.sha256`](opengroup/MANIFEST.sha256), also
  not committed.

Priority column: **P1** = needed for a read-only client, **P2** = needed for a
specific feature (extra auth, share listing, DFS), **P3** = background.

## `ms/`: Microsoft Open Specifications

Landing pages: `https://learn.microsoft.com/en-us/openspecs/windows_protocols/<spec>/`
(lower-case spec name, e.g. `ms-smb2`).

| Spec | Title | Version | Size | Pri | Notes |
|---|---|---|---|---|---|
| [MS-SMB2](ms/MS-SMB2-260714.pdf) | Server Message Block (SMB) Protocol Versions 2 and 3 | 2026-07-14, 499 pp | 11.7 MB | P1 | The protocol. Dialects 2.0.2 to 3.1.1, negotiate contexts, signing, encryption, key derivation (§3.1.4.2), pre-auth integrity. Compression, RDMA (MS-SMBD), QUIC and multichannel are out of scope. |
| [MS-FSCC](ms/MS-FSCC-250610.pdf) | File System Control Codes | 2025-06-10, 243 pp | 7.2 MB | P1 | Information classes: FileIdBothDirectoryInformation, FileNetworkOpenInformation, FileStandardInformation, FileAllInformation, FileFsSizeInformation; file attributes, reparse tags. |
| [MS-ERREF](ms/MS-ERREF-211116.pdf) | Windows Error Codes | 2021-11-16, 497 pp | 10.2 MB | P1 | NTSTATUS table (§2.3). Only a few dozen codes matter. |
| [MS-DTYP](ms/MS-DTYP-231212.pdf) | Windows Data Types | 2023-12-12, 154 pp | 4.4 MB | P1 | FILETIME, GUID, UTF-16LE strings, SID. SECURITY_DESCRIPTOR is only needed if we read ACLs (we don't). |
| [MS-NLMP](ms/MS-NLMP-260330.pdf) | NT LAN Manager (NTLM) Authentication Protocol | 2026-03-30, 99 pp | 3.0 MB | P1 | NTLMv2 (§3.3.2), session key, MIC, key exchange. NTLMv1/LM are out of scope. |
| [MS-SPNG](ms/MS-SPNG-260714.pdf) | SPNEGO Extension | 2026-07-14, 33 pp | 1.2 MB | P1 | Deviations from RFC 4178 that Windows servers expect (mechListMIC, NegHints, MS OIDs). |
| [MS-SRVS](ms/MS-SRVS-240916.pdf) | Server Service Remote Protocol | 2024-09-16 | 5.6 MB | P3 | `NetrShareEnum`. See decision below. |
| [MS-DFSC](ms/MS-DFSC-240916.pdf) | DFS: Referral Protocol | 2024-09-16 | 2.5 MB | P3 | `FSCTL_DFS_GET_REFERRALS`. See decision below. |
| [MS-RPCE](ms/MS-RPCE-240729.pdf) | Remote Procedure Call Protocol Extensions | 2024-07-29, 179 pp | 5.1 MB | P3 | DCE/RPC over the `\PIPE\srvsvc` named pipe. Only needed for share enumeration. |

Dated URLs for MS-SRVS and MS-DFSC return an unreadable IRM-protected stub, so the
script fetches the undated URL for those two (the content is the 2024-09-16 release).

## `opengroup/`: The Open Group

| Spec | Title | Version | Size | Pri | Notes |
|---|---|---|---|---|---|
| [C706](opengroup/C706.pdf) | DCE 1.1: Remote Procedure Call | October 1997, 748 pp | 2.1 MB | P2 | Base of MS-RPCE, which does not repeat it. Share listing needs chapter 11 (connection-oriented protocol machines, including bind), §12.6 (connection-oriented PDUs) and chapter 14 (NDR). Fetched from <https://pubs.opengroup.org/onlinepubs/9629399/toc.pdf> by `scripts/fetch-smb-specs.sh` and checked against [`opengroup/MANIFEST.sha256`](opengroup/MANIFEST.sha256); not committed. |

## RFCs

| RFC | Title | Pri | Notes |
|---|---|---|---|
| [4178](../rfc4178.txt) | The Simple and Protected GSS-API Negotiation Mechanism (SPNEGO) | P1 | NegTokenInit/NegTokenResp ASN.1 (DER), read and written by hand. |
| [2743](../nfs/rpc/rfc2743.txt) | GSS-API Version 2, Update 1 | P2 | Initial context token framing (`0x60` + OID) used by SPNEGO. Kerberos only. |
| [4121](../nfs/rpc/rfc4121.txt) | Kerberos V5 GSS-API Mechanism: Version 2 | P3 | Kerberos is out of scope for the first release. |
| [4493](../rfc4493.txt) | The AES-CMAC Algorithm | P1 | SMB 3.x signing. Not in the Go standard library or `x/crypto`. We write it over `crypto/aes`. |
| [3610](../rfc3610.txt) | Counter with CBC-MAC (CCM) | P1 | SMB 3.x AES-CCM encryption. Not in the standard library or `x/crypto`; we write it over `crypto/aes`. |
| [2104](../rfc2104.txt) | HMAC | P1 | SMB 2.x signing (HMAC-SHA256), NTLMv2 (HMAC-MD5), KDF PRF. `crypto/hmac`. |

## Links only (not copied)

| Source | Use | Why a link |
|---|---|---|
| NIST SP 800-108, *Recommendation for Key Derivation Using Pseudorandom Functions*, <https://csrc.nist.gov/publications/detail/sp/800-108/final> | KDF in counter mode with HMAC-SHA256, used by MS-SMB2 §3.1.4.2 for signing, encryption and application keys. The MS-SMB2 text states the exact inputs (label, context, `L`), so the NIST document is a cross-check only. | NIST publications are US-government works, so they are copyable, but the SMB2 text is self-contained and we keep the repo small. |
| NIST SP 800-38D, GCM and GMAC, <https://csrc.nist.gov/publications/detail/sp/800-38d/final> | AES-GCM encryption and AES-GMAC signing (3.1.1). Go's `crypto/cipher.NewGCM` implements it. | Same. |
| NIST SP 800-38C, CCM, <https://csrc.nist.gov/publications/detail/sp/800-38c/final> | Background for RFC 3610. | Same. |
| NIST SP 800-38B, CMAC, <https://csrc.nist.gov/publications/detail/sp/800-38b/final> | Background for RFC 4493 (AES-CMAC, SMB 3.x signing). | Same. |
| FIPS 180-4 (SHA-256/512), FIPS 197 (AES) | Provided by the standard library. | Background. |
| [MS-SMB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb/) (SMB 1 / CIFS) | Not implemented. | Out of scope; SMB1 is deprecated and insecure. |
| [MS-AUTHSOD](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-authsod/), [MS-KILE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/) | Authentication overview and Microsoft Kerberos. | Only for a later Kerberos phase. |
| [MS-SMBD](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smbd/) | SMB over RDMA. | Out of scope (TCP only). |

## Decisions on optional specs

- **Share enumeration (MS-SRVS / MS-RPCE): in the first release** (decided
  2026-12-10). Discovery hands out server URLs
  without a share (`smb://nas/`), and those must list their shares.
  `NetrShareEnum` needs a tree connect to `IPC$`, an open of `\PIPE\srvsvc` and
  DCE/RPC BIND plus REQUEST with NDR marshalling, specified in C706 and
  MS-RPCE.
- **DFS (MS-DFSC): not in the first release.** The client reports
  `STATUS_PATH_NOT_COVERED` and `SMB2_SHARE_CAP_DFS` as a clear `Error`. A later
  phase can add referrals via `IOCTL FSCTL_DFS_GET_REFERRALS`.
- **Kerberos (RFC 4121, 4120, MS-KILE): out of scope at first.** It needs a KDC
  client, ticket caches and time sync, and `x/crypto` has no Kerberos. NTLMv2
  covers workgroup/NAS shares, the target. Revisit after the first release.

## Known gaps

Found on 2026-12-10 while checking the fetched PDFs. C706,
the other gap found then, was added on the same day. Fetching anything for the gap
below needs the maintainer's approval first.

- **SMB 3.x crypto test vectors.** MS-SMB2 gives the inputs for key derivation,
  signing and encryption (§3.1.4.1 to §3.1.4.3) but no worked values; §4 has
  protocol walkthroughs only. Without an independent source, the KDF, CMAC
  signing and CCM nonce layout are checked only against RFC vectors for the
  primitives and against Samba.

## Reading the PDFs

Extract text into a scratch directory outside the repository, never into the
repository. `pdftotext` (poppler) works; on macOS without it, a few lines of
Swift over PDFKit (`PDFDocument(url:)`, `page(at:).string`) do the same.

## Not included (and why)

- **MS-SMB (SMB 1/CIFS), MS-CIFS:** insecure and deprecated; we do not negotiate SMB1.
- **MS-SMBD (RDMA), MS-SMB2 multichannel, QUIC (RFC 9000), compression (LZNT1/LZ77/Pattern_V1):** not needed over a LAN TCP link.
- **MS-DFSNM, MS-FSA, MS-FSSC, MS-SWN, MS-FSRVP, MS-NRPC:** server-side semantics, DFS namespace admin, or domain logon.
- **General dependencies:** UTF-16 (via `unicode/utf16`), TCP, DNS, UUID (RFC 4122), NetBIOS (RFC 1001/1002; only 2.x servers on port 139, not supported).

## Licensing

The Microsoft PDFs carry the *Intellectual Property Rights Notice for Open
Specifications Documentation* (reproduced at the start of each spec, and on the
learn.microsoft.com landing pages). Relevant terms:

- **Copyrights:** "you can make copies of it in order to develop implementations of the technologies described in this documentation and can distribute portions of it in your implementations that use these technologies or in your documentation as necessary to properly document the implementation." Schemas, IDLs and code samples may be distributed with or without modification.
- **Patents:** no license is granted by the notice. Where a document is covered by the Microsoft Open Specifications Promise or the Community Promise, the Promise applies (we did not verify which of these specs are in scope of the Promise; check the Patent Map before shipping). Written licenses: iplg@microsoft.com.
- **No trade secrets, trademarks not licensed.**

**Conclusion:** the notice allows copying *to develop implementations* and
distributing *portions* of the documents. It does not clearly grant a right to
republish the complete documents in a public repository. We therefore do **not**
commit the PDFs. We store the exact URLs and SHA-256 hashes
(`ms/MANIFEST.sha256`, `scripts/fetch-smb-specs.sh`), and each contributor
fetches their own copy. If legal review later confirms redistribution, remove the
`.gitignore` entry. This is a project reading of the notice, not legal advice.

C706 is "All rights reserved" by The Open Group, with no permission to reproduce it.
The Open Group publishes it free to read, so it is handled like the Microsoft PDFs: URL
and SHA-256 in the repository, a copy fetched by each contributor.

The RFCs are covered by the IETF Trust Legal Provisions and can be redistributed.

## How this set was assembled

1. Read the learn.microsoft.com landing page of each spec. Each lists dated "Published Version" PDFs (plus `-diff` and `-errata` variants) and an undated latest URL on `winprotocoldocs-bhdugrdyduf5h2e4.b02.azurefd.net`. We took the newest dated clean PDF.
2. Followed MS-SMB2's normative references (§1.2.1): RFC 2104, 2743, 4178, 4493, MS-DTYP, MS-ERREF, MS-FSCC, MS-NLMP, MS-SPNG, SP 800-108. The AES-CCM/GCM references in §1.2 (RFC 4309, 5084, 4543) are CMS/IPsec profiles; the algorithms themselves are in RFC 3610 and SP 800-38D, which we use instead.
3. Verified every PDF opens (`pdftotext`) and recorded sizes and hashes.
4. Snapshot date: 2026-12-08. Re-check the landing pages for newer releases before relying on details of a revision.
