# UPnP AV standards reference

Reference material for a pure-Go, read-only UPnP AV / DLNA MediaServer client
for `github.com/BeatGlow/fs` (`upnp://`).

## Licensing: these documents are not redistributable

The UPnP Forum documents are copyrighted and their notices prohibit copying and
distribution:

- Device Architecture 2.0 (Open Connectivity Foundation, 2020): "Copying or
  other form of reproduction and/or distribution of these works are strictly
  prohibited." Content published before 2015-02-20 stays under the UPnP Bylaws
  and Forum Membership Agreement, which grant rights to members only.
- Device Architecture 1.0/1.1 (2000/2008): "All rights reserved", see the old
  upnp.org copyright page.
- AV standardized DCPs (MediaServer:4, ContentDirectory:4, ConnectionManager:3,
  AV Architecture): "UPnP Forum Members have rights and licenses ... to use
  and reproduce the Standardized DCP in UPnP Compliant Devices", provided as
  is. No licence is granted to non-members to redistribute.
- XSD schema files: "for informational use only"; the DCP text is normative.
  Same copyright, same conclusion.

Conclusion: the PDFs and schema bundles are **not committed**. `.gitignore`
excludes them, [`SHA256SUMS`](SHA256SUMS) pins the exact files, and
[`scripts/fetch-upnp-docs.sh`](../../scripts/fetch-upnp-docs.sh) downloads them
from openconnectivity.org / upnp.org and verifies the hashes. Run it once per
checkout. Reading them for a clean-room implementation is fine. Copying text,
tables or schema files into this repository is not; write our own prose and our
own test XML.

Committed: only [`soap/NOTE-SOAP-20000508.html`](soap/NOTE-SOAP-20000508.html),
the W3C Note (W3C document licence: unmodified copies may be distributed with
the notice), and this README.

Priority: **P1** = needed for a read-only client, **P2** = feature or
compatibility, **P3** = background.

## `da/`: Device Architecture

| Document | Date | Pri | Notes |
|---|---|---|---|
| `UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf` | 2020-04-17 | P1 | SSDP, device and service description, SOAP control, GENA eventing. [Source](https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v2.0-20200417.pdf). |
| `UPnP-arch-DeviceArchitecture-v1.1.pdf` | 2008-10-15 | P1 | Nearly all media servers implement 1.0 or 1.1. Where 2.0 differs (SSDP header names, `CONFIGID`, IPv6, `SEARCHPORT.UPNP.ORG`), a client must accept both. [Source](https://upnp.org/specs/arch/UPnP-arch-DeviceArchitecture-v1.1.pdf). |
| `UPnPDA10_20000613.pdf` | 2000-06-13 | P3 | UDA 1.0, for old servers. [Source](https://upnp.org/specs/arch/UPnPDA10_20000613.pdf). |
| `draft-leach-uuids-guids-00.txt` | 1998 | P3 | UUID format behind the `uuid:` UDN. Local only. RFC 9562 supersedes it for the format. |

## `av/`: MediaServer and ContentDirectory

| Document | Date | Pri | Notes |
|---|---|---|---|
| `UPnP-av-ContentDirectory-v4-Service-20150630.pdf` | 2015-06-30 | P1 | Browse, Search, GetSystemUpdateID, GetSearchCapabilities, GetSortCapabilities, SystemUpdateID and ContainerUpdateIDs events, DIDL-Lite properties (Annex B), Tracking Changes option (`upnp:containerUpdateID`). Backward compatible with CDS:1 to :3, so one parser covers old servers. |
| `UPnP-av-MediaServer-v4-Device-20130331.pdf` | 2013-03-31 | P1 | Device template: required services ContentDirectory and ConnectionManager. |
| `UPnP-av-ConnectionManager-v3-Service-20130331.pdf` | 2013-03-31 | P2 | GetProtocolInfo, and the `protocolInfo` string grammar (`protocol:network:contentFormat:additionalInfo`) that `res@protocolInfo` reuses. |
| `UPnP-av-AVArchitecture-v2-20130331.pdf` | 2013-03-31 | P2 | How the AV services fit together. |
| `UPnP-av-AVDataStructureTemplate-v1-20130331.pdf` | 2013-03-31 | P3 | Notation used by the AV DCPs. |

Sources: all five come from the OCF bundle
<https://openconnectivity.org/upnp-specs/upnpresources.zip> (69 MB) under
`standardizeddcps/MediaServer_4 and  MediaRenderer_3/`. The older upnp.org
links for these documents redirect or no longer resolve reliably.

## `schemas/`: XML schemas and sample XML (local only)

| File | Pri | Notes |
|---|---|---|
| `UPnP-av-SchemaFiles-20150630.zip` → `xsd/` | P1 | `didl-lite.xsd`, `upnp.xsd`, `av.xsd`, `cds-event.xsd`, `avs.xsd`. Informational; the DCP text is normative and the schemas under-specify ordering and occurrence. |
| `UPnP-av-TestFiles-20150630.zip` → `ex/` | P2 | Device and service description XML (`MediaServer4.xml`, `ConnectionManager3.xml`) for fake-server fixtures. Write our own fixtures instead of copying these into the repository. |

## `soap/`

| Document | Pri | Notes |
|---|---|---|
| [`NOTE-SOAP-20000508.html`](soap/NOTE-SOAP-20000508.html) | P1 | SOAP 1.1. UPnP control uses only the HTTP binding with RPC-style bodies and `UPnPError` in the fault detail (see the UDA control chapter). |

## Not included (and why)

- **DLNA Guidelines** (ANSI/CTA-2006, IEC 62481). Paid membership. The DLNA
  organization dissolved in 2017 and its licensing passed to Spirespark. No public
  copy is licensed for download, and none is in this folder. DLNA adds
  `DLNA.ORG_PN` (profile), `DLNA.ORG_OP` (operations: time-seek and byte-range
  flags), `DLNA.ORG_CI` (converted) and `DLNA.ORG_FLAGS` (a 32-hex-digit
  capability bitfield) inside the fourth field of `protocolInfo`, plus HTTP
  headers `transferMode.dlna.org` and `contentFeatures.dlna.org`. The generic
  fourth-field grammar is in ConnectionManager:3. The DLNA-specific values are
  known from public vendor documentation and server behavior, not a normative
  source. We use them in only two ways: ignore unknown parameters, and read
  `DLNA.ORG_OP` byte-seek bit as a hint. Range support is always probed by the
  `Accept-Ranges` response header and a `206` reply, never taken on faith.
- **Other DCPs in the bundle** (MediaRenderer, AVTransport, RenderingControl,
  ScheduledRecording, Internet Gateway, etc.): playback control and unrelated
  devices. Not needed for a read-only browser.
- **UPnP+ / OCF device bridging** (Cloud, IoT): out of scope.
- **ContentDirectory writes** (CreateObject, UpdateObject, DestroyObject,
  ImportResource, transfers): the library is read-only.

## How this set was assembled

1. Read the OCF UPnP resources page
   <https://openconnectivity.org/developer/specifications/upnp-resources/upnp/>
   and followed its links: the DA 2.0 PDF and the resource bundle.
2. Took the MediaServer:4 / ContentDirectory:4 / ConnectionManager:3 /
   AV Architecture / schema set from the bundle. DA 1.0 and 1.1 come from the
   old upnp.org spec URLs, which still serve PDFs.
3. SOAP 1.1 from the W3C Note archive.
4. Snapshot date: 2026-12-08. Hashes are in `SHA256SUMS`.
