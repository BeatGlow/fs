# Documentation

| Path | Contents |
|---|---|
| [`go-style.md`](go-style.md) | Go style rules for this repo (extract of the Google Go Style Guide) |
| [`nfs/`](nfs/) | NFS v3/v4.x, ONC RPC and XDR specifications |
| [`upnp/`](upnp/) | UPnP AV / DLNA MediaServer specs (links and hashes; not redistributable) |
| [`discovery/`](discovery/) | mDNS, DNS-SD, WS-Discovery (LAN service discovery) |
| `<protocol>/` | Specifications for one protocol (SMB, WebDAV, SFTP, ...) |

## Shared references

References used by more than one protocol live here, at the top of `docs/`,
and protocol folders link to them instead of keeping copies.

| File | Source | Used for |
|---|---|---|
| [`iana-service-names-port-numbers.csv`](iana-service-names-port-numbers.csv) | IANA Service Name and Transport Protocol Port Number Registry, <https://www.iana.org/assignments/service-names-port-numbers/>, retrieved 2026-12-08 | Default ports (nfs 2049, microsoft-ds 445, ssh 22, ftp 21, ftps 990, http 80, https 443, ssdp 1900, mdns 5353) and DNS-SD service names |
| [`rfc3986.txt`](rfc3986.txt) | RFC 3986, Uniform Resource Identifier (URI): Generic Syntax | Parsing every `scheme://` URL passed to `fs.Open` |
| [`rfc1034.txt`](rfc1034.txt) | RFC 1034, Domain Names: Concepts and Facilities | DNS background for SRV/mDNS and NFS (`discovery`, `nfs`) |
| [`rfc1035.txt`](rfc1035.txt) | RFC 1035, Domain Names: Implementation and Specification | DNS message format and name compression (`discovery`, NFS) |
| [`rfc2181.txt`](rfc2181.txt) | RFC 2181, Clarifications to the DNS Specification | RRset and TTL rules cited by RFC 6762 |
| [`rfc2782.txt`](rfc2782.txt) | RFC 2782, DNS SRV | SRV records for DNS-SD and NFS domain roots |
| [`rfc6335.txt`](rfc6335.txt) | RFC 6335, IANA Procedures for Service Names and Port Numbers | Service-name syntax and registry rules |

Rule for new shared references: if a document applies to two or more
protocols (IANA registries, URI, TLS, DNS, UTF-8, GSS-API, Kerberos), put it
here and add a row above. Existing copies inside `docs/nfs/` stay where they
are; link to them rather than downloading them again.
