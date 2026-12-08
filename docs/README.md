# Documentation

| Path | Contents |
|---|---|
| [`go-style.md`](go-style.md) | Go style rules for this repo (extract of the Google Go Style Guide) |
| [`nfs/`](nfs/) | NFS v3/v4.x, ONC RPC and XDR specifications |
| [`sftp/`](sftp/) | SFTP drafts, SSH RFCs, OpenSSH protocol notes |
| [`ftp/`](ftp/) | FTP, FTPS and extension RFCs, IANA FTP registry |
| [`upnp/`](upnp/) | UPnP AV / DLNA MediaServer specs (links and hashes; not redistributable) |
| [`discovery/`](discovery/) | mDNS, DNS-SD, WS-Discovery (LAN service discovery) |
| `<protocol>/` | Specifications for one protocol (SMB, WebDAV, SFTP, ...) |

## Shared references

References used by more than one protocol live here, at the top of `docs/`,
and protocol folders link to them instead of keeping copies.

| File | Source | Used for |
|---|---|---|
| [`iana-service-names-port-numbers.csv`](iana-service-names-port-numbers.csv) | IANA Service Name and Transport Protocol Port Number Registry, <https://www.iana.org/assignments/service-names-port-numbers/>, retrieved 2026-12-08 | Default ports (nfs 2049, microsoft-ds 445, ssh 22, ftp 21, ftps 990, http 80, https 443, ssdp 1900, mdns 5353) and DNS-SD service names |
| [`rfc8996.txt`](rfc8996.txt) | RFC 8996, Deprecating TLS 1.0 and TLS 1.1 | TLS version floor for FTPS (updates RFC 4217); applies to any TLS-wrapped protocol |
| [`rfc3986.txt`](rfc3986.txt) | RFC 3986, Uniform Resource Identifier (URI): Generic Syntax | Parsing every `scheme://` URL passed to `fs.Open` |
| [`rfc4178.txt`](rfc4178.txt) | RFC 4178, SPNEGO | GSS-API mechanism negotiation (SMB session setup; HTTP Negotiate later) |
| [`rfc4493.txt`](rfc4493.txt) | RFC 4493, The AES-CMAC Algorithm | SMB 3.x signing; also used by Kerberos AES profiles |
| [`rfc2104.txt`](rfc2104.txt) | RFC 2104, HMAC | SMB signing, NTLMv2, key derivation; NFS/RPCSEC_GSS and TLS-era specs cite it |
| [`rfc3610.txt`](rfc3610.txt) | RFC 3610, Counter with CBC-MAC (CCM) | SMB 3.x AES-CCM encryption; also used by Wi-Fi and Bluetooth stacks |
| [`rfc1034.txt`](rfc1034.txt) | RFC 1034, Domain Names: Concepts and Facilities | DNS background for SRV/mDNS and NFS (`discovery`, `nfs`) |
| [`rfc1035.txt`](rfc1035.txt) | RFC 1035, Domain Names: Implementation and Specification | DNS message format and name compression (`discovery`, NFS) |
| [`rfc2181.txt`](rfc2181.txt) | RFC 2181, Clarifications to the DNS Specification | RRset and TTL rules cited by RFC 6762 |
| [`rfc2782.txt`](rfc2782.txt) | RFC 2782, DNS SRV | SRV records for DNS-SD and NFS domain roots |
| [`rfc6335.txt`](rfc6335.txt) | RFC 6335, IANA Procedures for Service Names and Port Numbers | Service-name syntax and registry rules |

GSS-API (RFC 2743), Kerberos GSS (RFC 4121) and Kerberos (RFC 4120) are shared
but still live in [`nfs/rpc/`](nfs/rpc/); link to them there.

Rule for new shared references: if a document applies to two or more
protocols (IANA registries, URI, TLS, DNS, UTF-8, GSS-API, Kerberos), put it
here and add a row above. Existing copies inside `docs/nfs/` stay where they
are; link to them rather than downloading them again.
