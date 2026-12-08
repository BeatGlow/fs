# Documentation

| Path | Contents |
|---|---|
| [`go-style.md`](go-style.md) | Go style rules for this repo (extract of the Google Go Style Guide) |
| [`nfs/`](nfs/) | NFS v3/v4.x, ONC RPC and XDR specifications |
| [`sftp/`](sftp/) | SFTP drafts, SSH RFCs, OpenSSH protocol notes |
| [`ftp/`](ftp/) | FTP, FTPS and extension RFCs, IANA FTP registry |
| `<protocol>/` | Specifications for one protocol (SMB, WebDAV, SFTP, ...) |

## Shared references

References used by more than one protocol live here, at the top of `docs/`,
and protocol folders link to them instead of keeping copies.

| File | Source | Used for |
|---|---|---|
| [`iana-service-names-port-numbers.csv`](iana-service-names-port-numbers.csv) | IANA Service Name and Transport Protocol Port Number Registry, <https://www.iana.org/assignments/service-names-port-numbers/>, retrieved 2026-12-08 | Default ports (nfs 2049, microsoft-ds 445, ssh 22, ftp 21, ftps 990, http 80, https 443, ssdp 1900, mdns 5353) and DNS-SD service names |
| [`rfc8996.txt`](rfc8996.txt) | RFC 8996, Deprecating TLS 1.0 and TLS 1.1 | TLS version floor for FTPS (updates RFC 4217); applies to any TLS-wrapped protocol |
| [`rfc3986.txt`](rfc3986.txt) | RFC 3986, Uniform Resource Identifier (URI): Generic Syntax | Parsing every `scheme://` URL passed to `fs.Open` |

Rule for new shared references: if a document applies to two or more
protocols (IANA registries, URI, TLS, DNS, UTF-8, GSS-API, Kerberos), put it
here and add a row above. Existing copies inside `docs/nfs/` stay where they
are; link to them rather than downloading them again.
