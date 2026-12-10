# SFTP and SSH standards reference

Reference material for a pure-Go, read-only SFTP client for `github.com/beatglow/fs`. The
SSH transport comes from `golang.org/x/crypto/ssh` (client, `knownhosts`,
`agent`), so the SSH RFCs here document behavior we rely on and configure. We
do not reimplement them. The SFTP subsystem protocol is implemented clean-room
from `drafts/` and `openssh/`.

Priority column: **P1** = needed to write the SFTP codec and client, **P2** =
needed to configure or test the SSH layer correctly, **P3** = background.

## SFTP versions

SFTP was never published as an RFC. The IETF `secsh` working group stopped at
draft 13 in 2006. Several incompatible protocol versions exist:

| Draft | Protocol version | Notes |
|---|---|---|
| `-00` to `-02` | 3 | What OpenSSH `sftp-server` and nearly every server speaks. The de-facto standard. |
| `-03` to `-12` | 4 and 5 | Intermediate revisions: string owner/group, new time and attribute encodings, ACLs. Not collected. |
| `-13` | 6 | Final draft. States "the version number of the protocol specified in this document is 6". |

OpenSSH states that newer versions will not be supported and implements only
version 3 plus its own extensions (`openssh/PROTOCOL`, header). Our client
targets version 3 and treats a server that answers with another version as
unsupported.

## `drafts/`: SFTP protocol

| File | Title | Pri | Notes |
|---|---|---|---|
| [draft-ietf-secsh-filexfer-02.txt](drafts/draft-ietf-secsh-filexfer-02.txt) | SSH File Transfer Protocol (Oct 2001) | P1 | Version 3. Packet types, attributes, status codes, `SSH_FXP_NAME` longname. Primary target. |
| [draft-ietf-secsh-filexfer-13.txt](drafts/draft-ietf-secsh-filexfer-13.txt) | SSH File Transfer Protocol (Jul 2006) | P3 | Version 6. For reference only (what a v4 to v6 server would offer). Expired Jan 2007, never became an RFC. |
| [draft-ietf-secsh-filexfer-extensions-00.txt](drafts/draft-ietf-secsh-filexfer-extensions-00.txt) | SFTP extensions (Jan 2006) | P2 | `vendor-id`, `check-file` (hashing), `space-available`, `home-directory`, `copy-file`, `copy-data`, temporary files. Cited by OpenSSH's `PROTOCOL` for two extensions. |

## `ssh/`: SSH RFCs (transport is `x/crypto/ssh`)

| RFC | Title | Status | Pri | Notes |
|---|---|---|---|---|
| [4251](ssh/rfc4251.txt) | SSH Protocol Architecture | PS, 2006 | P1 | Data types (`string`, `uint32`, `uint64`) that SFTP reuses, host-key trust model (§4.1), security considerations. Updated by 8308, 9141. |
| [4252](ssh/rfc4252.txt) | SSH Authentication Protocol | PS, 2006 | P2 | `publickey`, `password`, `none`; partial success. Updated by 8308, 8332. |
| [4253](ssh/rfc4253.txt) | SSH Transport Layer Protocol | PS, 2006 | P2 | Host key checking, rekeying. Updated by 6668, 8268, 8308, 8332, 8709, 8758, 9142. |
| [4254](ssh/rfc4254.txt) | SSH Connection Protocol | PS, 2006 | P1 | Channels, window sizes, the `subsystem` request (§6.5) that starts `sftp`. Updated by 8308. |
| [4256](ssh/rfc4256.txt) | Generic Message Exchange Authentication (keyboard-interactive) | PS, 2006 | P2 | Maps to `ssh.KeyboardInteractive`. |
| [4716](ssh/rfc4716.txt) | SSH Public Key File Format | Info, 2006 | P3 | `---- BEGIN SSH2 PUBLIC KEY ----` files. Updated by 9519. |
| [8332](ssh/rfc8332.txt) | RSA keys with SHA-256 and SHA-512 | PS, 2018 | P2 | `rsa-sha2-256/512`. Servers that disable `ssh-rsa` need it. |
| [8709](ssh/rfc8709.txt) | Ed25519 and Ed448 public key algorithms | PS, 2020 | P2 | |
| [8308](ssh/rfc8308.txt) | Extension Negotiation in SSH | PS, 2018 | P2 | `ext-info-c`, `server-sig-algs`. |
| [4255](ssh/rfc4255.txt) | DNS SSHFP records | PS, 2006 | P3 | Optional host-key verification source. Not planned for v1. |
| [4250](ssh/rfc4250.txt) | SSH Protocol Assigned Numbers | PS, 2006 | P3 | Message numbers, algorithm names. Updated by 8268, 9142, 9519. |

## `openssh/`: OpenSSH protocol documents

| File | Source | Pri | Notes |
|---|---|---|---|
| [PROTOCOL](openssh/PROTOCOL) | `openssh-portable/PROTOCOL` | P1 | Section 4 is the SFTP part: `SSH_FXP_SYMLINK` argument order (§4.1), extension announcement in `SSH_FXP_VERSION` (§4.2), `posix-rename`, `statvfs`/`fstatvfs`, `hardlink`, `fsync`, `lsetstat`, `limits@openssh.com` (§4.8), `expand-path`, `copy-data`, `home-directory`, `users-groups-by-id`. The rest covers SSH-level deviations. |
| [LICENCE](openssh/LICENCE) | `openssh-portable/LICENCE` | n/a | Records that OpenSSH's documentation and code are BSD-style licensed. Kept so the license travels with `PROTOCOL`. |

The read-only client uses only `limits@openssh.com` (and optionally
`expand-path@openssh.com`). The other extensions are listed because the
server's announced extension list may name them, and the decoder must skip
unknown entries.

## Shared references

- [`../rfc3986.txt`](../rfc3986.txt): URI syntax for `sftp://` URLs.
- [`../iana-service-names-port-numbers.csv`](../iana-service-names-port-numbers.csv): default port (ssh 22).

## Licensing

- RFCs: IETF Trust license, redistributable unmodified.
- `draft-ietf-secsh-filexfer-02` and `-13` carry the older Internet Society
  copyright ("Copyright (C) The Internet Society 2001" / "2006"). The "Full
  Copyright Statement" at the end allows copying and distributing the document
  provided the notice is kept and the text is not modified. Here the files are
  unmodified. Drafts are working documents and are expired.
- `-extensions-00` carries the same Internet Society notice.
- `openssh/PROTOCOL` is part of the OpenSSH distribution, whose `LICENCE`
  states that every component is under a BSD license or one more permissive.
  We treat it as specification text and do not copy any OpenSSH source.

## Not included (and why)

- **Other SFTP drafts** (`-00`, `-01`, `-03` to `-12`): superseded. Version 3 is fully described by `-02`.
- **SSH algorithm RFCs** (4344, 4345, 4419, 5656, 6668, 8268, 8731, 9142): `x/crypto/ssh` negotiates these. 9142 and 9519 update the assigned numbers and extension rules, which only matter if we configure algorithm lists.
- **SSH agent protocol** (`PROTOCOL.agent`, draft-miller-ssh-agent): `x/crypto/ssh/agent` implements the client.
- **OpenSSH certificates, multiplexing** (`PROTOCOL.certkeys`, `PROTOCOL.mux`): handled by `x/crypto/ssh` or out of scope.
- **RFC 4013** (SASLprep for passwords) and **RFC 3629** (UTF-8): general dependencies. SFTP v3 filenames are opaque bytes, treated as UTF-8 by convention.
- **SSH URI draft** (`draft-ietf-secsh-scp-sftp-ssh-uri`): an expired draft, not collected. Our URL form is `sftp://user@host[:port]/path`.

## How this set was assembled

1. Downloaded the SFTP drafts from `www.ietf.org/archive/id/` and the RFCs from
   `www.rfc-editor.org`. Status, `obsoleted-by` and `updated-by` come from
   `https://www.rfc-editor.org/rfc/rfcNNNN.json`. None of the RFCs is obsoleted.
2. Fetched `PROTOCOL` and `LICENCE` from the `openssh-portable` repository
   (master branch, 2026-12-08).
3. Swept the references of the drafts and of RFC 4251 to 4254 for further
   specifications and triaged them (above). The SFTP drafts cite only SSH RFCs,
   RFC 2246 (TLS 1.0, background) and NFSv4 (for attribute definitions).
4. Snapshot date: 2026-12-08. The `secsh` working group is closed, so no
   in-progress SFTP work exists to check.
