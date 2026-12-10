# Live testing on a home network

Tested on 2026-12-10 from a Mac (macOS, two interfaces on the same /24, plus a VLAN
interface and VM bridges) against servers on the home LAN. The servers sit on other
VLANs; the UniFi gateway reflects mDNS between them. Branch `live-testing`.

## Baseline

`make check` passed before any change: goimports, pure-go, vet, golangci-lint, and
`go test -race` with `GOMAXPROCS=2 -p 1`.

## Discovery

`discover.Scan` ran for 10 seconds. Expected servers come from `dns-sd -B`, a port
probe and the servers themselves.

| Server | Kind | Source | Before fixes | After fixes |
|---|---|---|---|---|
| dragon (this Mac) | SFTP, SMB | mDNS | found | found |
| nas (TrueNAS SCALE 25.10) | SMB `/timemachine` | mDNS | IPv6 link-local addresses only | `10.42.23.90` first, model `MacPro7,1` |
| VOLUMIO | SMB | mDNS | missing | found, `10.42.23.217` |
| bean-kvm | SFTP | mDNS | missing | found, IPv4 and ULA |
| tv (Jellyfin) | UPnP | SSDP | found | found |

- **mDNS through a reflector (fixed in `a073423`).** The gateway re-sends answers
  from other VLANs from its own on-link address. The backend dropped every A and AAAA
  record outside the receiving interface's prefixes, so hosts on other VLANs lost their
  IPv4 address or disappeared. Off-link private addresses (RFC 1918, ULA) are now
  kept and ranked after on-link ones. Off-link public addresses are still dropped.
- **`_device-info` model.** Samba's vfs_fruit announces `MacPro7,1@ECOLOR=226,226,224`.
  The `@ECOLOR=` suffix is now stripped (`a073423`).
- **WS-Discovery.** No device answered; the network has no Windows host. The debug log
  filled with "wsd bad packet" records. They turned out to be our own Probes,
  echoed back by the second interface on the same subnet. Probe and Resolve messages
  are now skipped without a log record (`a073423`). Testing against a real Windows host
  is still open.
- **SSDP** found Jellyfin's DLNA server with manufacturer and model.
- **NetBIOS** found nothing. Broadcasts don't cross VLANs, so that was expected.
- **IPv6.** Link-local and ULA addresses are collected on every interface. The NAS also
  announces link-local addresses from its own VLAN, which the reflector passes on and
  which can't be reached from here. They now sort last.

## File systems

| Protocol | Server | Result |
|---|---|---|
| NFS 4.2, 4.1, 4.0 | TrueNAS SCALE 25.10 (Linux knfsd) | All three versions negotiate and list the pseudo-root. With the default `secure` export, `mnt/rust/media` failed with `NFS4ERR_PERM`. Fixed by `?resvport` (`3fed492`) or by ticking "Allow non-root mount" on the server. Both paths verified. |
| SFTP | OpenSSH on macOS (this Mac) | ssh-agent key and `hostkey=accept-new` into a temporary known_hosts both work. Open 236 ms; a 266-entry walk takes 104 ms cold and 51 ms warm. Version is stable; FileID is empty, as SFTP v3 has no inode. |
| SFTP | NAS, bean-kvm | Not tested: needs credentials. |
| WebDAV, HTTP | none on the LAN | Not tested. |

### The reserved-port finding

With the same uid (501) and only the source port changed, run twice:

| Source port | `mnt/rust` | `mnt/rust/media` |
|---|---|---|
| ephemeral | 8 entries | `NFS4ERR_PERM` |
| 1010, 1009 | 8 entries | 16 entries |

After "Allow non-root mount" was ticked (`exportfs` shows `insecure`), both rows list
16 entries.

## Music workload (NFS, `mnt/rust/media/music/artist`)

Unprivileged source port, default options, 1 GbE.

| Measure | Result |
|---|---|
| Walk (ReadDirContext + DirEntry.Info) | 20,740 entries (812 dirs, 19,928 files, 399 GB) in 1.12 s, 1.06 s on the second walk: about 19,000 entries/s |
| FileID / Version | Present on all 20,740 entries, no duplicate FileIDs, none changed between walks |
| Names | 840 non-ASCII, 0 NFD, 0 invalid UTF-8. No symlinks. Largest directory: 175 entries |
| Tag reads (64 KiB at 0, 128 bytes at the end) | Cold: 40 to 50 ms per file, spent in NAS disk seeks; read-ahead on or off makes no difference. Warm: 1 to 4 ms |
| Full read, 258 MB FLAC via `fs.NewReader` + `io.Copy` | 2.29 s, 113 MB/s (line rate) |
| Cancel mid-read | Returns in 50 ms with `context.Canceled`; the file still reads afterwards |
| Cancel mid-walk | Returns in 100 ms with `context.Canceled` |
| `fs.WithTimeout(1ms)` | ReadDir fails with `context deadline exceeded` |
| After the cancels | The same FS lists the directory in 1 ms |

The first tag-read run took 386 ms per file (77 s for 200 files). It started soon
after the NFS service was restarted to change the export option. Linux knfsd answers
OPEN with `NFS4ERR_GRACE` for about 90 seconds after a restart, and the client retries,
while walks need no OPEN. That would explain the slow run, but it isn't confirmed.
Later cold runs never came close.

No reference copy was available, so the SHA-256 of the full read
(`ca26ea5e…7e07d58c`) has not been compared against one.

## Open items

- Confirm the grace-period explanation: restart NFS on the NAS, then time an OPEN
  with `fs.WithLogger` at debug level.
- SFTP to the NAS and bean-kvm, with an encrypted key through `KeyProvider`.
- WS-Discovery against a real Windows host.
- A WebDAV server with a self-signed or private-CA certificate, and an HTTP directory
  listing.
- A library with directories over 10,000 entries, NFD names and symlinks. This one has
  none.
- A SHA-256 comparison against a reference copy.
