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

- **mDNS through a reflector (fixed in `161b599`).** The gateway re-sends answers
  from other VLANs from its own on-link address. The backend dropped every A and AAAA
  record outside the receiving interface's prefixes, so hosts on other VLANs lost their
  IPv4 address or disappeared. Off-link private addresses (RFC 1918, ULA) are now
  kept and ranked after on-link ones. Off-link public addresses are still dropped.
- **`_device-info` model.** Samba's vfs_fruit announces `MacPro7,1@ECOLOR=226,226,224`.
  The `@ECOLOR=` suffix is now stripped (`161b599`).
- **WS-Discovery.** No device answered; the network has no Windows host. The debug log
  filled with "wsd bad packet" records. They turned out to be our own Probes,
  echoed back by the second interface on the same subnet. Probe and Resolve messages
  are now skipped without a log record (`161b599`). Testing against a real Windows host
  is still open.
- **SSDP** found Jellyfin's DLNA server with manufacturer and model.
- **NetBIOS** found nothing. Broadcasts don't cross VLANs, so that was expected.
- **IPv6.** Link-local and ULA addresses are collected on every interface. The NAS also
  announces link-local addresses from its own VLAN, which the reflector passes on and
  which can't be reached from here. They now sort last.

## File systems

| Protocol | Server | Result |
|---|---|---|
| NFS 4.2, 4.1, 4.0 | TrueNAS SCALE 25.10 (Linux knfsd) | All three versions negotiate and list the pseudo-root. With the default `secure` export, `mnt/rust/media` failed with `NFS4ERR_PERM`. Fixed by `?privilegedport` (`ba9da74`) or by ticking "Allow non-root mount" on the server. Both paths verified. |
| SFTP | OpenSSH on macOS (this Mac) | ssh-agent key and `hostkey=accept-new` into a temporary known_hosts both work. Open 236 ms; a 266-entry walk takes 104 ms cold and 51 ms warm. Version is stable; FileID is empty, as SFTP v3 has no inode. |
| SFTP | TrueNAS SCALE 25.10 (OpenSSH) | ssh-agent key as the NAS account `wijnand` works. Results below. |
| WebDAV, HTTP | none on the LAN | Not tested. |

### The privileged-port finding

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

## Music workload over SFTP (same library)

| Measure | Result |
|---|---|
| Walk | 20,201 entries in 2.2 s: about 9,200 entries/s (4.6 s and 4,400 entries/s before the fix below) |
| FileID / Version | FileID is empty, since SFTP v3 has no inode numbers. Version is stable between walks |
| Tag reads | 42.5 ms per file over 200 files, close to the NFS cold rate |
| Full read, 268 MB FLAC | 2.77 s, 97 MB/s |
| Cancel mid-read, mid-walk, `WithTimeout(1ms)` | Same behaviour as NFS; the FS keeps working afterwards |

The walk saw 539 fewer entries than over NFS because 14 album directories and 5 files
answered `PERMISSION_DENIED`. Every denied item is group 3001 with mode 0770 or 0660,
and readable ones are group 3002. The NAS account is not in group 3001. NFS reads them
because it authenticates as the client's uid 501, which the share apparently maps to a
NAS user with wider access. The client reports the error correctly and the walk carries
on, so nothing here needs a fix.

### Why the SFTP walk was slow, and the fix

Every listing first resolved its path from the root of the view, one LSTAT per
component, each waiting for the previous answer: about 0.44 ms per component on this
network, and 7 components at album depth. After that the listing itself cost four
round trips (OPENDIR, two READDIRs, CLOSE). NFS does a lookup of any depth in one
request.

Measured on the NAS, warm cache, before and after:

| Operation | Before | After | NFS |
|---|---|---|---|
| Stat at depth 1, 5, 7 | 0.92, 2.77, 3.56 ms | 0.44, 0.49, 0.53 ms | 0.38, 0.42, 0.49 ms |
| ReadDir of an album (depth 7) | 6.09 ms | 2.22 ms | 1.04 ms |
| Walk of `artist` (813 directories) | 4.61 s | 1.96 s | 0.99 s |

Two changes made the difference:

- The resolver sends the LSTATs for a path's components together and uses the
  answers in order, as before. At the first symbolic link it cancels the rest, never
  looks at their answers (the server resolved those through the link), and follows
  the link as it did before. A request it cancels keeps its in-flight slot until the
  server answers.
- A listing sends its CLOSE without waiting for the reply. The request keeps an
  in-flight slot until the reply arrives, so `maxinflight` also bounds the closes
  still pending.

The rest of the gap to NFS is in the protocol: an SFTP listing needs at least three
round trips, an NFS one needs one.

### Content check

Two FLACs were read in full over both protocols. The SHA-256 sums match:

| File | Bytes | SHA-256 |
|---|---|---|
| Sting, `03 - Big Lie Small World.flac` | 257,962,629 | `ca26ea5e…7e07d58c` |
| Genesis, `02 - Jesus He Knows Me.flac` | 268,134,333 | `f578bc35…8bc04c21` |

Both reads come from the same server, so this checks the two clients against each
other rather than against an independent copy.

## Open items

- Confirm the grace-period explanation: restart NFS on the NAS, then time an OPEN
  with `fs.WithLogger` at debug level.
- SFTP with an encrypted key file through `KeyProvider`; only ssh-agent keys were used.
- WS-Discovery against a real Windows host.
- A WebDAV server with a self-signed or private-CA certificate, and an HTTP directory
  listing.
- A library with directories over 10,000 entries, NFD names and symlinks. This one has
  none.
- A SHA-256 comparison against a copy held outside the NAS.
