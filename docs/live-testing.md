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
| SMB 3.1.1 | TrueNAS SCALE 25.10 (Samba) | User login as `wijnand`, signed and encrypted; share listing works. Results below. |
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

## SMB on TrueNAS (`smb://nas/media`)

`make live-smb` on branch `smb` (D8, `4c550d7`), as the NAS account `wijnand`.
Default options.

| Measure | Result |
|---|---|
| Connect | TCP to `10.42.23.90:445` in 6 ms; dial with login 48 ms |
| Negotiate | SMB 3.1.1, AES-128-GCM, AES-GMAC signing. The server doesn't require signing; max read, write and transact 8 MiB |
| Session | Signed, encrypted by the server's choice; the `media` share doesn't ask for encryption itself |
| Anonymous | Refused at TREE_CONNECT with `STATUS_ACCESS_DENIED`, so the guest check was skipped |
| Share list (`smb://nas/`) | `cctv`, `git`, `home`, `media`, `timemachine` in 15 to 20 ms. Without a user in the URL the NAS refused the anonymous session, the client asked for credentials and listed as the user; with the user in the URL the list is the same. Listing `cctv` itself answers `STATUS_ACCESS_DENIED` |
| Walk | 451 directories and 4,549 files in 469 ms |
| Full reads | 8,957,867 bytes in 95 ms; 24,267,676 bytes in 253 ms (about 96 MB/s) |
| Wrong password | `ErrAuth` (`STATUS_LOGON_FAILURE`) after two credential requests: the wrong answer, then the provider giving up |

The walk skipped 33 directories that answered `STATUS_ACCESS_DENIED`: one dot
directory, album and release folders under `download/lidarr` and `download/tv-sonarr`,
and six under `movies`. This is probably the same group 3001 permission gap the SFTP
walk hit, since both log in as `wijnand`. Not checked on the NAS.

The two files summed are Alan Parsons Project tracks under `download/lidarr`:

| File | Bytes | SHA-256 |
|---|---|---|
| `01 - Sirius (Instr).flac` | 8,957,867 | `07a29157…64b0fc59` |
| `02 - Eye in the Sky.flac` | 24,267,676 | `d2f8a0f7…38fd397c` |

These are other files than the ones read over NFS and SFTP, so the sums have nothing
to be compared with yet.

Reconnects were not tested live: the servers are in production and can't be
restarted for a test. `TestIntegrationRestartMidRead` restarts the Samba container
halfway through a read instead, and the read finishes with the right checksum.

### SMB servers from `discover`

`TestLiveDiscoverShares` (`SMB_LIVE_DISCOVER=1`), run without `SMB_LIVE_USER`, so
every server was opened anonymously. The scan found three SMB servers; none listed
its shares, and the run took 73 s.

| Server | URL from `discover` | Result |
|---|---|---|
| VOLUMIO (Samba 4.17.12, Debian) | `smb://volumio.local/` | The login worked, but the share list waited until the test's one-minute deadline |
| dragon (macOS) | `smb://dragon.local/` | Anonymous login refused, `STATUS_LOGON_FAILURE`, as expected without credentials |
| nas (TrueNAS) | `smb://nas.local/timemachine` | Anonymous `TREE_CONNECT` refused, as expected without credentials |

After both fixes below, and with space freed on Volumio, a second run gave:

| Server | URL from `discover` | Result |
|---|---|---|
| VOLUMIO | `smb://volumio.local/` | Guest session; `Internal Storage`, `NAS` and `USB` in 5.2 s, all with the remark "Volumio Internal Music Folder". `Internal Storage` lists 1 entry. The 5 s is probably Samba starting its RPC service on demand |
| dragon | `smb://dragon.local/` | Anonymous login refused, as before |
| nas | `smb://nas.local/` | The host URL now. Anonymous `TREE_CONNECT` on `IPC$` refused, as expected without credentials |

The live test now logs a server that refuses a run without credentials instead
of failing.

**Volumio's share list.** Volumio's Samba log shows `samba-dcerpcd` starting on demand
at the moment of the request. `rpcd_classic` then failed to set up its endpoints
because `registry.tdb` could not grow ("expansion failed"). `df` on Volumio showed
why: the root overlay, which holds `/var/lib/samba`, is 100% full (265 MB). The
client sent the share-list request and got no answer. Most likely the server
answered `STATUS_PENDING`, and the client then allowed eight times `CallTimeout`,
four minutes by default. That is far longer than a player should wait for a share
list. Not confirmed with a capture. Fixed: the whole share-list exchange now has to
finish within `CallTimeout` (30 s), and `TestShareListPending` covers a server that
never answers.

**The NAS URL.** `discover` puts the one Time Machine volume from the NAS's `_adisk`
record in the URL path. That choice was made before `smb://host/` could list
shares. A music player wants the host, where it can see `media`, not the backup
share. Fixed: `discover` now gives `smb://nas.local/` and keeps the volume name
only as the attribute `adisk.dk0`.

## SMB on the macOS host (`smb://dragon.local/Music`)

`make live-smb` against this Mac's own SMB server, as the local account, over `[::1]`.
The share is `/Volumes/External/Music` on an external disk.

| Measure | Result |
|---|---|
| Negotiate | SMB 3.0.2 (the highest macOS offers), AES-128-CCM, AES-CMAC signing; the server requires signing |
| Session | Signed and encrypted; the share doesn't ask for encryption itself |
| Anonymous | Refused at SESSION_SETUP with `STATUS_LOGON_FAILURE` |
| Share list | `Music` and the home share `wijnand` (type `0x40000000`, a temporary share) in 37 to 196 ms |
| Walk | 97 directories and 6 files in 69 ms; dial 57 ms |
| Wrong password | `ErrAuth` after two credential requests |

Three things had to be fixed before it passed:

- **Client bug.** macOS completes the SPNEGO exchange without a `mechListMIC`, and
  the client rejected that as a protocol violation. RFC 4178 section 5 c) III
  allows it, so the client now requires a server `mechListMIC` only after
  `request-mic` (`c8440fe`).
- **Windows File Sharing.** Until the account was ticked under File Sharing →
  Options → Windows File Sharing, macOS refused every NTLM login, Apple's own
  `smbutil` included.
- **Disk access.** The `Music` share answered `STATUS_OBJECT_NAME_NOT_FOUND` to
  every open, Apple's `mount_smbfs` included, although the folder existed. Turning
  File Sharing off and on fixed it, presumably because smbd then picked up its Full
  Disk Access grant for the external disk.

The disk has no music on it, so the two files summed are a `desktop.ini` and a
`.DS_Store`. One entry the walk found, `Music`, answered `STATUS_OBJECT_NAME_NOT_FOUND`
when listed; the walk skipped it and went on. Not looked into.

## Music over UPnP (Jellyfin DLNA on `tv`)

SSDP found Jellyfin's DLNA server at `10.42.23.14:8096`, and the URL `discover`
built opened it as is (`upnp://10.42.23.14:8096/?desc=/dlna/<uuid>/description.xml`).
Default options, read only. `SystemUpdateID` stayed at 2385 during the runs.

| Measure | Result |
|---|---|
| Open (description and ContentDirectory) | 4 ms |
| Root, `Muziek` | 5 and 10 containers in about 1 s each; Jellyfin is slow to build even small results |
| `Muziek/Songs` | 8,318 items in 8.1 s at page size 200, 8.0 s at 1,000, 7.6 s at 5,000. Cached relist: 24 µs |
| `Muziek/Albums` walk, 4 workers | 681 containers, 8,318 tracks in 3.5 s, 2.8 s on a new FS, 13 ms from the cache |
| Stability | Same paths, FileIDs and Versions on both walks. Every album track has the FileID of its entry in `Songs`, since Jellyfin reuses object IDs across views |
| `~id=` | 21 of 21 sampled object IDs resolve, with the listing's name and Version |
| Metadata | Size, duration, cover art on every track; artist, album and track number on all but 5. No `upnp:objectUpdateID`, so Version is the metadata hash |
| Names | 165 numbered duplicates in albums (repeated titles on deluxe and multi-disc albums), 625 in the flat `Songs` list. 944 names with non-ASCII characters |
| Resources | 6,384 FLAC, 665 MP3, 1,269 MP4 audio. No transcoded resource (`DLNA.ORG_CI=0`); every URL is on the description's host |
| Tag reads, 26 sampled tracks | 25 ms per file for open, 64 KiB at 0 and 128 bytes at the end. Listed sizes match the served sizes |
| Full read, 181 MB FLAC | 1.79 s, 101 MB/s. ReadAt in 1 MiB chunks gives the same bytes; a read after Seek to the middle matches |
| Cancel mid-read | Returns in 31 ms with `context.Canceled`; the file still reads afterwards |

**MP4 audio named `.mov`.** Jellyfin labels M4A tracks `video/quicktime` with a
`stream.mov` URL, although the class is `audioItem.musicTrack` and the bytes are an
MP4 (`ftyp`) file. Audio items whose extension comes out as `.mov`, `.qt`, `.mp4` or
`.m4v` are now named `.m4a`.

One track Jellyfin lists as `audio/flac` starts with an ID3 header. That is the
file's own content, not something the client changes.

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
- UPnP against MiniDLNA with a real music library, and a server without range support.
- SMB from `discover` with the user given, and a macOS share that holds music files.
- SMB SHA-256 sums of the Sting and Genesis files above, to compare with NFS and SFTP.
- Whether the 33 directories SMB can't list are the group 3001 ones.

## FTP against public mirrors

Tested on 2026-12-10 from a home connection behind NAT, against 38 public anonymous
FTP servers: Debian mirrors (`ftp.<cc>.debian.org` and university mirrors carrying
Debian), plus the GNU, NetBSD, FreeBSD and Slackware archives and some large general
mirrors. No other host was contacted. Nine did not accept connections on port 21
(ftp.fau.de, ftp.at.debian.org, ftp.jp.debian.org, ftp.riken.jp, ftp.kaist.ac.kr,
ftp.uni-stuttgart.de, ftp.heanet.ie, ftp.ussg.iu.edu and speedtest.tele2.net), which
leaves 29 servers.

`ftp/live_test.go` does the run. It is opt-in, behind the `live` build tag and a list
of URLs, and is gentle: one connection at a time, up to four listings, a stat and
three reads of at most 16 KiB from one file per server.

```bash
FTP_LIVE_URLS="ftp://ftp.de.debian.org/debian ftp://ftp.gnu.org/gnu" go test -tags live -run TestLive -v ./ftp/
```

Each run checks the listing, a stat that agrees with it, `ReadAt` at the start,
middle and end (with `io.EOF` at the end), and a sequential `Read` that matches
`ReadAt`. Links are followed with `Stat`. With `tls=none`, 27 of the 29 servers pass.

| Server software | Servers | Listing | Result |
|---|---|---|---|
| vsftpd (3.0.5 where the greeting says) | ftp.nl, .fr, .se, .pl, .us.debian.org, ftp.halifax.rwth-aachen.de, ftp.acc.umu.se, ftp.sunet.se, ftp.icm.edu.pl, ftp.cc.uoc.gr, ftp.jaist.ac.jp, ftp.gnu.org, ftp.freebsd.org, ftp.slackware.com, ftp.mirrorservice.org, ftp.free.fr, ftp.osuosl.org, ftp.gwdg.de | LIST | pass |
| ProFTPD | ftp.de, .cz, .ch.debian.org, ftp.belnet.be, ftp.uni-bayreuth.de | MLSD | pass |
| Pure-FTPd | ftp.tw.debian.org, ftp.funet.fi, ftp.lysator.liu.se | MLSD | pass |
| NetBSD-ftpd 20230930 | ftp.netbsd.org | MLSD (FEAT lists MLST only) | pass |
| unknown | ftp.uk.debian.org | | fails: passive data ports time out, for curl too |
| vsftpd | ftp.nluug.nl | LIST | fails: `/pub/debian` is a broken link |

Logins took 0.2 to 3.4 s; the slow ones were across the world (Japan, Taiwan) or sent
long multi-line greetings. Reading the first 4 KiB of a file took 50 to 800 ms, one
round trip for EPSV, REST and RETR each, plus the data connection.

### Fixed during the run

- **Links as the root (fixed).** On many mirrors `/debian` is a link, for example
  `debian -> pub/mirror/ftp.debian.org/debian` on ftp.cz.debian.org. Stat took the
  parent listing's link entry as the answer, so the root was "not a directory".
  Seven Debian mirrors failed this way. Stat now resolves a link with CWD, and SIZE
  and MDTM, so it follows links as `io/fs` expects. ReadDir still reports links as
  links.
- **AUTH TLS listed, then refused (fixed).** Pure-FTPd on ftp.funet.fi and
  ftp.lysator.liu.se lists `AUTH TLS` in FEAT and answers it with `500 This security
  scheme is not implemented`. The default mode failed to log in. A refusal now counts
  as no offer: the default mode goes on in plain text, and `tls=explicit` still fails
  with `ErrNoTLS`.

### TLS

| Server | `tls=explicit` | Default (`prefer`) |
|---|---|---|
| ftp.gwdg.de (vsftpd) | works, data resumes the session | works over TLS |
| ftp.funet.fi, ftp.lysator.liu.se (Pure-FTPd) | `ErrNoTLS` (AUTH refused) | works in plain text |
| ftp.ch.debian.org (ProFTPD), ftp.tw.debian.org (Pure-FTPd) | certificate is for another name | works in plain text, with a warning |
| ftp.uni-bayreuth.de (ProFTPD) | logs in; data connections time out | works in plain text, with a warning, after one data timeout |

The last row is a firewall that opens passive ports by reading the PASV reply on the
control connection, which it can't do once that connection is encrypted.

At first the default mode failed on the last two rows, so a plain `ftp://` URL needed
`tls=none`. Now, when TLS fails on an anonymous login, the default mode logs a warning
and goes on in plain text. An anonymous login sends no password and reads public
data, and an attacker on the path can already remove AUTH from FEAT. A login with a
password still fails, and so does `tls=explicit`.

### Other observations

- Several Slackware, free.fr and OSUOSL trees are almost all links; walking them needs
  Stat on each link.
- No server sent a listing line the parsers rejected, and no name was dropped for
  invalid UTF-8.
- Active mode was not tried: the client is behind NAT.
- On ftp.nluug.nl, `/pub/debian` links to `os/Linux/distr/debian`, which links to
  `/var/www/debian.nluug.nl/debian/`. The server answers `CWD` on either path with
  `550 Failed to change directory.`, for lftp and curl as well, and so does the
  target itself. The link is broken; other links (`/pub/FreeBSD`, `arco-debian`) work.
  Before this run
  the client reported the SIZE reply it tried next; it now reports the CWD reply.
