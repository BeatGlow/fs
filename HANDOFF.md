# Handoff: live testing on another machine

Paste the prompt below into a Claude Code session started in a fresh clone of
`https://git.maze.io/beatglow/fs.git` on the test machine.

---

You're continuing work on `github.com/BeatGlow/fs`, a pure-Go, read-only file system library for a
music player that plays and indexes files from network shares. Everything so far was built and
tested against Docker test servers on another machine. Your job is to test it against **live data
on this network**, fix what breaks, and report.

## Read first
- `AGENTS.md`: mandatory rules (clean room, pure Go, no unsafe, reflection only in
  `internal/urlopt`, logging, protocol options, testing, humanizer for prose, commit style).
- `docs/go-style.md`.
- `test/integration/README.md`: Docker test servers and env vars.

## What exists (all on `main`)
| Package | State |
|---|---|
| `fs` (root) | `FS`/`File` with Context methods, `Union`, `Mount`, `Root`, `Memory`, `WithTimeout`, `NewReader`, `IdentityInfo` (FileID/Version), registry `fs.Open(ctx, url, opts...)`, credentials helper v2 (`CredentialsProvider`, `KeyProvider`, `TrustProvider`, `ManagedTrustProvider`, `NewPinStore`, `TrustFingerprints`, `WithRootCAs`), `WithLogger` |
| `nfs` | NFSv4.0/4.1/4.2 client: sessions, OPEN/CLOSE, reconnect + replay, read-ahead, pipelined ReadAt. Verified against NFS-Ganesha 4.3 (257 integration subtests incl. lease and restart). |
| `webdav` | Read-only WebDAV: PROPFIND, Range reads, Basic/Digest/Bearer, sync-collection `Changes`. Verified against Apache mod_dav. |
| `http` | Directory-index FS (nginx JSON/XML/HTML, Apache, lighttpd, generic). `?statmissing` fills sizes via HEAD. Verified against nginx/Apache and the public mirror `https://ftp.snt.utwente.nl/pub/`. |
| `sftp` | SFTP v3 over `x/crypto/ssh`: key, agent, password, keyboard-interactive; known_hosts with accept-new default; `sftp.KnownHosts` (list/remove). Verified against OpenSSH (19 integration tests). |
| `discover` | Neighbourhood FS + per-server lazy FS; sources mDNS/DNS-SD, SSDP, WS-Discovery, NetBIOS. A live scan on the dev network found SFTP and SMB servers via mDNS. `make discover-integration` (Avahi, MiniDLNA, Samba wsdd and nmbd in Docker) passes 12 subtests: every source finds its server, and hello.txt reads through the NFS, WebDAV and SFTP entries. Real Samba wsdd showed the WSD backend needed a plain `wsdp:Device` probe and a multicast Resolve when ProbeMatches carry no XAddrs (fixed). |
| Not built | SMB, UPnP/DLNA FS, FTP, S3, caching. |

## Live test plan
Work on a branch (`live-testing`), commit often, never push without asking the user.
Be gentle with the battery and CPU: `GOMAXPROCS=2`, `go test -p 1`, short fuzz runs only.

1. **Baseline:** `make check` (goimports, pure-go, vet, golangci-lint, race tests) must pass.
2. **Discovery on the real LAN:** write a small throwaway program (outside the repo, `replace`
   directive to the clone) that runs `discover.Scan(ctx, 10*time.Second)` and prints each server's
   `Type()`, `Info()` (name, host, addrs, sources, domain, model) and `URL().Redacted()`. Ask the
   user which servers they expect and compare. Pay special attention to sources that were only
   tested against fakes:
   - **WS-Discovery** against a real Windows host (2005/04 dialect, `pub:Computer` workgroup
     parsing, refs in `docs/discovery/`).
   - **SSDP** against real media servers (MiniDLNA, Jellyfin, Plex, NAS DLNA).
   - **NetBIOS** against Samba or older NAS boxes.
   - **mDNS** with several interfaces (Wi-Fi + Ethernet + VPN), IPv6, and Avahi/Bonjour quirks.
3. **Open real shares** found by discovery or given by the user, through `discover.Open` and
   directly with `fs.Open(ctx, "<scheme>://...", fs.WithCredentials(...), fs.WithLogger(...))`:
   - NFS exports on the NAS (try `vers=4.2,4.1,4.0`; unprivileged source ports need `insecure`
     on Linux knfsd or `PrivilegedPort = false` on Ganesha; report clearly if the server refuses).
   - WebDAV (Nextcloud/ownCloud/Synology/QNAP), including TLS with self-signed or private-CA
     certificates via a `TrustProvider`, `fs.TrustFingerprints` and `fs.WithRootCAs`.
   - SFTP to a NAS or Linux box: key from agent, encrypted key via `KeyProvider` + passphrase
     prompt, accept-new recording into a temp known_hosts.
   - HTTP directory listings the user has.
   Ask the user for credentials through the session, never write them to files or commit them.
4. **Music-player workload on real libraries** (ask the user for a share with music):
   - `fs.WalkDir` the whole library: time it, count entries, check `FileID`/`Version` stability
     across two walks, and that `DirEntry.Info()` costs no extra round trips where documented.
   - Tag-style reads: first 64 KiB and last 128 bytes of many files (`ReadAt`), then a full
     sequential read through `fs.NewReader` + `io.Copy`; compare SHA-256 with a reference copy if
     the user can provide one.
   - Cancellation: cancel mid-walk and mid-read; check nothing hangs (`fs.WithTimeout` too).
   - Big directories (>10k entries), unicode/NFC vs NFD names, symlinks, permission-denied
     entries, files changing during reads.
5. **Fix what breaks.** Every fix gets a regression test (unit test with the package's fake
   server where possible). Keep to the package boundaries and rules in `AGENTS.md`. Record
   server quirks in the relevant `docs/<protocol>/README.md` or package docs.
6. **Report** to the user: a table per protocol (server/version, what worked, what failed, fixes
   with commit hashes), discovery results vs expectations, performance numbers from step 4, and
   open issues. Write it to `docs/live-testing.md` (run the humanizer skill over it).

## Gaps the Docker setup couldn't cover
- WS-Discovery against a real Windows host (only Samba wsdd so far).
- mDNS `.local` name resolution: the Docker test uses compose `extra_hosts`.
- IPv6 discovery paths (Docker had no IPv6).
- SMB and UPnP servers are only discovered; there's no SMB or UPnP file system yet.

## Known open items (from the previous machine)
- `discover/internal/{ssdp,wsd,netbios}` duplicate a rate limiter and multicast socket helpers;
  consolidate into `discover/internal/netx` when touching them.
- Several doc comments haven't had a real `humanizer` pass yet.
- Repo `README.md` with usage examples doesn't exist yet.
- `backup/pre-rewrite` branch exists only on the previous machine; ignore.
