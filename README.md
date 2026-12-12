<!-- markdownlint-disable MD033 MD041 -->
<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/hero-light.svg">
  <img alt="BeatGlow FS: open network shares as io/fs file systems in pure Go" src="assets/readme/hero-dark.svg" width="100%">
</picture>
<!-- markdownlint-enable MD033 MD041 -->

[Overview](#overview) | [Install](#install) | [Quick start](#quick-start) |
[Core concepts](#core-concepts) | [Protocols](#protocol-support) |
[Server roots](#server-roots) | [Packages](#packages) | [Development](#development) | [License](#license)

---

## Overview

BeatGlow FS opens network shares as read-only file systems, for programs that
play and index media. Every file system implements `io/fs.FS`, so code written
against the standard library works unchanged. On top of that it adds context
variants of every call, identity and change tokens for indexing, and a URL
registry that opens any supported share from one string.

| | |
| --- | --- |
| For | Go programs that browse, index, tag and play files on NAS boxes, servers and media servers |
| Not for | Writing to a share. Every file system is read-only |
| Runs on | Any platform Go supports. The clients are portable Go and build with `CGO_ENABLED=0` |
| Depends on | The standard library and `golang.org/x/...` only |

## Install

```sh
go get github.com/BeatGlow/fs
```

## Quick start

Each protocol package registers its URL schemes when it is imported. Import the
ones you need for their side effect and open by URL:

```go
import (
	"context"

	"github.com/BeatGlow/fs"
	_ "github.com/BeatGlow/fs/nfs"
	_ "github.com/BeatGlow/fs/sftp"
	_ "github.com/BeatGlow/fs/webdav"
)

func open(ctx context.Context) (fs.FS, error) {
	return fs.Open(ctx, "nfs://nas.local/mnt/music?vers=4.2,4.1")
}
```

Import `github.com/BeatGlow/fs/all` to register every supported scheme at once.

## Core concepts

### Options from the URL or from Go

Query parameters set the protocol's options. The `Options` type of each package
lists them, and an unknown or repeated parameter is an error. The same options
exist as Go functions, which apply after the URL in the order given (import the
package without the underscore to use them):

```go
fsys, err := fs.Open(ctx, "nfs://nas.local/mnt/music",
	nfs.WithIdentity(1000, 1000),
	nfs.WithPrivilegedPort(), // for Linux exports with the default "secure" option
)
```

### Credentials on request

Rather than putting a password in the URL, pass a credentials provider. The file
system calls it only when the server asks for a login, and never logs what it
returns:

```go
creds := fs.NewHelper(fs.Helper{
	Credentials: func(ctx context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		return askUser(ctx, req) // your prompt or keychain lookup
	},
})
fsys, err := fs.Open(ctx, "sftp://alice@nas.local/music", fs.WithCredentials(creds))
```

`fs.Helper` can also supply SSH private keys (`Keys`), decide on unknown host
keys and certificates (`Trust`), and hear whether the server took each answer
(`Result`), so a keychain saves a password only after it worked. `fs.WithLogger(logger)` turns on debug logging
through `log/slog`; without it nothing is logged.

An SMB URL without a user logs in anonymously (or as guest) first and asks the
provider only when the server refuses. A URL without a share opens the whole
server, with one directory per share, which suits the `smb://host/` entries that
`fs/discover` reports:

```go
fsys, err := fs.Open(ctx, "smb://nas.local/", fs.WithCredentials(creds))
shares, err := fs.ReadDir(fsys, ".") // music, photos, ...
```

### Walking a library

`fs.WalkDirContext` works like `fs.WalkDir` from the standard library, but passes
a context to every listing, so a walk of a large share can be cancelled or given
a deadline. `fs.WalkDir` is the same walk with no cancellation. On network file
systems an entry's info comes from the directory listing and costs no extra round
trip. The exception is HTTP with `statmissing`, which sends a HEAD for a file the
listing gave no exact size for; `fs.EntryInfoContext(ctx, d)` keeps that request
under ctx.

`fs.FileID` and `fs.Version` give an identity and a change token, so an indexer
can skip unchanged files and spot renames:

```go
err := fs.WalkDirContext(ctx, fsys, ".", func(name string, d fs.DirEntry, err error) error {
	if err != nil || d.IsDir() {
		return err
	}
	info, err := fs.EntryInfoContext(ctx, d)
	if err != nil {
		return err
	}
	id, _ := fs.FileID(info) // NFS fileid; empty on SFTP, which has none
	if index.Unchanged(name, id, fs.Version(info)) {
		return nil
	}
	return index.Add(name, info)
})
```

### Random access for tags and playback

Regular files implement `io.ReaderAt` and `io.Seeker`, so a tag reader can fetch
the first and last few kilobytes without reading the whole file:

```go
f, err := fsys.OpenContext(ctx, "Album/01 - Track.flac")
if err != nil {
	return err
}
defer f.Close()
head := make([]byte, 64<<10)
_, err = f.(io.ReaderAt).ReadAt(head, 0)
```

`fs.NewReader` binds a context to a file, so `io.Copy` and decoders written for
`io.Reader` can be cancelled:

```go
_, err = io.Copy(player, fs.NewReader(ctx, f))
```

When a context ends, calls in flight are interrupted and return an error that
wraps `ctx.Err()`. The file system stays usable. `fs.WithTimeout(fsys, d)` gives
every call made without a context a deadline of its own.

### Streaming and reconnects

Sequential reads go through a read-ahead buffer where the protocol has one, and
every client picks up again after a dropped connection, though at different
points. Set the buffer with `?readahead=` in the URL or the package's
`WithReadAhead`; a negative value turns it off.

| Protocol | Read-ahead (default, maximum) | Prefetch | Connection drops mid-read | File changed |
| --- | --- | --- | --- | --- |
| SMB | 1 MiB, 64 MiB | On demand | The same `Read` redials and reopens the file by path | `smb.ErrChanged` |
| NFS | 2 chunks of `rsize` (1 MiB by default), 64 chunks | Background | The RPC repeats on a new connection | v4 `nfs.ErrStateLost` if open state cannot be recovered |
| SFTP | 1 MiB, 64 MiB | On demand | The same `Read` redials, resolves the path again and reopens | `sftp.ErrChanged` |
| FTP | none | One open `RETR` transfer | The `Read` fails with the bytes received; the next `Read` restarts with `REST` | `fs.ErrChanged` |
| HTTP, WebDAV | 256 KiB, 64 MiB | On demand | A cut body is retried once, inside the same `Read` | `fs.ErrChanged` |
| UPnP | none | One open GET body | The `Read` fails with the bytes received; the next `Read` sends a new `Range` request | `fs.ErrChanged` only if the size differs |

On demand means the buffer is filled when a `Read` misses it, and the `Read`
waits for the fill. Only NFS prefetches in the background. It starts with the
second sequential read, and a seek drops the queue. `smb.ErrChanged` and
`sftp.ErrChanged` wrap `fs.ErrChanged`, so `errors.Is(err, fs.ErrChanged)`
matches every error in the last column except `nfs.ErrStateLost`, which wraps
`fs.ErrClosed`. After that error, open the file again.

How long a `Read` can block depends on the protocol. Each limit below is an
option with a URL parameter, documented in its package.

- SMB: dial 15s, `CallTimeout` 30s per response, and two timeouts in a row drop
  the connection. A reconnect redials with a backoff of 100ms to 2s, at most 3
  retries, within `RetryTimeout` (1m). If the file's ID, size or times differ
  after the reopen, the `Read` returns `smb.ErrChanged`. If the time runs out it
  returns `smb.ErrConnLost`. A negative `RetryTimeout` turns reconnecting off. An
  ECHO keepalive goes out after 30s without traffic.
- NFS: dial 10s, `CallTimeout` 30s per RPC attempt, `RetryTimeout` 90s. NFSv3
  repeats the RPC on a new connection, up to 4 reconnects, and its handles are
  stateless, so there is nothing to reopen. NFSv4.1 rebinds the session and
  replays. NFSv4 reopens lost open state when the change attribute is the same.
  Otherwise the `Read` returns `nfs.ErrStateLost`.
- SFTP: `CallTimeout` 30s covers one whole windowed read. A timeout there is not
  retried, and two in a row drop the connection. A reconnect uses the same
  backoff and `RetryTimeout` as SMB. A different size or modification time after
  the reopen gives `sftp.ErrChanged`. A `keepalive@openssh.com` request goes out
  every 30s whatever the traffic.
- FTP: `DataTimeout` 15s bounds each data read, with a floor of 4 KiB/s. Files up
  to `?smallfile=` (1 MiB) are read whole. `?skip=` (256 KiB) also applies, and
  `?streamidle=` (10s) closes a transfer that nobody reads from. A drop fails
  the current `Read`, which returns the bytes already received. The next `Read`
  checks the file with `MLST` before it restarts, and retries within
  `RetryTimeout`.
- HTTP and WebDAV: ranged GETs of up to 8 MiB fill the buffer. The retry of a cut
  body happens only when the server sent an `ETag` or `Last-Modified`. A second
  failure is returned. Errors before the response headers, and 429, 502, 503 and
  504 replies, are retried within `RetryTimeout` (1m). A different validator or
  length gives `fs.ErrChanged`. The response header timeout and `StallTimeout`
  (fewer than 64 KiB in 30s of read time) are both 30s.
- UPnP: dial 5s, `CallTimeout` 15s, `StallTimeout` 30s. The server sends no
  validator, so only a different total size is noticed.

A context deadline cuts any of these waits short. Pass one to `ReadContext`, or
bind it with `fs.NewReader`, and a `Read` that cannot finish in time returns an
error wrapping `context.DeadlineExceeded` while the file system stays usable.
A player can give each refill of its audio buffer a deadline shorter than the
audio it has queued, so it learns about a stall before the buffer runs dry
rather than after a 30s timeout:

```go
rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
n, err := f.ReadContext(rctx, buf)
cancel()
```

The smb, nfs, sftp, http and webdav packages each have two stream benchmarks,
which run over simulated links from `internal/netsim`. `lan` has a 0.5 ms round
trip. `wifi` has a 20 ms round trip, 5 MiB/s, and loses about one segment in a
hundred, each loss costing a 200 ms retransmission wait. `poor-wifi` has a 20 ms
round trip, 1 MiB/s, and loses one segment in twenty-five, at 300 ms each.
`BenchmarkStreamLink` streams an 8 MiB file in 16 KiB reads and reports MB/s,
`p99-ms` and `max-ms`, the 99th percentile and the longest `Read`.
`BenchmarkStreamCut` cuts the connection after 1 MiB, on `lan` and `wifi`, and
reports `reconnect-ms`, how long the next `Read` took to return data. On NFS,
chunks that the background prefetch already holds can hide part of that stall.
Run one package at a time:

```sh
go test -run '^$' -bench Stream ./smb/
```

Results on an 8-core Apple Silicon Mac over loopback, 3 runs each, with the
fake servers from each package's tests (MB/s, then p99 and longest `Read` in
milliseconds):

| Protocol | `lan` | `wifi` | `poor-wifi` | Reconnect on `lan` | Reconnect on `wifi` |
| --- | --- | --- | --- | --- | --- |
| SMB | 582, 1.3, 2.7 | 3.5, 248, 452 | 0.91, 1064, 1362 | 8 ms | 394 ms |
| NFS | 334, 1.5, 12 | 4.1, 224, 447 | 0.97, 1034, 2409 | 3 ms | 72 ms |
| SFTP | 463, 1.9, 2.7 | 3.4, 249, 414 | 0.88, 1069, 1672 | 11 ms | 507 ms |
| HTTP | 278, 1.0, 1.3 | 2.6, 82, 469 | 0.70, 546, 590 | 1 ms | 80 ms |
| WebDAV | 51, 5.1, 7.4 | 2.5, 92, 285 | 0.69, 549, 593 | 7 ms | 84 ms |

The machine was shared with other work and ran at a load average of about 8
during this run. The results matched two earlier runs to within a few percent,
but they are not quiet-machine figures.

A 24-bit/192 kHz FLAC stream needs about 0.6 MB/s. On `wifi` every protocol
streams at four times that or more, and a reconnect returned data within 0.6 s.
On `poor-wifi` the link itself (1 MiB/s) leaves little headroom, and single reads
waited up to 2.4 s, so a player there needs a few seconds of buffer. When the
server does not come back, a `Read` gives up after about the protocol's `RetryTimeout`
(1m, or 90s for NFS), or sooner when its context ends.

FTP and UPnP have no such benchmark, because their replies carry the server's
own address and a simulated link cannot sit in front of them.

### Errors

Errors from every protocol share a few classes. `errors.Is` works with
`fs.ErrAuth` (login refused), `fs.ErrUntrusted` (host key or certificate not
trusted) and `fs.ErrServerChanged`, next to the `io/fs` errors. `fs.Classify(err)`
sorts any error into one class (auth, permission, not-found, unreachable,
timeout, trust, unsupported, server-changed or other), so an application can
pick between asking for a password, a trust prompt and a retry without
knowing the protocol:

```go
switch fs.Classify(err) {
case fs.ClassAuth:
	// ask for other credentials
case fs.ClassUnreachable, fs.ClassTimeout:
	// retry later
}
```

### Connection state and health checks

`fs.WithStateFunc(f)` calls `f(state, err)` when a file system's connection
changes: `connecting` and `connected` at open, `reconnecting` while it redials,
`auth-required`, `trust-required` or `unreachable` when it fails, and `closed`
last, exactly once. `Close` returns after `closed` has been delivered, and an
`Open` that fails delivers the failure state and then `closed` before it
returns. The calls run one at a time on a goroutine of their own, so a slow
handler never holds up a read, but it must not call `Close` on its own file
system, which waits for the handler. Repeats are dropped, and if the handler
falls behind the oldest changes go first. HTTP, WebDAV and UPnP keep no
connection, so their state follows the last request.

`fs.Ping(ctx, fsys)` makes one cheap round trip (an SMB ECHO, an NFS NULL call,
an FTP NOOP, an HTTP HEAD) and updates the state with the result, which suits a
source that sits idle between songs. A file system without a ping returns an
error matching `errors.ErrUnsupported`.

### Watching for changes

`fs.Watch(ctx, fsys, dir)` returns a sequence of `fs.Change` values (created,
removed, renamed, modified or rescan), with paths relative to the root of the
file system. A file system that cannot watch gives one error that matches
`errors.ErrUnsupported`, and the caller polls with `ReadDir`. A rescan means the
server lost track or cannot name the change: list the directory again.

| Protocol | Watch | How | Reports | Default interval |
| --- | --- | --- | --- | --- |
| SMB | Yes | Native `CHANGE_NOTIFY` | Created, removed, renamed, modified, and a rescan after a reconnect | Pushed by the server |
| WebDAV | Yes | Polls `sync-collection` (RFC 6578), if the server has it | Created, modified and removed members of one directory; a rename is a removal plus a creation; a rescan when the sync token expires | 10s (`?watchinterval=`) |
| UPnP | Yes | Polls `SystemUpdateID` | One rescan when the ID changes, for the whole content directory | 30s (`?watchinterval=`) |
| NFS, SFTP, FTP, HTTP | No | | | The caller polls |

### Caching metadata

`fs.Cached` wraps a file system and keeps the results of `Stat` and `ReadDir`
for a fixed time, so a second scan of a library does not ask the server again:

```go
cache := fs.NewMemoryCache(100_000)
fsys = fs.Cached(fsys, cache, 10*time.Minute, fs.WithCacheURL(u))
```

Only metadata is cached: names, sizes, modes and modification times, for single
files and for directory listings. File contents are never cached, and `Open`,
`ReadFile`, `Type` and `Close` go straight to the wrapped file system. Errors
are not cached either, so a missing file is looked up again on every call. A
value served from the cache has no `Sys` data and is not an `IdentityInfo`.

The TTL is the only freshness rule. Within it, a file that was added, removed or
changed on the server is not noticed. A library scanner that rescans a tree
inside the TTL sees the old tree, and new files stay invisible until the
entries expire. Pick a TTL no longer than you can live with, or call
`fs.InvalidateCached(fsys, "Album")` when you know a path changed. Without a
cache, or with a TTL of zero, `Cached` returns the file system unchanged.

Give each server its own key with `fs.WithCacheKey` or `fs.WithCacheURL`.
`WithCacheURL` drops the password and keeps the user name and the query. Without
either option the wrapper gets a random key, so nothing is shared with another
wrapper and nothing survives a restart.

`fs.NewMemoryCache(maxEntries)` is a least-recently-used cache in the process. A
listing counts as one entry plus one per directory entry. `fs.NewDiskCache(dir,
maxBytes)` keeps the entries in files, so they survive a restart. An empty `dir`
means `fs.DefaultCacheDir()`, which is `beatglow-fs/metadata` under the user's
cache directory (`$XDG_CACHE_HOME`, `~/Library/Caches` on macOS,
`%LOCALAPPDATA%` on Windows). The directory is created with mode 0700 and the
files get mode 0600. The cache stays below `maxBytes` by removing the least
recently used files.

The disk cache treats its directory as untrusted. Each file carries a version
and a checksum, and a file that is truncated, damaged, from another version or
too large is ignored and removed. The checksum catches damage; it does not
authenticate, so keep the directory private to the user.

Several processes can share one directory. The last writer of an entry wins,
and a process reads what another wrote when it asks for that key. Each process
enforces the size limit from its own view of the directory, so the total can
exceed `maxBytes` by what the others add until one of them restarts. Processes
do not tell each other about changes: `InvalidateCached` removes the files, but
a memory cache in another process keeps its entry until the TTL runs out.

### Finding servers

Discovery uses mDNS, SSDP, WS-Discovery and NetBIOS. It sends queries and
listens, and never answers or announces anything itself.

`discover.Scan` listens for a while and returns what it heard. `discover.Open`
keeps browsing and presents the network as a file system with one directory per
server:

```go
servers, err := discover.Scan(ctx, 10*time.Second)
for _, s := range servers {
	info := s.Info()
	fmt.Println(s.Type(), info.Name, s.URL().Redacted())
}
```

A `Server` is a file system too: it connects on first use through `fs.Open`, with
the options given to discover. Everything discovery hears is untrusted. It shapes
the URL and display name of a server, and never becomes a credential or a trust
decision.

`discover.Events` reports each server as it is added, updated (name, addresses
or TXT attributes changed) and removed. A server is removed after a goodbye or
when its lifetime runs out without a refresh. The lifetime is clamped to
`discover.WithTTLLimits` (default 0 to 2h), and the table drops a server the
moment it expires, with no polling delay on top:

| Source | Goodbye | Without a goodbye |
| --- | --- | --- |
| mDNS | TTL 0 record: removed 1s later (RFC 6762 grace) | The shorter of the PTR and SRV TTL |
| SSDP | `ssdp:byebye`: removed at once | `CACHE-CONTROL: max-age`, 30m if absent, held to 1s–24h |
| WS-Discovery | `Bye` from the announcing host: removed at once | 10m after the last probe reply or `Hello` |
| NetBIOS | None | 10m after the last answer |

A server that several sources announce is removed when the last one lets it go.

## Protocol support

| Protocol | URL | Variants | Login | References |
| --- | --- | --- | --- | --- |
| NFS | `nfs://host/export` | 3, 4.0, 4.1, 4.2 | AUTH_SYS, AUTH_NONE | [docs/nfs](docs/nfs/README.md) |
| SFTP | `sftp://user@host/path` | 3 | ssh-agent and key files on request, password | [draft-ietf-secsh-filexfer-02](docs/sftp/drafts/draft-ietf-secsh-filexfer-02.txt) |
| SMB | `smb://[DOMAIN;]user@host/share` | 2.0.2 to 3.1.1 | NTLMv2, guest, anonymous | [MS-SMB2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/) |
| WebDAV | `webdav://`, `webdavs://` | | Basic, Digest, Bearer | [RFC 4918](docs/webdav/rfc4918.txt) |
| HTTP | `http://`, `https://` | nginx, Apache, lighttpd, Caddy, IIS and LiteSpeed listings | Basic, Digest, Bearer | [docs/http](docs/http/README.md) |
| FTP | `ftp://`, `ftps://` | FTPS explicit or implicit | user, anonymous | [RFC 959](docs/ftp/core/rfc959.txt), [RFC 3659](docs/ftp/extensions/rfc3659.txt) |
| UPnP | `upnp://host:port/?desc=/rootDesc.xml` | AV, DLNA | none | [docs/upnp](docs/upnp/README.md) |

`file://` and `memory://` are built into `fs`. Each package's documentation
covers signing, encryption, TLS and the other options.

## Server roots

What `scheme://host/` lists, and how a path in the URL is read:

| Protocol | `scheme://host/` lists | A path in the URL | One share or export |
| --- | --- | --- | --- |
| NFS 4 | The server's pseudo-root, with the exports as directories | The export to mount; a path inside the pseudo-root also works | `nfs://host/export`, or `?export=/export` with the URL path as a directory inside it |
| NFS 3 | The server's exports (MOUNT EXPORT) as a pseudo tree, like the NFSv4 pseudo-root | A path naming an export mounts that export | `nfs://host/export`, or `?export=/export` |
| SMB | The server's disk shares as directories; admin (`$`), IPC and printer shares are hidden, and `?hidden=true` shows the `$` shares | The first element is the share, the rest is the path in it | `smb://host/share/path` |
| SFTP | The server's `/` | Absolute; `/~` and `/~/x` are the login directory and `x` in it, and a URL with no path is the login directory | The path is the root |
| FTP | The server's `/` | Absolute; `/~` and `/~/x` as for SFTP, and a URL with no path is the login directory | The path is the root |
| WebDAV | The collection at `/` | The collection to serve | No shares; the path is the root |
| HTTP | The listing page at `/` | The directory listing to serve | No shares; the path is the root |
| UPnP | The ContentDirectory root container (object ID `0`) | Container titles below the root; `?root=<id>` mounts another container | `upnp://host:port/Music?desc=/rootDesc.xml` |

## Packages

| Package | Description |
| --- | --- |
| [`fs`](https://pkg.go.dev/github.com/BeatGlow/fs) | Core interfaces, the URL registry, `Union`, `Mount`, `Sub`, `WithTimeout`, credentials, and the `file://` and `memory://` file systems. |
| [`fs/all`](https://pkg.go.dev/github.com/BeatGlow/fs/all) | Imports every protocol package except `fs/discover`. |
| [`fs/discover`](https://pkg.go.dev/github.com/BeatGlow/fs/discover) | Finds servers on the LAN and presents them as a file system. |
| [`fs/ftp`](https://pkg.go.dev/github.com/BeatGlow/fs/ftp) | Reads FTP and FTPS servers. |
| [`fs/http`](https://pkg.go.dev/github.com/BeatGlow/fs/http) | Reads directory listings served over HTTP and HTTPS. |
| [`fs/nfs`](https://pkg.go.dev/github.com/BeatGlow/fs/nfs) | Reads NFSv3 and NFSv4 exports. |
| [`fs/sftp`](https://pkg.go.dev/github.com/BeatGlow/fs/sftp) | Reads SFTP servers over SSH. |
| [`fs/smb`](https://pkg.go.dev/github.com/BeatGlow/fs/smb) | Reads SMB 2 and 3 shares. |
| [`fs/upnp`](https://pkg.go.dev/github.com/BeatGlow/fs/upnp) | Reads UPnP AV and DLNA media servers. |
| [`fs/webdav`](https://pkg.go.dev/github.com/BeatGlow/fs/webdav) | Reads WebDAV servers. |

## Development

`make check` runs goimports, the pure-Go check, `go vet`, golangci-lint and the
race tests. Integration tests against real servers in Docker use the
`integration` build tag; [test/integration](test/integration/README.md) describes
them. [Live testing](docs/live-testing.md) records results against real servers
on a home network. [AGENTS.md](AGENTS.md) has the rules for contributors,
including the clean-room rule for the NFS, SFTP, SMB and FTP clients.

## License

BeatGlow FS is released under the [MIT License](LICENSE.md).
