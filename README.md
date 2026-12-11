<!-- markdownlint-disable MD033 MD041 -->
<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/readme/hero-light.svg">
  <img alt="BeatGlow FS: open network shares as io/fs file systems in pure Go" src="assets/readme/hero-dark.svg" width="100%">
</picture>
<!-- markdownlint-enable MD033 MD041 -->

[Overview](#overview) | [Install](#install) | [Quick start](#quick-start) |
[Core concepts](#core-concepts) | [Protocols](#protocol-support) |
[Packages](#packages) | [Development](#development) | [License](#license)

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

`fs.Helper` can also supply SSH private keys (`Keys`) and decide on unknown host
keys and certificates (`Trust`). `fs.WithLogger(logger)` turns on debug logging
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
