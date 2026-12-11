# fs

`github.com/BeatGlow/fs` provides a file system interface and read-only network clients.
It is built for programs that play and index media from network shares. Every file
system implements `io/fs.FS`, so code written against the standard library works
unchanged. On top of that it adds context variants of every call, identity and change
tokens for indexing, and a URL registry that opens any supported share from one string.

It is pure Go (`CGO_ENABLED=0`). Its only dependencies are the standard library and
`golang.org/x/...`.

| Package | Opens | Notes |
|---|---|---|
| `fs` | `file://`, `memory://` | Core interfaces, `Union`, `Mount`, `Sub`, `WithTimeout`, credentials |
| `fs/nfs` | `nfs://host/export` | NFSv4.0, 4.1 and 4.2, AUTH_SYS or AUTH_NONE |
| `fs/sftp` | `sftp://user@host/path` | SFTP v3 over SSH: agent, key files, password, known_hosts |
| `fs/smb` | `smb://[DOMAIN;]user@host/share/path`, `smb://host/` | SMB 2.0.2 to 3.1.1: NTLMv2, signing, encryption; `smb://host/` lists the shares |
| `fs/webdav` | `webdav://`, `webdavs://` | PROPFIND and Range reads, Basic, Digest and Bearer auth |
| `fs/http` | `http://`, `https://` | Directory listings from nginx, Apache, lighttpd and similar servers |
| `fs/ftp` | `ftp://`, `ftps://` | FTP and FTPS (explicit AUTH TLS or implicit), anonymous or user login |
| `fs/upnp` | `upnp://host:port/?desc=/rootDesc.xml` | UPnP AV / DLNA media servers (MiniDLNA, Jellyfin, NAS boxes); tags from DIDL-Lite |
| `fs/discover` | (no URL) | Finds servers on the LAN with mDNS, SSDP, WS-Discovery and NetBIOS |
| `fs/all` | every scheme above | Imports every protocol package except `fs/discover` |

## Opening a share

Each protocol package registers its URL schemes when it is imported. Import the ones you
need for their side effect and open by URL:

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

To register every supported scheme at once, import `github.com/BeatGlow/fs/all` instead.

Query parameters set the protocol's options. The `Options` type of each package
lists them, and an unknown or repeated parameter is an error. The same options exist
as Go functions, which apply after the URL in the order given (import the package
without the underscore to use them):

```go
fsys, err := fs.Open(ctx, "nfs://nas.local/mnt/music",
	nfs.WithIdentity(1000, 1000),
	nfs.WithPrivilegedPort(), // for Linux exports with the default "secure" option
)
```

Rather than putting a password in the URL, pass a credentials provider. The file system
calls it only when the server asks for a login, and never logs what it returns:

```go
creds := fs.NewHelper(fs.Helper{
	Credentials: func(ctx context.Context, req fs.CredentialRequest) (fs.Credentials, error) {
		return askUser(ctx, req) // your prompt or keychain lookup
	},
})
fsys, err := fs.Open(ctx, "sftp://alice@nas.local/music", fs.WithCredentials(creds))
```

An SMB URL without a user logs in anonymously (or as guest) first and asks the provider
only when the server refuses. A URL without a share opens the whole server, with one
directory per share, which suits the `smb://host/` entries that `fs/discover` reports:

```go
fsys, err := fs.Open(ctx, "smb://nas.local/", fs.WithCredentials(creds))
shares, err := fs.ReadDir(fsys, ".") // music, photos, ...
```

`fs.Helper` can also supply SSH private keys (`Keys`) and decide on unknown host keys
and certificates (`Trust`). `fs.WithLogger(logger)` turns on debug logging through
`log/slog`; without it nothing is logged.

## Walking a library

`fs.WalkDirContext` works like `fs.WalkDir` from the standard library, but passes a
context to every listing, so a walk of a large share can be cancelled or given a
deadline. `fs.WalkDir` is the same walk with no cancellation. On network file systems
an entry's info comes from the directory listing and costs no extra round trip. The
exception is HTTP with `statmissing`, which sends a HEAD for a file the listing gave
no exact size for; `fs.EntryInfoContext(ctx, d)` keeps that request under ctx.
`fs.FileID` and `fs.Version` give an identity and a change token, so an indexer can
skip unchanged files and spot renames:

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

## Reading tags and playing

Regular files implement `io.ReaderAt` and `io.Seeker`, so a tag reader can fetch the
first and last few kilobytes without reading the whole file:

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

When a context ends, calls in flight are interrupted and return an error that wraps
`ctx.Err()`. The file system stays usable. `fs.WithTimeout(fsys, d)` gives every call
made without a context a deadline of its own.

## Finding servers

`discover.Scan` listens for a while and returns what it heard. `discover.Open` keeps
browsing and presents the network as a file system with one directory per server:

```go
servers, err := discover.Scan(ctx, 10*time.Second)
for _, s := range servers {
	info := s.Info()
	fmt.Println(s.Type(), info.Name, s.URL().Redacted())
}
```

A `Server` is a file system too: it connects on first use through `fs.Open`, with the
options given to discover. Everything discovery hears is untrusted. It shapes the URL
and display name of a server, and never becomes a credential or a trust decision.

## Development

`make check` runs goimports, the pure-Go check, `go vet`, golangci-lint and the race
tests. Integration tests against real servers in Docker use the `integration` build
tag; see `test/integration/README.md`. Results of testing against real servers on a
home network are in `docs/live-testing.md`. Rules for contributors, including the
clean-room rule for the NFS, SFTP, SMB and FTP clients, are in `AGENTS.md`.

## License

MIT, see `LICENSE.md`.
