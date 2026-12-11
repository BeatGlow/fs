# AGENTS.md

Guidance for AI agents and contributors working on `github.com/BeatGlow/fs`.

## Language constraints

- **Pure Go only.** Everything in this project must be written in Go.
- **No cgo.** Do not `import "C"` or add any dependency that requires cgo. The module must build with `CGO_ENABLED=0`.
- **No shared object loading.** Do not use `github.com/ebitengine/purego` (or similar `dlopen`-style loaders, `plugin`) to load `.so`/`.dylib`/`.dll` files.

These rules are enforced by the `pure-go` pre-commit hook (`scripts/check-pure-go.sh`) and the `depguard` linter in `.golangci.yml`.

## Clean-room rule (NFS, SFTP, SMB and FTP clients)

The NFSv4 client (`nfs/`, `internal/xdr`, `internal/xdrgen`, `internal/sunrpc`) is a clean-room
implementation. Allowed references: `docs/nfs/**` (RFCs and extracted XDR),
the Go standard library and its documentation, and this repository's own code. Do **not** read,
search for or copy from other NFS/RPC/XDR implementations (Linux kernel, libnfs, nfs-ganesha
source, go-nfs*, rpcgen output, etc.). Running NFS-Ganesha as a black-box test server is allowed.

The SFTP client (`sftp/`, its `internal` packages) is clean-room too. Allowed references: `docs/sftp/**`, the
Go standard library, and the `golang.org/x/crypto/ssh` documentation. `x/crypto/ssh` (with `knownhosts` and
`agent`) is allowed as the SSH transport, but the SFTP subsystem protocol is ours. Do **not** read, search for
or copy from other SFTP implementations (`pkg/sftp`, OpenSSH `sftp-client.c` and `sftp-server.c`, libssh2,
etc.). Running OpenSSH `sshd` as a black-box test server is allowed.

The SMB client (`smb/`, its `internal` packages, and `internal/spnego`, `internal/ntlm`, `internal/cmac`,
`internal/ccm` and `internal/dcerpc`) is clean-room too. Allowed references: `docs/smb/**` and the RFCs and
specifications it indexes, the Go standard library, and the `golang.org/x/...` documentation. Do **not** read,
search for or copy from other SMB, CIFS, NTLM, SPNEGO or DCE/RPC implementations (Samba source, smbclient,
cifs-utils, go-smb2, Impacket, Wireshark dissectors, etc.). Running Samba as a black-box test server is
allowed, and so are packet captures of our own client talking to it.

The FTP client (`ftp/`, its `internal` packages, `internal/portrange`) is clean-room too. Allowed references:
`docs/ftp/**`, the shared RFCs at the top of `docs/`, the Go standard library, and this repository's own code.
Do **not** read, search for or copy from other FTP implementations (`jlaffaye/ftp`, curl's `ftp.c`, lftp,
vsftpd, pure-ftpd, ProFTPD, etc.). Running vsftpd and pure-ftpd as black-box test servers, and lftp or curl as
black-box reference clients, is allowed.

## Reference documents

Protocol specifications live in `docs/<protocol>/`. References shared by more
than one protocol (IANA registries such as port numbers, URI, TLS, DNS,
GSS-API) go at the top of `docs/` and are indexed in `docs/README.md`;
protocol folders link to them instead of keeping copies.

## Go style

All Go code follows [`docs/go-style.md`](docs/go-style.md), an extract of the Google Go Style
Guide. Read it before writing or reviewing Go code.

## Formatting

Format Go code with `goimports -local github.com/BeatGlow/fs` (or `make fmt`), not `gofmt`.
It formats as gofmt does and also sorts imports into three groups: standard library, other
modules, then this module. The `goimports-check` pre-commit hook and golangci-lint reject
files formatted any other way.

Name an import only when two imports in the same file would otherwise have the same name.
Then rename the upstream package and keep this module's own name: `io/fs` next to
`github.com/BeatGlow/fs` becomes `gofs`, and `net/http` next to our `http` package becomes
`gohttp`. When both come from outside the module, name the one that reads better
(`crand "crypto/rand"` next to `math/rand/v2`). The one exception is a path whose last
element looks like a major version, such as `nfs/internal/v4`: goimports names those imports
itself, so keep the name it writes.

## Go rules

- **No `unsafe`.** Ever, in library or test code.
- **Avoid reflection.** Prefer generics, interfaces, code generation (as `internal/xdrgen` does)
  or plain code. The one exception is `internal/urlopt`, which must read struct tags; it runs
  once per `fs.Open`, never on a read path. Tests may use `reflect.DeepEqual` when `==` and
  `slices.Equal` don't fit. `depguard` enforces both rules.

## Protocol options

Every protocol package (`nfs`, later `smb`, `sftp`, ...) exposes a single `Options` struct and
follows the same conventions:

- URL query parameters map to fields with `url:"name"` struct tags and are parsed by
  `internal/urlopt` (`urlopt.Decode`). Fields that can't come from a URL (dialers, loggers,
  credential providers) have no tag. Unknown or repeated parameters are errors.
- Every field has a doc comment that states its meaning, unit, default and limits, and its
  query parameter name.
- Fields are separated by a blank line, one field per declaration (no `UID, GID uint32`).
- Defaults are applied in one place (an unexported `resolved()`-style method), after decoding.
- Durations use `time.Duration` (URL form `30s`), sizes are plain integers in bytes.
- Default timeouts and the limits that protect the caller come from `internal/defaults`
  (`defaults.DialTimeout`, `CallTimeout`, ..., `MaxReadFile`, `MaxOpenFiles`, `MaxEntries`,
  `UserAgent`). The exported `Default*` constants are set from them. A package that needs another
  value keeps it local, with a comment saying why. Limits that follow from the wire format (read
  sizes, in-flight requests, response byte caps, XML depth) stay per protocol. Defaults shared only
  by the HTTP-based packages (`MaxConnsPerHost`, `MaxInFlight`, `MaxRedirects`, `MaxRangeBytes`,
  `ReadAheadBytes`) are the `httpx.Default*` constants.
- Errors that mean the same thing in every protocol are shared: `fs.ErrChanged` for a file that
  changed after it was opened, `fs.ErrFileTooLarge` for a ReadFile over `MaxReadFile`. A package
  wraps them with its prefix (`fmt.Errorf("sftp: %w", fs.ErrChanged)`) instead of defining its own.
- Every option is also settable from Go code with a `With*` function returning the package's
  `Option` type (`type Option func(*Options)`), which implements `fs.OpenOption` by calling
  `cfg.AddProtocolOption(o, <the package's kinds>...)`. One `With*` per option, except that options
  normally set together share one function (`nfs.WithIdentity(uid, gid, gids...)`,
  `http.WithTimeouts(dial, tlsHandshake, responseHeader, stall)`). Each `With*` has a doc comment
  naming the fields it sets and the matching URL parameters. In a grouped `With*` of timeouts,
  limits or sizes, a zero argument leaves that field as it was (the URL's value, an earlier option's,
  or the default), so one call can set some fields and keep the rest. `WithIdentity` is exempt: 0 is
  root.
- A list option (a comma-separated URL value) gets one `With*` per element form instead, and each
  call appends to the list rather than replacing it. `ports=1234,5000-6000` is the same as
  `ftp.WithPort(1234), ftp.WithPortRange(5000, 6000)`; the URL's elements come first, then the
  options' in the order given.
- Precedence: defaults, then URL query parameters, then `With*` options in the order given to
  `fs.Open`. Openers apply `cfg.ProtocolOptions(kind)` after `urlopt.Decode` and before `resolved()`.
  `fs.Open` rejects an option meant for another kind (`fs.ErrOptionKind`).
- Package `Dial` functions take `...fs.OpenOption`, so protocol `With*` options and the `fs` options
  (`fs.WithCredentials`, `fs.WithLogger`) mix freely. Protocol packages don't duplicate the `fs` options.
- All of a package's options live in its `options.go`: the `Options` struct, the `Option` type,
  every `With*` function, defaults (`resolved()`) and option validation. The root `fs` package
  keeps `OpenConfig`, `OpenOption`, `WithCredentials`, `WithLogger`, `ConfigDir` and `WithConfigDir` in `options.go`.

## Logging

- Only package `fs` exposes a logger: `fs.WithLogger(*slog.Logger)`. Protocol packages have no
  `Logger` field and no `WithLogger` of their own; their openers and `Dial` functions take
  `...fs.OpenOption`, so `fs.WithLogger` and `fs.WithCredentials` work with both.
- Without `fs.WithLogger` nothing is logged, including warnings. `fs.WithLogger(nil)` logs through
  `slog.Default()`. No third-party logging dependency; other libraries plug in via `slog.Handler`.
- Internally, packages hold an unexported `logx.Logger` (`internal/logx`); a nil Logger (the zero value) is
  disabled and allocation-free. Hot paths check `Enabled` before building attributes.
- Debug for protocol events (reconnect, retry, session rebuild, listing restart); Warn for
  degraded or insecure behaviour. No Info or Error: errors are returned, never logged and returned.
- Use the `logx.Key*` attribute keys. Never log secrets, credentials, URL userinfo or
  `Authorization` headers.

## Cross-protocol rules

Credentials:

- Ask the provider lazily, only when the server demands authentication. `Attempt` counts per host
  and realm, starting at 1. Stop with an authentication error on `fs.ErrNoCredentials` or after 3
  attempts.
- Keep accepted credentials per host and realm for the life of the FS only. Never write them anywhere.
  Drop them when a redirect changes origin.
- A password in the URL userinfo is a static fallback, used only when no provider is set.
- SSH key passphrases come from a `fs.CredentialRequest` with `Realm: "key:<fingerprint>"`; the
  answer's `Password` is the passphrase. Host-key trust goes through `fs.TrustProvider`.
- Requests carry `fs.RequestURL(u)` (password removed, user kept). Logs and errors about URLs the
  server chose (redirect targets, retries) use `logx.URL(u)`. Errors about the URL the caller passed
  may use `u.Redacted()`.

TLS trust (`internal/httpx`, so `http` and `webdav`), in order:

1. Normal verification, with the roots of `WithTLSConfig`, else `fs.WithRootCAs`, else the system
   roots.
2. Fingerprints from `fs.TrustFingerprints`.
3. The credentials helper's `fs.TrustProvider`, if it has one. An accepted fingerprint is
   remembered for the life of that FS.
4. Fail with the verification error.

A handshake has no context, so the trust provider runs under the transport's TLS handshake timeout.
A `tls.Config` with its own `VerifyConnection`, or `WithInsecure`, skips this.

Context:

- A nil `context.Context` is valid everywhere and means no cancellation and no deadline. The plain
  `io/fs` and `io` methods call the `*Context` variant with a nil context.
- An operation that doesn't apply returns a `*PathError` wrapping `ErrInvalid` (`ReadAtContext` and
  `SeekContext` on a directory, `ReadDirContext` on a regular file).
- Check `ctx.Err()` before starting, and interrupt in-flight network I/O. Errors wrap `ctx.Err()`
  inside a `*PathError`, so `errors.Is(err, context.Canceled)` holds.
- Don't store a caller's context in a struct. The exceptions are `fs.Reader` and the lifetime
  context each network FS creates at open and `Close` cancels, which stops dials and calls in flight
  (annotate it `//nolint:containedctx` with the reason where the linter fires).
- `DirEntry.Info` takes no context. An entry whose `Info` makes a request implements
  `InfoContext(ctx)`; `fs.EntryInfoContext` calls it.

## Package layout

- Reusable building blocks that are not NFS-specific go in `internal/` (e.g. `internal/xdr`,
  `internal/xdrgen`, `internal/sunrpc`).
- NFS-specific code that is not public API goes in `nfs/internal/*`.
- The public API of `github.com/BeatGlow/fs/nfs` stays small: `Dial`, `Options`, `FS`, `File`, `Error`.
- Dependencies are limited to the standard library and `golang.org/x/...` (enforced by `depguard`). Prefer the standard library. One exception: `github.com/adrg/xdg`, which the maintainer chose to locate the XDG config directory. It is pure Go, and the root `fs` package is its only user: it sets `fs.ConfigDir`, the base directory for files the library keeps for the user (the SFTP client's `ssh_known_hosts`). Protocol packages take that directory from `OpenConfig.ConfigDir()`, which `fs.WithConfigDir` overrides, and never import `xdg` themselves.

## Skills

Agents writing Go code in this repo must load and follow these skills:

| Requirement | Skills |
|---|---|
| **Required** | `go-coding`, `go-test-quality`, `go-test-table-driven`, `go-error-handling`, `go-concurrency-review`, `go-context`, `go-defensive-coding` (all server input is untrusted), `go-naming`, `go-documentation`, `go-interface-design` |
| **Optional** (use when relevant) | `go-security-audit` (decoders, limits), `go-performance-review`, `go-code-review`, `go-architecture-review`, `go-project-layout`, `go-observability`, `go-modernize`, `go-dependency-audit`, `go-troubleshooting`, `go-data-structures`, `security-review` |
| **Required for prose** | `humanizer`: run it over every Markdown document and every Go doc comment/package doc you write or substantially change, before committing |
| Not applicable | `go-api-design`, `go-grpc`, `go-graphql`, `go-openapi`, `go-database`, `go-cli`, `go-binary-size`, `go-build-release` |

## Testing

- Table-driven tests with `t.Parallel()`; no assertion libraries.
- Concurrency-sensitive code is tested under `-race`; timing and goroutine-leak tests use
  `testing/synctest`.
- Decoders of untrusted input have fuzz tests.
- Integration tests against NFS-Ganesha in Docker use the `integration` build tag and run with
  `make integration` (not in pre-commit).
- Target coverage: at least 85% per package. `make cover` prints each package's coverage and lists
  the ones below the target; it is a report and never fails.

## Workflow

- The library is read-only: `FS` = `io/fs.FS` + `Type() string`. Do not add write operations.
- Run `make check` (or `pre-commit run --all-files`) before committing: goimports, `go mod tidy -diff`, go vet, golangci-lint, go test, go test -race.
- `go.mod` and `go.sum` must be what `go mod tidy` writes. `make hooks` installs a pre-push hook that runs
  `scripts/check-go-mod-tidy.sh`, and CI runs it too. After changing a dependency, run `go mod tidy` and commit both files.
- Commit messages and PR descriptions carry no AI attribution: no `Co-Authored-By` trailer for an AI
  tool, no "Generated with ..." line. The `no-ai-attribution` commit-msg hook (`scripts/check-commit-msg.sh`)
  rejects them; `make hooks` installs it. Check a branch with `scripts/check-commit-msg.sh --range origin/main..HEAD`.
