# Go Style for `personal/fs`

> Condensed extract of the Google Go Style Guide, tailored for AI coding agents
> working on this repo. Source: <https://google.github.io/styleguide/go/>
> (overview, `guide`, `decisions`, `best-practices`), licensed
> [CC-BY 3.0](https://creativecommons.org/licenses/by/3.0/). Condensed extract,
> retrieved 2026-12-08. Written in our own words; consult the original for
> rationale and edge cases.

**Project constraints that sharpen the rules below** (see `AGENTS.md`):

- Go 1.27 library module `personal/fs`; **stdlib only** (no `cmp`, `testify`, etc.).
- Pure Go, no cgo, no `plugin`/`purego`.
- Read-only: `FS` = `io/fs.FS` + `Type() string`. No write APIs.
- Library code: **no panics on bad input, no `os.Exit`/`log.Fatal`, no global
  mutable state beyond registries.**
- `make check` before committing.

## Contents

1. Principles
2. Formatting & imports
3. Naming
4. Comments & docs
5. Errors
6. API design
7. Concurrency
8. Testing
9. Miscellaneous
10. Checklist for reviewers

---

## 1. Principles

Readable code wins. In priority order: **clarity** (a reader can tell what the
code does and why), **simplicity** (the least mechanism that does the job),
**concision** (high signal-to-noise; no ceremony), **maintainability** (easy
to change correctly; no hidden coupling), **consistency** (match the
surrounding package and the standard library). When rules conflict, the
earlier one wins. Optimise for the reader, not the writer; code is read far
more than written. Prefer boring, obvious constructs over clever ones. If you
need a comment to explain *what* a line does, rename or restructure first.

---

## 2. Formatting & imports

### Formatting

- All code is `gofmt`/`goimports` clean. No exceptions, no manual alignment.
- No fixed line-length limit. Don't wrap code just to hit a column; refactor
  instead when a line is hard to read (extract a local variable, shorten
  names). Don't split a line just because it is long, and don't split
  function signatures arbitrarily.
- Keep a function signature on one line when reasonable. If it must wrap,
  put one parameter per line and keep the closing `)` aligned with `func`.
- Composite literals: use **field names** for structs from other packages
  (and generally anywhere the struct has more than ~2 fields). Omit repeated
  type names inside slice/map literals (`[]Point{{1, 2}, {3, 4}}`). Matching
  braces go on the same indentation level as their opener.
- Omit zero-value fields in literals when that makes the literal clearer;
  keep them when explicitness matters (e.g. a table of cases).
- Prefer `var s []T` (nil slice) over `s := []T{}` unless you need non-nil
  (e.g. JSON `[]`). Don't make API behaviour depend on nil vs. empty; callers
  use `len(s) == 0`.
- Keep conditionals simple: no `else` after `return`; no deeply nested ifs.
  Don't use `switch` fall-through tricks; a redundant `break` at the end of a
  case is noise, but `break` inside `for`+`switch` needs a label to exit the
  loop.

### Imports

Group in this order, separated by blank lines (goimports enforces it):

```go
import (
	"context"
	"fmt"
	"io/fs"

	"personal/fs/internal/xdr"
)
```

1. Standard library.
2. Everything else (this project: `personal/fs/...`). Since there are no
   third-party deps, a single second group is enough.

Rules:

- **No dot imports** (`import . "pkg"`) anywhere except, rarely, tests that
  cannot otherwise avoid an import cycle. Not in library code.
- **No blank imports** (`import _ "pkg"`) outside `package main` and tests.
  Library packages must not hide side effects behind blank imports.
  *Exception for this repo:* backend packages that register themselves via
  `init()` are imported blank **only by the binary/test that wants them**,
  never by the registry package itself.
- **Rename imports only to avoid a collision** or when the package name is
  unhelpful. Renamed names are lowercase, no underscores, and consistent
  across the repo (e.g. `nfsv4 "personal/fs/nfs/v4"` if needed, not `v4`
  in one file and `nfs4` in another).
- Don't alias to shorten; fix the package name instead.
- Don't import a package under a name that shadows a local variable you
  need; rename the variable.

---

## 3. Naming

General: names describe *what* not *how*; avoid repeating information the
context already carries. Use `MixedCaps`/`mixedCaps`, never underscores or
`ALL_CAPS`/`kConstant`. (Only test function names and generated code may use
underscores, e.g. `TestReadDir_NotFound`.)

### Packages

- Lowercase, single word, no underscores or mixedCaps: `registry`, `union`,
  `mount`, `xdr`.
- **No `util`, `common`, `helpers`, `misc`, `base`, `types`, `shared`.** Name
  the package for what it provides (`xdr`, `rpc`, `pathutil` is borderline;
  prefer a specific noun).
- **No stutter.** Callers write `registry.Open`, not `registry.RegistryOpen`;
  `mount.Table`, not `mount.MountTable`. Likewise a function named after the
  package it returns from (`nfs.NewNFSClient`) should be `nfs.NewClient`.
- Don't make package names so generic they force renaming at import sites
  (`fs`, `errors`, `url` collide with stdlib; our module's `fs` root package
  is the one exception because it *is* the abstraction; import stdlib as
  `iofs "io/fs"` only if a collision is unavoidable).
- Avoid package names callers commonly use as variable names (`buffer`,
  `count`, `user`).

### Receivers

- 1–2 letters, abbreviation of the type, **same name on every method** of
  that type. `func (c *Client) ...`, `func (u *Union) ...`, never `this`,
  `self`, or `client` in one method and `c` in another.
- Omit the name if the method doesn't use the receiver (`func (*Client) Type() string`).

### Initialisms and acronyms

Keep the same case throughout the word: all caps when exported or at the
start of a name, all lower when unexported at the start.

| Prefer | Avoid |
|---|---|
| `ID`, `userID`, `fileID` | `Id`, `userId` |
| `URL`, `parseURL` | `Url`, `parseUrl` |
| `NFS`, `nfsClient`, `NFSv4` (version suffix stays as written) | `Nfs` |
| `RPC`, `rpcConn`, `xdrDecoder`, `XDRReader` | `Rpc`, `XdrReader` |
| `HTTP`, `TCP`, `UID`, `GID`, `FH` (file handle) | `Http`, `Tcp` |

Multi-initialism names stay consistent: `NFSRPCError`, `readXDRString`.
Mixed forms like `iOS`/`gRPC` follow the original product style when the
leading letter's case is dictated by export status (`gRPCConn` unexported,
`GRPCConn` exported).

### Getters and setters

- **No `Get` prefix.** `Name()`, not `GetName()`. If the method does real
  work or can fail, use a verb that says so: `Fetch`, `Lookup`, `Compute`,
  `Read`.
- Setters, when they exist at all (rare here: the library is read-only and
  prefers immutable values), use `SetName`.
- Boolean-returning methods read as questions: `IsDir`, `HasPrefix`.

### Variable names

Length is proportional to scope and inversely proportional to how often it
is used.

- Tiny scope (loop, 1–5 lines): `i`, `n`, `b`, `r`, `w`, `f`, `fi`.
- Larger scope: descriptive: `handle`, `entries`, `mountTable`.
- Don't encode the type (`nameString`, `userSlice`, `errErr`) unless two
  variables of the same concept with different types coexist
  (`limitStr`, `limit`).
- Don't repeat the package/function context: inside package `mount`, a
  variable `mountPoint` is fine but a function `mount.MountPoint()` stutters.
- Single-letter conventions: `err`, `ctx`, `ok`, `t`/`b`/`m`/`f` for
  testing types, `p` for a path/slice of bytes depending on convention
  (`io.Reader.Read(p []byte)`), `fsys` for an `fs.FS` (matches stdlib; avoids
  shadowing the package alias).
- Don't use names that shadow built-ins or imported packages (`len`, `new`,
  `copy`, `error`, `path`, `url`, `fs`).

### Constants

- `MixedCaps`, never `ALL_CAPS` or `kFoo`. Name by role, not value:
  `MaxNameLen`, not `Value255`. Enumerations from a protocol:
  `OpOpen`, `StatusOK`, with a shared prefix, not bare `Open`.
- Protocol-defined numeric constants should carry the spec name converted to
  MixedCaps (`NFS4ERRStale` → `ErrStale`; document the spec name in the
  comment).
- Typed constants + `iota` for enums; give the type a `String()` method if it
  will be printed or logged.

### Functions and methods

- Don't repeat the receiver/package/return type in the name: `fsys.Open`,
  not `fsys.OpenFile` unless it differs; `Union.Add`, not `Union.AddLayer`
  when unambiguous.
- Functions that return something are nouns (`Lookup`, `Mounts`); functions
  that do something are verbs (`Register`, `Close`). Don't prefix with
  `Do`/`Handle`/`Process` unless it's accurate.
- Constructors: `NewX` returns `*X`/`X`; if the package has a single main
  type, `New`.
- Functions that differ only by input type may add a suffix
  (`ParseBytes`, `ParseString`), but prefer one function if generics or
  `io.Reader` can express it.
- Don't name functions after their implementation (`ReadWithBufio`).

### Test names

- `TestFuncName`, `TestType_Method`, `TestType_Method_Condition`
  (underscores allowed here). Subtest names: short, lowercase-ish,
  describing the input/scenario (`"empty path"`, `"not found"`).
- Helper packages for test doubles: `fstest`-style; name doubles after
  behaviour (`failingFS`, `slowReader`), not `mock`/`fake` alone.

---

## 4. Comments & docs

### Doc comments

- **Every exported name has a doc comment.** It is a full sentence that
  **begins with the name** and ends with a period:

  ```go
  // Open returns the named file, or an error satisfying errors.Is(err, fs.ErrNotExist)
  // if it does not exist.
  func (u *Union) Open(name string) (fs.File, error)
  ```

- Say what the thing *does or means*, not what its signature already says.
  Document the non-obvious: ownership, zero value, nil handling, which errors
  are returned, whether it is safe for concurrent use, whether it blocks,
  what the caller must close.
- Unexported declarations: comment when behaviour isn't obvious; same style.
- Comment the **why** (constraint, protocol quirk, spec section, workaround)
  rather than the what. Cite RFC sections for protocol behaviour:
  `// RFC 7530 §16.2.4: servers may return NFS4ERR_DELAY; retry with backoff.`
- Don't restate the code in prose; delete comments that rot.
- Struct fields: comment those whose meaning/units/invariants aren't obvious.
- Don't leave commented-out code; use version control. `TODO(name): ...` with
  an owner or issue.

### Package comments

- Exactly one per package: directly above `package x`, no blank line, begins
  `// Package x ...`. Put it in `doc.go` if long.
- For `main` packages: `// The foo command ...` or `// Binary foo ...`.
- State purpose, main entry points, and concurrency/stability guarantees.

### Deprecation

```go
// Deprecated: Use NewClient instead.
func Dial(...) 
```

The paragraph must start with `Deprecated:` on its own line. Say what to use
instead.

### Godoc formatting

- Blank line separates paragraphs. Indent a block by one tab/space for a
  code block. Lists: `-` or `1.` markers, indented.
- Headings: a line starting `# Title` surrounded by blank lines.
- Links: `[Name]` doc links (`[io/fs.FS]`, `[Client.Close]`) or
  `[text]: URL` definitions. Don't put raw HTML.
- Keep comment lines ≲80 columns for readability (soft; not enforced).
- Runnable examples go in `Example*` test functions (they appear in godoc and
  are verified by `go test`).

### Named results

Use named results only to document meaning of same-typed values
(`(lo, hi int)`) or when a deferred closure must modify them (e.g. to wrap an
error). Never just to enable naked `return` in a long function.

---

## 5. Errors

### Basics

- Return `error` as the **last** result. Never return a pointer to a concrete
  error type as `error` (typed-nil trap).
- Error strings: **lowercase first letter, no trailing punctuation**, no
  newline; they get embedded in longer messages
  (`"nfs: lookup %q: %w"`). Exception: proper nouns/initialisms.
  Messages describe the failure, not `"failed to ..."` boilerplate repeated at
  every layer (`"open %q: %w"`, not `"failed to open %q: %w"`).
- Don't prefix with the package name redundantly if the caller will already
  wrap with context; do include a short `op` prefix when constructing a leaf
  error in a protocol layer (`"xdr: short buffer"`).

### Wrapping

- Use `fmt.Errorf("context: %w", err)` when callers **should** be able to
  `errors.Is/As` the underlying error. Using `%w` makes the wrapped error
  part of your API contract: document it, and keep it stable.
- Use `%v` when you want to **hide** the cause (translating across an
  abstraction boundary, avoiding leaking an internal/protocol-specific
  type), or when the cause is not meaningful to callers.
- Put `%w` at the **end**: `"read %q: %w"`.
- Add context the underlying error does *not* already have. Don't wrap with
  the function name if the callee's error already includes the path.
  `*fs.PathError` already contains op+path: don't add them again.
- For `fs.FS` implementations, return `*fs.PathError` with `Op`, `Path`, and
  `Err` set to a standard sentinel (`fs.ErrNotExist`, `fs.ErrPermission`,
  `fs.ErrInvalid`, `fs.ErrExist`), mapping protocol statuses to those
  sentinels so `errors.Is(err, fs.ErrNotExist)` works for callers.

```go
// Good
return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}

// Bad: loses the standard sentinel, stuttering text, unusable with errors.Is
return nil, errors.New("Failed to open file: not found.")
```

### Sentinel vs. typed errors

- **Sentinels** (`var ErrX = errors.New("...")`) for conditions callers branch
  on and that carry no extra data. Export only if callers need them;
  document when they're returned. Compare with `errors.Is`, never `==` on
  wrapped errors, never by string matching.
- **Typed errors** (`type StatusError struct{ Code uint32; ... }`) when
  callers need structured data (e.g. the NFS status code). Implement
  `Error() string`, and `Unwrap()`/`Is()` if mapping to sentinels. Callers use
  `errors.As`. Return as `error`, with a pointer or value receiver
  consistently.
- Don't create an error type just to attach a message.
- Don't export both a sentinel and a type for the same condition.

```go
var nfsErr *StatusError
if errors.As(err, &nfsErr) && nfsErr.Code == StatusStale { ... }
```

### Handling

- **Handle an error exactly once**: return it (possibly wrapped), *or* log it,
  *or* degrade gracefully. **Don't log and return**: this duplicates noise
  up the stack. Library code generally doesn't log at all; if a logger is
  needed, accept `*slog.Logger` via options.
- Never discard errors silently. If ignoring is correct, say why
  (`_ = f.Close() // read-only; nothing to flush`), and prefer
  `defer` patterns that surface close errors when it matters.
- **Indent error flow**: handle the error first and return; keep the
  happy path at the left margin. No `else` after a returning `if err != nil`.

```go
// Good
v, err := read()
if err != nil {
	return err
}
use(v)

// Bad
if v, err := read(); err == nil {
	use(v)
} else {
	return err
}
```

  (If `v` is needed beyond the `if`, don't use the `if v, err := ...` form.)

- **Avoid in-band errors** (`-1`, `""`, `nil` meaning failure). Return an
  extra `error` or `ok bool`.

### Panics

- Library code **never panics on bad input** (malformed server replies,
  truncated XDR, bad paths, nil args from callers where an error is
  feasible). A decoder fed garbage returns an error.
- Panic is acceptable only for **programmer errors/impossible states** that
  can't be triggered by external input (e.g. unreachable `default` in an
  exhaustive switch on an internal enum, registering the same backend name
  twice in `init`, mirroring `database/sql.Register`). Document it.
- `init`-time `Must*` helpers may panic; runtime functions must not (see §9).
- Never `os.Exit`/`log.Fatal` in library packages; only in `main`.
- If you `recover`, do it at a clear boundary (e.g. a goroutine entry) and
  convert to an error; never swallow.

---

## 6. API design

### Surface area

- Keep exported API **small**. Anything exported is a promise. Prefer
  unexported helpers; use `internal/` for shared-but-private packages.
- **Don't export something just so tests can reach it.** Test through the
  public API, or put tests in the same package (`package x`) to touch
  unexported names, or use an `export_test.go` shim.
- Don't add functions that are one-line wrappers or only used once, unless
  they carry a name that clarifies intent.
- **No write operations** (project rule). Don't add `Create`, `Write`,
  `Remove`, or `Rename` methods or interfaces.

### Interfaces

- **Define interfaces at the consumer**, not the producer. The producer
  returns a concrete type; the consumer declares the small interface it needs
  (`io/fs` itself: `fs.FS`, `fs.ReadDirFS`, `fs.StatFS` are consumer-side
  optional extensions).
- **Return concrete types** (`*Client`, `*Union`), accept interfaces
  (`fs.FS`, `io.Reader`). Exception: factories that select an implementation
  at runtime (the registry returns the `FS` interface by design).
- Keep interfaces tiny (1–3 methods). Don't define an interface before there
  are at least two implementations or a real test need.
- Don't export interface types whose only implementation is in the same
  package.
- Optional capabilities: use the `io/fs` pattern, small extra interfaces
  detected via type assertion (`if rd, ok := fsys.(fs.ReadDirFS); ok`), with a
  documented fallback helper (`fs.ReadDir`).
- Compile-time assertions are fine and encouraged:
  `var _ fs.FS = (*Client)(nil)`.

### Zero values

Make the zero value useful where practical: `var mu sync.Mutex`,
`var b strings.Builder`, a `Table` that works empty. If a type needs
construction, say so in the doc and provide `New...`.

### Parameters: options

- ≤ 3–4 simple params: plain arguments.
- Several optional settings: an **option struct** passed by value (or
  pointer if large), whose zero value means "defaults":

  ```go
  type Options struct {
  	Timeout   time.Duration // zero means 30s
  	UID, GID  uint32
  	Logger    *slog.Logger  // nil disables logging
  }
  func Dial(ctx context.Context, addr string, opts Options) (*Client, error)
  ```

  Prefer this when options are mostly static, when you want grouping, or
  for simple, discoverable APIs. Must not be mutated after passing.
- **Variadic functional options** (`...Option`) when options are truly
  optional, numerous, may grow over time, need validation/defaults
  computed at construction, or would otherwise force callers to pass `nil`
  or `Options{}` everywhere:

  ```go
  type Option func(*config)
  func WithTimeout(d time.Duration) Option { return func(c *config) { c.timeout = d } }
  ```

  Options are cheap, named `WithX`, documented, and applied in order. Don't
  mix both styles in one constructor.
- Avoid boolean parameters at call sites (`Open(name, true, false)`); use
  named constants, option fields, or separate functions.
- Don't use `interface{}`/`any` for params when a real type works.

### `context.Context`

- First parameter, named `ctx`, for any operation that does I/O, blocks, or
  can be cancelled: `func (c *Client) ReadFile(ctx context.Context, ...)`.
- **Never store a `Context` in a struct** (it is request-scoped). Exceptions:
  a type whose methods are inherently tied to one operation's lifetime
  (like `http.Request`) or where an interface you must satisfy has no context
  parameter. In this repo, `io/fs` methods (`Open`, `Read`, `ReadDir`) take
  no context; for NFS I/O, take the context at construction/dial for
  connection lifetime *or* offer ctx-aware variants (`OpenContext`) and
  document which is which, so that cancellation behaviour is not
  surprising.
- Don't create custom context types; don't pass a nil context (use
  `context.TODO()` when unsure, `context.Background()` at roots in `main`
  and tests).
- Don't put optional params in context values; use explicit parameters.
- Document when a function ignores cancellation or when `ctx` only governs
  setup.

### Receiver type: pointer vs. value

- **Pointer** if the method mutates the receiver, the struct contains
  `sync.Mutex`/atomics/anything that must not be copied, the struct is
  large, or other methods on the type use pointers (be consistent: all
  methods pointer, or all value).
- **Value** for small immutable types (`time.Time`-like), maps, funcs,
  channels, and slices that are not resliced/appended in the method.
- When in doubt, use a pointer.
- Don't mix receiver kinds on one type; it breaks method sets and confuses
  readers.

### Copying

- Don't copy values of types with internal pointers/state that shares
  ownership (`bytes.Buffer`, `strings.Builder`, `sync.Mutex`,
  `sync.WaitGroup`, `atomic.*`, structs embedding them). `go vet` copylocks
  catches many. Pass and store as pointers.
- Defensive-copy slices/maps at API boundaries when callers could mutate
  them afterward (constructor takes `[]FS` → copy it) and when returning
  internal state (`Mounts()` returns a copy).
- Beware aliasing in `append` results: `append(a[:i], ...)` mutates `a`'s
  backing array; clone with `slices.Clone` when needed.

### Generics

- Use generics only when they remove real duplication of algorithmic code
  over multiple types (`slices`, `maps`-style helpers, typed registries).
  **Don't** use them to avoid writing an interface, to make "flexible"
  APIs speculatively, or to wrap a single concrete type.
- Prefer the stdlib generic helpers (`slices`, `maps`, `cmp.Compare` is
  stdlib too and is allowed; it's third-party `cmp` such as `go-cmp` that
  is not).
- Keep constraint lists minimal; use `any`/`comparable`/`cmp.Ordered` where
  suffices. Don't expose generic types in the public API unless the
  abstraction truly needs them.

### Misc API rules

- Return concrete slices/maps rather than channels for finite results; avoid
  channels in APIs unless streaming/cancellation is the point (`iter.Seq` /
  `iter.Seq2` is the modern alternative for iteration; prefer it to returning
  channels).
- Pass small values by value; don't pass pointers to `string`, `int`,
  interfaces, or small structs "for performance".
- Don't return both a nil value and nil error unless documented.
- Don't depend on unspecified behaviour such as map iteration order; sort
  when output must be deterministic (directory listings: `fs.ReadDir`
  semantics are sorted by filename).

---

## 7. Concurrency

- **Make goroutine lifetimes explicit.** Whoever starts a goroutine must
  know how/when it exits; the exit must be tied to a `context`, a closed
  channel, `Close()`, or a `WaitGroup`. **No fire-and-forget.** Goroutines
  that outlive their function must be documented and stoppable.
- Leaked goroutines also leak the memory and connections they reference and
  keep the program from terminating cleanly. Tests should be able to verify
  there are none (e.g. NFS client `Close()` must stop its reader/keepalive
  loops and wait for them).

  ```go
  func (c *Client) start() {
  	c.wg.Add(1)
  	go func() {
  		defer c.wg.Done()
  		c.readLoop(c.done) // returns when c.done closes
  	}()
  }
  func (c *Client) Close() error { close(c.done); c.wg.Wait(); return c.conn.Close() }
  ```

  With Go 1.25+ you may use `wg.Go(func(){...})`.
- **Prefer synchronous functions**: return results directly; let the caller
  add concurrency if it wants. Easier to test, reason about, and compose.
  Don't spawn goroutines in a library function unless concurrency is its
  point.
- **Document thread-safety.** State whether a type is safe for concurrent
  use. Convention: read-only operations are assumed safe for concurrent use;
  mutating ones are not, unless documented. For this repo: document it
  explicitly on every exported type (e.g. "A Union is safe for concurrent use
  by multiple goroutines.").
- Protect shared state with `sync.Mutex`/`RWMutex` and keep the mutex next to
  the data it guards, unexported field, with a comment; `defer mu.Unlock()`
  right after `Lock()` unless the critical section is tiny and
  panic-free. Don't hold locks across I/O, callbacks, or channel operations.
  Don't copy mutexes. Don't export mutex fields.
- Use `sync.Once`/`sync.OnceValue(s)` for lazy one-time init; `atomic.Int64`
  etc. for simple counters/flags; `sync.Map` only for the specific
  disjoint-keys/append-mostly cases.
- **Channels**: specify direction in signatures (`<-chan T`, `chan<- T`);
  only the sender closes; never close from the receiver side; a nil channel
  blocks forever (useful in `select`, dangerous otherwise). Prefer
  unbuffered or size-1 unless you can justify the buffer size.
- Use `errgroup`-like patterns by hand (stdlib only): collect first error,
  cancel context, wait for all.
- Always plumb `ctx` into blocking calls and `select` on `ctx.Done()`.
- Don't call `t.Fatal`/`t.FailNow` from non-test goroutines; use `t.Error`
  and signal via channel (see §8).
- Run `go test -race`; it is part of `make check`.

---

## 8. Testing

Stdlib `testing` only. **No assertion libraries**, no `assert.Equal`, no
`require`, no `cmp`/`go-cmp`, no gomock. Write plain `if` + `t.Errorf`.

### Failure messages

The message must let someone diagnose without reading the test. Format:

```
FuncName(input) = got, want want
```

```go
got, err := Parse(in)
if err != nil {
	t.Fatalf("Parse(%q) returned error: %v", in, err)
}
if got != want {
	t.Errorf("Parse(%q) = %v, want %v", in, got, want)
}
```

- Name the **function** and its **input** in the message.
- **Got before want**, always, as above (`got`, then `want`).
- Print the **actual** input, not the loop index. Use `%q` for strings/bytes
  that may contain whitespace/empty.
- For structs/slices, compare the whole value and print both, or a diff.
  Stdlib comparison:
  - `==` for comparable types.
  - `reflect.DeepEqual(got, want)` for structures (beware nil vs. empty
    slice/map and unexported-field subtleties).
  - `slices.Equal`, `maps.Equal` for slices/maps of comparable elems.
  - `bytes.Equal` for `[]byte`.
  - `errors.Is`/`errors.As` for errors.
- Hand-written diffs when `DeepEqual` fails and output must be readable:

  ```go
  if !reflect.DeepEqual(got, want) {
  	t.Errorf("List(%q) =\n%#v\nwant\n%#v", dir, got, want)
  }
  ```

  For large values, `strings.Join` of formatted lines, or a small helper
  that reports first differing index/field, is better than `%#v` dumps.
- Compare **stable**, semantically meaningful results; don't compare
  serialised output or error strings that may change. Test error semantics:
  `errors.Is(err, fs.ErrNotExist)`, not `err.Error() == "..."`.
- When a failure doesn't need the rest of the test, **use `t.Fatalf`**; else
  **keep going with `t.Errorf`** so one run reveals all problems.

### `t.Error` vs. `t.Fatal`

- `t.Fatal` when continuing would panic, be meaningless, or hide the cause:
  setup failures, an unexpected error from a call whose result you use next.
- `t.Error` for independent checks, especially inside table loops, so all
  rows report.
- **Never call `t.Fatal`/`FailNow` from a goroutine other than the test's.**
  Use `t.Error` there and return; signal the main test goroutine.
- In table subtests (`t.Run`), `t.Fatal` ends just that subtest, which is
  fine.

### Table-driven tests

Use when many cases share the same logic and differ only in data:

```go
tests := []struct {
	name string
	in   string
	want string
}{
	{name: "empty", in: "", want: "."},
	{name: "trailing slash", in: "a/", want: "a"},
}
for _, tc := range tests {
	t.Run(tc.name, func(t *testing.T) {
		if got := Clean(tc.in); got != tc.want {
			t.Errorf("Clean(%q) = %q, want %q", tc.in, got, tc.want)
		}
	})
}
```

- Use field names in the literal; name every case.
- Loop var capture is per-iteration since Go 1.22; no `tc := tc` needed.
- **When not to:** cases need different setup/assertions/conditionals in the
  loop body (`if tc.wantErr { ... } else { ... }` branching is a smell);
  split into separate test functions or subtests instead. Don't build a
  mini-DSL of flags (`skipX`, `mode int`) inside the table.
- Keep the table readable: if rows get huge, put data in `testdata/`
  files.
- Don't share mutable fixtures between rows unless reset.

### Subtests

- `t.Run(name, ...)`. Names: short, human-readable, unique, no spaces
  needed (they're rewritten to underscores), no slashes. Describe the
  scenario ("not found", "empty dir"), not the index.
- Use subtests for independent scenarios and when you need per-case
  `-run` filtering or parallelism. Don't use them for a single case.
- `t.Parallel()` only when cases are truly independent and the code under
  test is safe.

### Helpers

- Mark helpers `t.Helper()` as the first line so failures point at the
  caller.
- Helpers that **set up** state may call `t.Fatalf`; helpers that **check**
  should *return* a value/error or only call `t.Errorf`; the test decides
  whether to continue. **No generic `assertEqual`-style helpers**; they
  obscure the failing function/input and are what this project avoids.
  A helper that *builds* a value (`newTestFS(t)`) is fine.
- Use `t.Cleanup(func(){...})` for teardown instead of `defer` in helpers;
  `t.TempDir()` for files, `t.Setenv` for env, `t.Context()` (Go 1.24+) for a
  context tied to the test.
- Test doubles live in the test file or an `internal/...test` package; keep
  them minimal and named by behaviour. Prefer **real implementations**
  (`testing/fstest.MapFS`, in-memory fakes, a local fake NFS server speaking
  real XDR over a real `net.Pipe`/loopback) to mocks; use real transports for
  protocol code.
- Validate FS implementations with `testing/fstest.TestFS`.

### Package-level state in tests

- Tests must not leave global state altered. Registries: register test
  backends under unique names, or provide an unexported reset hook and
  restore with `t.Cleanup`. Don't rely on test order or `init()` side effects
  across tests.
- Don't use `TestMain` unless truly needed (expensive one-time setup shared
  by the whole package); keep setup scoped to the tests that need it.

### Golden files

- Store under `testdata/` (ignored by the go tool). Name after the case.
- Provide an `-update` flag (`var update = flag.Bool("update", false, ...)`)
  to regenerate, review the diff in code review, and keep outputs
  deterministic (sorted, no timestamps).
- Use for large textual/binary expectations (XDR byte captures, wire
  traces); don't use them for small values that fit in a literal.

### Other

- **Example tests**: `func ExampleFoo()` with `// Output:` are documentation
  and tests; add one for each primary entry point.
- Fuzz parsers (`FuzzDecode...`): XDR/RPC decoders must never panic on
  arbitrary input, and the fuzz seed corpus lives in `testdata/fuzz`.
- External test package (`package x_test`) for black-box/public-API tests
  (also avoids import cycles); same package for white-box.
- Test the behaviour, not the implementation. Test error paths.
- Separate "leave testing to the Test function": validation logic goes in
  the test body, not in the code under test or in helper "framework"
  packages that call `testing.T` from library code.

---

## 9. Miscellaneous

### Strings

- `+` for a few simple pieces: `"nfs://" + host`.
- `fmt.Sprintf` when formatting with verbs.
- `strings.Builder` (zero value usable) when assembling in a loop; don't
  concatenate in a loop with `+=`. Use `strings.Join` for lists.
- Constant strings: use raw back-quoted literals for multi-line; use
  `const` rather than `var` for fixed strings.
- Use **`%q`** to print strings in errors/logs where emptiness or special
  characters matter: `fmt.Errorf("invalid path %q", p)`. Not `'%s'`.
- Use `strings.Cut`, `strings.CutPrefix`, `strings.EqualFold` over manual
  index slicing; `path` (not `path/filepath`) for `io/fs` names; `io/fs`
  paths are slash-separated, unrooted, validated with `fs.ValidPath`.

### Declarations

- `:=` for non-zero initialisation; `var x T` for zero values
  (`var buf bytes.Buffer`, `var n int`).
- Composite literal over `new`/`make` for non-empty values; `&T{}` over
  `new(T)` when setting fields.
- **Size hints**: `make([]T, 0, n)` / `make(map[K]V, n)` when `n` is known and
  the data is non-trivially large. Don't guess; incorrect hints waste memory
  or hide bugs. Never use `make([]T, n)` followed by `append`.
- Prefer `any` over `interface{}`.
- Don't over-use type aliases; use them only for migration or to present an
  alternate name.

### Functions

- Avoid **naked returns** in functions longer than a few lines; return
  values explicitly. With named results used for docs, still return
  explicitly.
- Keep functions short and focused; extract when a block deserves a name.
- Don't use `else` after `return`/`continue`/`break`; flatten with early
  exits.
- Avoid deep nesting; prefer guard clauses.
- `switch` over long `if/else if` chains; no `break` at the end of cases
  (use a labelled break for loops).
- Prefer `for range n` (Go 1.22) and `for i := range slice` forms; `min`/`max`
  and `clear` builtins where they fit.

### Shadowing

- Shadowing `err` in a nested scope is common but dangerous if it hides an
  outer variable you intended to assign. Don't shadow named results,
  packages, or built-ins. When an `if err := f(); err != nil` is used, make
  sure the outer `err` isn't expected to be set. If confusing, use `=`
  instead of `:=`, or rename.

### Must-functions

- `MustX` helpers (panic on error) are **only for init-time / package-level
  variable initialisation** where a failure is a programming bug and the
  program cannot proceed (`var re = regexp.MustCompile(...)`). They must not
  be used with runtime or user-supplied input and must not be called from
  library request paths. Tests may use them via `t.Fatal`-based helpers
  instead.

### `init()` and global state

- **Global mutable state is banned**, except registries (e.g. the backend
  registry): append-only, guarded by a mutex, populated at `init()` time,
  documented, with duplicate registration being a panic (programmer error)
  as in `database/sql`.
- Registry design: `Register(name string, factory Factory)` panics on empty
  name, nil factory, or duplicates; lookups are read-locked; provide a
  `Registered() []string` that returns a sorted copy. Prefer an explicit
  `Registry` value that can be instantiated in tests, plus a package-level
  default instance for convenience.
- `init()` is acceptable **only** for registration and trivial setup that
  cannot fail or do I/O. No network, filesystem, env reading, flag parsing,
  goroutines, or heavy computation in `init()`.
- Don't use package-level `var` for configuration, caches, clients, or
  loggers; pass dependencies explicitly (struct fields, options).
- Package-level `var` that's effectively constant (sentinel errors,
  compiled regexes, lookup tables) is fine if never mutated.
- Litmus test for any package-level state: could two independent users of the
  library in the same process interfere? If yes, remove it.

### Other

- Avoid `reflect`, `unsafe`, and clever generics unless there is a measured
  or structural need; comment why.
- `log` package: not in library code. Use returned errors.
- Flags (`flag`) are defined only in `main`; library code takes parameters.
- Random numbers for anything security-relevant (`crypto/rand`, e.g. RPC
  XIDs are *not* security-sensitive but auth nonces are) vs. `math/rand/v2`.
- Don't use `time.Sleep` for synchronisation; use channels/conditions and
  `time.Timer`/`context.WithTimeout`. Always `Stop()` timers you no longer
  need.
- Close what you open: `defer f.Close()` right after a successful open; close
  `io.ReadCloser`s even on error paths.
- Be careful with `defer` in loops (runs at function exit); wrap the body in
  a function.

---

## 10. Checklist for reviewers

Use this when writing or reviewing a change.

1. `gofmt`/`goimports` clean; `make check` passes (vet, golangci-lint, `-race`).
2. Pure Go: no `import "C"`, no `purego`/`plugin`; builds with `CGO_ENABLED=0`.
3. Stdlib only; no new third-party dependency (and no `testify`/`go-cmp`).
4. No write operations added to `FS` or any interface.
5. Imports grouped (stdlib, then module), no dot imports, no blank imports
   outside `main`/tests, renames only for collisions.
6. Package names: lowercase, specific, no `util`/`common`/`helpers`, no stutter
   (`registry.Open`, not `registry.RegistryOpen`).
7. Initialisms cased correctly (`ID`, `URL`, `NFS`, `RPC`, `XDR`); no `Get`
   prefix on getters; receivers short and consistent.
8. Every exported identifier has a doc comment starting with its name; every
   package has one package comment.
9. Comments explain *why* (and cite spec sections) rather than restate code; no
   commented-out code.
10. Error strings lowercase, no trailing punctuation; wrapped with `%w` only
    when the cause is meant to be part of the API, `%v` otherwise.
11. Standard sentinels (`fs.ErrNotExist`, etc.) reachable through
    `errors.Is`; `*fs.PathError` used for FS methods; no string matching on
    errors.
12. Errors handled once: no log-and-return, none silently dropped, error flow
    indented (happy path unindented), no in-band error values.
13. No panics, `os.Exit`, `log.Fatal` reachable from external input; panics only
    for documented programmer errors / init-time registration.
14. Exported surface minimal; nothing exported solely for tests; interfaces
    small and defined by the consumer; constructors return concrete types.
15. `context.Context` is the first parameter where I/O or blocking occurs, is
    never stored in a struct (unless documented exception), never `nil`.
16. Option struct vs. functional options chosen deliberately; zero values
    useful; no boolean flag parameters at call sites.
17. Pointer/value receivers consistent per type; no copied mutexes or
    `sync` types; defensive copies at boundaries.
18. Every goroutine has a documented, tested exit path; no fire-and-forget;
    thread-safety documented on exported types; locks not held across I/O.
19. No global mutable state besides registries; `init()` only registers; no
    I/O in `init()`; registries are mutex-guarded with duplicate detection.
20. Tests use plain `if` + `t.Errorf`/`t.Fatalf` with messages of the form
    `Func(input) = got, want want` (got before want); no assertion helpers.
21. Table tests have named cases and field names, and no branching logic that
    should be separate tests; `t.Helper()` and `t.Cleanup()` used in helpers;
    `t.Fatal` never called from other goroutines.
22. Parsers/decoders have fuzz or malformed-input tests proving they return
    errors instead of panicking; FS implementations pass `fstest.TestFS`.
23. Tests don't leak package-level state (registry entries restored in
    `t.Cleanup`); golden files live in `testdata/` with an `-update` flag.
24. Strings built with `strings.Builder`/`Join`, not `+=` in loops; `%q` used
    for user-visible strings in errors; no naked returns in long functions.
25. Simplicity check: could this be shorter, more obvious, or use an existing
    stdlib function instead of new machinery?
