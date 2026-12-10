# Go style for `github.com/BeatGlow/fs`

> Condensed extract of the Google Go Style Guide, for AI coding agents working
> on this repo. Source: <https://google.github.io/styleguide/go/> (overview,
> `guide`, `decisions`, `best-practices`), licensed
> [CC-BY 3.0](https://creativecommons.org/licenses/by/3.0/). Condensed extract,
> retrieved 2026-12-08, checked against the source text. Written in our own
> words; read the original for rationale and edge cases.
>
> Sections 1 to 10 follow the Google guide. Rules that come from this repo
> are in section 11, "Repo additions (not from the Google guide)", which also
> lists where the repo deliberately differs from the guide.

Project constraints (see `AGENTS.md`):

- Go 1.27 library module `github.com/BeatGlow/fs`. The standard library is preferred;
  `golang.org/x/...` packages are allowed when they earn their place.
- Pure Go, no cgo, no `plugin`/`purego`. The module builds with `CGO_ENABLED=0`.
- Read-only: `FS` is `io/fs.FS` plus `Type() string`. No write APIs.
- Run `make check` before committing.

## 1. Principles

Readable code has five attributes, in order of importance: clarity (the purpose
and rationale are clear), simplicity (the simplest way that works), concision
(high signal-to-noise), maintainability (easy to change correctly) and
consistency (looks like the surrounding code). Consistency breaks ties but
never overrides the others.

- Write for the reader. Code that is easy to read beats code that is easy to
  write.
- Names and structure show what the code does. Comments say why (a language
  nuance, a protocol quirk). Don't restate the code in comments.
- Least mechanism: prefer a core construct (slice, map, channel, loop,
  struct), then the standard library, then a new dependency. A
  `map[string]bool` is enough for a set.
- Complexity is fine when deliberate, documented and tested. Unusual code
  should say why it is unusual.
- If a check looks like a common idiom but differs subtly (`err == nil`), add a
  short comment to boost the signal.
- Keep dependencies, and reliance on undocumented behaviour, low.
- Where the guide is silent, match nearby code. Local style never justifies
  line-length limits or assertion-based test libraries.

## 2. Formatting and imports

### Formatting

- Code is `gofmt` clean; use `goimports` for imports.
- No fixed line length. If a line feels too long, refactor (extract a local)
  instead of splitting it. Don't break a line before an indentation change or
  to fit a long string or URL.
- Keep a function signature on one line. Shorten long argument lists with an
  option struct or by splitting the function. Don't comment individual
  arguments inline.
- Don't break calls by length alone; group arguments semantically if you must.
  Don't break an `if` condition (extract booleans), and keep `case` lists on
  one line.
- Put the variable on the left: `result == "foo"`.
- Literals: use field names for struct types from other packages (and for
  structs with many fields). The closing brace aligns with the line that opens
  it. Omit repeated type names in slice and map literals (`gofmt -s`). Omit
  zero-value fields when that highlights what matters, but name the zero value
  when it is the point of a test case.
- Declare empty slices as nil (`var s []string`). Never make an API depend on
  nil versus empty; callers check `len(s) == 0`.
- A `break` at the end of a `switch` case is redundant. Exiting an enclosing
  `for` from a `switch` needs a labelled `break`.

### Imports

Groups, in order, separated by blank lines: standard library; other packages
(this module and `golang.org/x/...`); protobuf imports (not used here);
side-effect imports.

```go
import (
	"context"
	"fmt"
	"io/fs"

	"golang.org/x/sync/errgroup"

	"github.com/BeatGlow/fs/internal/xdr"
)
```

- Rename only on a collision (rename the most local import) or to replace an
  uninformative name (`util`, `v1`). Prefer fixing the package name. Renames
  follow package-name rules and should be the same in every file.
- If a package name collides with a local variable you want (`url`) and you
  still need the package, rename the import with a `pkg` suffix (`urlpkg`).
- Blank imports (`import _ "..."`) only in `package main` and tests. Avoid them
  in libraries. `embed` for `//go:embed` is an exception.
- No dot imports.

## 3. Naming

Names should not feel repetitive at the call site, should use their context,
and should not repeat what is already clear. Use `MixedCaps`, never underscores
or `MAX_LENGTH`. Underscores are allowed in `Test`, `Benchmark` and `Example`
names in `_test.go` files, and in packages only generated code imports.

### Packages

- Concise, lowercase letters and digits: `registry`, `union`, `xdr`. Keep
  multi-word names unbroken (`tabwriter`).
- Avoid `util`, `utility`, `common`, `helper`, `model`, `testhelper`. Name the
  package for what it provides, and imagine the call site:
  `spannertest.NewDatabaseFromFile(...)`, not `test.NewDatabaseFromFile(...)`.
- Avoid names likely to be shadowed by common locals (`usercount`, not `count`).
- `_test` suffix is allowed for black-box test packages.
- Package size: keep types callers use together in one package; split distinct
  concepts. There is no "one type, one file" rule. Files should be focused,
  neither thousands of lines nor tiny.

### Receivers

One or two letters, an abbreviation of the type, the same on every method. Never
`this` or `self`. Omit the name if unused.

```go
func (t Tray) ...           // not: func (tray Tray)
func (ri *ResearchInfo) ... // not: func (info *ResearchInfo)
```

### Constants

`MixedCaps`, named for role, not value: `MaxPacketSize`, not `Twelve` or
`MAX_PACKET_SIZE`. No `k` prefix.

### Initialisms

Keep one case within an initialism: `URL` or `url`, never `Url`; `ID`, never
`Id`. In names with several initialisms, each keeps its own case: `XMLAPI`
exported, `xmlAPI` unexported. An initialism with a lowercase letter (`DDoS`,
`iOS`, `gRPC`) is written as in prose unless the first letter must change for
export, and then the whole initialism takes one case (`GRPC`, `ddos`).

| English | Exported | Unexported | Wrong |
|---|---|---|---|
| ID | `ID` | `id` | `Id` |
| URL | `URL` | `url` | `Url` |
| NFS RPC | `NFSRPC` | `nfsRPC` | `NfsRpc` |
| XDR | `XDR` | `xdr` | `Xdr` |

### Getters

No `Get` prefix: `Counts`, not `GetCounts` (unless the concept is "get", as in
HTTP GET). If the call is costly or can block or fail, use a verb that says so,
such as `Compute` or `Fetch`.

### Variable names

Length grows with scope and shrinks with use count. Rough scopes: small 1 to 7
lines, medium 8 to 15, large 15 to 25. Guidelines, not rules.

- Single words (`count`, `options`) are a good start; add a word only to
  disambiguate (`userCount`, `projectCount`).
- Don't drop letters to save typing (`Sandbox`, not `Sbx`).
- Omit type words (`users`, not `userSlice`; `userCount`, not `numUsers`),
  except when two forms coexist (`limitRaw`, `limit`).
- Omit words the context supplies: in a `UserCount` method, `count` is enough.
- Name a local for what it holds here, not where it came from.
- Single letters suit receivers, loop indices (`i`, `x`, `y`) and familiar
  types: `r` for `io.Reader`, `w` for `io.Writer`.
- Don't name a variable like a standard package (`url`, `path`) outside tiny
  scopes; the package becomes unusable below it.

### Function and method names

- Don't repeat what the call site shows: the package (`yamlconfig.Parse`, not
  `ParseYAMLConfig`), the receiver (`c.WriteTo`, not `c.WriteConfigTo`),
  parameter names, or input and output types. Add detail only to disambiguate
  (`WriteTextTo`, `WriteBinaryTo`).
- A package with one type named after it uses `New` (`widget.New`, not
  `widget.NewWidget`).
- Functions that return something get noun names; functions that do something
  get verb names.
- Functions differing only by type put the type last (`ParseInt`,
  `ParseInt64`); the primary version may omit it.
- Test double packages append `test` (`creditcardtest`). One double is `Stub`;
  several are named for behaviour (`AlwaysCharges`, `AlwaysDeclines`).

## 4. Comments and docs

### Doc comments

- Every exported top-level name has a doc comment, as does any unexported type
  or function with non-obvious behaviour. It is a full sentence that begins with
  the name (an article may precede it) and ends with a period. Follow the same
  convention for unexported names so exporting later is a rename.

  ```go
  // Encode writes the JSON encoding of req to w.
  func Encode(w io.Writer, req *Request) { ... }
  ```

- Say what the signature doesn't: what is error-prone or non-obvious, and why.
  You needn't list every parameter or field.
- Document the errors and sentinels returned (and whether an error type comes
  back as a pointer), cleanup the caller owes (`Close`, `Stop`), and
  concurrency.
- Context: cancellation interrupting the function is implied, and returning
  `ctx.Err()` needs no mention. Document anything else (a different error,
  another way to stop, expectations about the context's lifetime or values).
- Concurrency: read-only operations are assumed safe for concurrent use,
  mutating ones are not. Document the exceptions: a read that mutates
  internally, an API with its own synchronization, an interface whose
  implementations must be safe.
- Interface docs are the user manual: document the type for a single-method
  interface, each method for a larger one.
- Struct fields may use short end-of-line fragments. Prefer a runnable
  `Example*` function over code in a comment.
- Wrap comment lines so they read without editor wrapping (80 or 100 columns
  are common), consistently within a file. Don't break a URL.

### Package comments

- One per package, directly above `package`, no blank line:
  `// Package math provides basic constants and mathematical functions.`
- Use `doc.go` for long docs or when no file is the obvious home.
- For `main`, name the binary first: `// The foo command ...`.
- Maintainer comments for a whole file go after the imports, outside godoc.
- Godoc formatting: a blank comment line separates paragraphs; indent by two
  spaces for verbatim text (lists, tables, code); a lone capitalized line with
  no punctuation except parentheses and commas, followed by a paragraph, is a
  heading. Preview the rendered docs.

### Named results

Name results when two or more have the same type (`(left, right *Node, err
error)`) or when the name tells the caller what to do (`(ctx Context, cancel
func())`). Don't name them just to avoid declaring a variable, to repeat the
type, or to enable naked returns. It is fine when a deferred closure must change
them. Naked returns are acceptable only in small functions.

## 5. Errors

### Returning errors

- `error` is the last result; nil means success. After an error, treat other
  results as unspecified unless documented.
- Exported functions return the `error` interface, never a concrete type: a nil
  concrete pointer inside an interface is a non-nil error.
- A function taking a `context.Context` should usually return an `error`, so
  callers can tell if the context was cancelled.
- Error strings are not capitalized (unless starting with an exported name,
  proper noun or acronym) and don't end in punctuation, since they are
  embedded in longer messages: `fmt.Errorf("something bad happened")`.

### Adding information

- Don't repeat what the underlying error says. `os` errors include the path,
  so `"load settings: %v"`, not `"could not open settings.txt: %v"`.
- Say which action failed, without stop words ("failed to", "unable to"),
  which build chains like `failed to X: failed to Y: error`.
- If an annotation adds nothing (`fmt.Errorf("failed: %v", err)`), return `err`.

### `%v` versus `%w`

- `%v` embeds the text and drops the structure. Use it for plain annotation, for
  logs and display, and at system boundaries (RPC, IPC, storage) where you
  translate errors into a canonical space and hide the original.
- `%w` keeps the cause in the chain for `errors.Is` and `errors.As`. Use it to add
  context while preserving the cause, or when you document and test the
  underlying errors you expose. It makes the wrapped error part of your contract.
- Put `%w` at the end (`"read config: %w"`) so the text mirrors the chain.
  Exception: a sentinel that categorizes the failure may go first
  (`"%w: find database: %v"`) so the category is prominent.

### Structured errors

- If callers must tell conditions apart, give the error structure. Never match
  on strings.
- The simplest form is a sentinel (`var ErrDuplicate = errors.New("duplicate")`).
  Compare with `==` if never wrapped, `errors.Is` if wrapped.
- Use a struct when callers need data, as `os.PathError` does with `Path`.
  Document whether it is returned by pointer, since a value doesn't match a
  pointer in `errors.Is`/`errors.As`.
- Document significant sentinels and types on the functions that return them,
  and package-wide conventions in the package comment.

### Handling errors

- Decide deliberately: handle it, return it, or (exceptionally) `log.Fatal` or
  panic. Discard with `_` only when safe, and say why in a comment
  (`n, _ := b.Write(p) // never returns a non-nil error`).
- If you return an error, usually don't also log it. Log messages should say what
  went wrong and avoid PII. Reserve error level for actionable messages.
- Ignoring errors can be right when orchestrating related operations where only
  the first matters; `errgroup` fits.
- Indent error flow: handle the error first and return; keep the normal path at
  the left margin; no `else` after a returning `if`.

  ```go
  x, err := f()
  if err != nil {
  	return err
  }
  // use x
  ```

  If `x` lives beyond a few lines, don't use `if x, err := f(); err != nil { }
  else { }`.
- Avoid in-band errors (`-1`, `""`, `nil`). Return `ok bool` or `error`, which
  also stops `Parse(Lookup(key))` from compiling.
- `errors.New("foo")` and `fmt.Errorf("foo")` are interchangeable for fixed text.

### Panics

- Don't panic for normal errors. Libraries return errors.
- The standard library panics on API misuse and invariants that tests should
  catch (as `reflect` does). That is acceptable for impossible states.
- An internal panic (parsers, deeply nested helpers) is acceptable only with a
  matching `recover` that converts it to a returned error at the public API
  boundary. Never let it cross a package boundary, and re-panic anything you
  didn't raise.
- Resist recovering panics to avoid crashes; it can spread corrupted state.
- In `init` and `Must` functions a panic may replace fatal logging.

## 6. API design

### Argument lists

- Don't let signatures grow long. Consider splitting a configurable function
  into several that share an unexported implementation. Otherwise use an option
  struct or variadic options, picking whichever makes calls read best.
- Option struct (last parameter): self-documenting calls, defaults omitted,
  shareable, per-field docs, grows without breaking callers. Prefer it when
  every caller sets some options, many set many, or several functions share
  them. Export it only if the function is exported. A `Context` never goes in it.

  ```go
  storage.EnableReplication(ctx, storage.ReplicationOptions{
  	Config:         config,
  	PrimaryRegions: []string{"us-east1"},
  })
  ```

- Variadic options (`...Option`, closures over an unexported config): prefer
  when most callers need none, options are rare, many, take arguments, can fail
  or need long docs, or other packages may define options. They need much more
  code, so use them only when the benefits outweigh it. Options take parameters,
  not presence (`FailFast(enable bool)`, not `EnableFailFast()`), apply in order
  with the last winning, and document defaults.
- Pass values, not pointers to `string`, `int` or interface values. Large
  structs, or small ones likely to grow, may use pointers.

### Context

- `context.Context` is the first parameter, named `ctx`. Exceptions: HTTP
  handlers and streams (the context comes from the request or stream), test
  functions (use `t.Context()`), and entry points like `main` and `init`
  (`context.Background()`).
- Take the context from your caller. Creating `context.Background()` mid-chain is
  rare, and library code shouldn't.
- Don't add a `Context` member to a struct; add a parameter to each method that
  needs one. The only exception is a method that must match an interface you
  don't control.
- No custom context types, and no other interface in place of `context.Context`.
- Sharing one context across calls is fine.
- In tests, prefer `t.Context()` to `context.Background()`. It is cancelled
  before `t.Cleanup` functions run, so use `context.Background()` or
  `context.WithoutCancel` in cleanup. Test helpers take `ctx` first, then `t`.

### Interfaces

- Don't create an interface before a real need exists, and don't define
  "service" or "repository" interfaces because the pattern has a name. Real
  needs: several implementations handled by one piece of logic; breaking an
  import cycle (often a sign of badly split packages); hiding a large API when a
  function needs one or two methods.
- Keep them small, and unexported when used only inside the package.
- The consumer defines the interface, with only the methods it uses. The
  producer exports one only when it is the product, a shared protocol like
  `io.Writer`.
- Accept interfaces, return concrete types. Returning an interface is fine for
  `error`, to limit a dangerous API surface, and for factories that pick an
  implementation at runtime. Don't encapsulate without a reason.
- Don't export test doubles or back doors for tests; test through the real
  implementation's public API. If you need a double, put it in a dedicated
  package. Prefer real transports in integration tests.
- Document the contract, edge cases and expected errors.

### Receivers and copying

- Pointer receiver when: the method mutates the receiver; the struct has a
  `sync.Mutex` or other uncopyable field; it is large; it holds pointers to
  mutable data; or you're unsure how it will grow.
- Value receiver for: unmodified slices, maps, funcs, channels, built-in types,
  and small plain structs without mutable fields or pointers (`time.Time`).
- When in doubt, use a pointer. Prefer all-pointer or all-value methods per type.
  Correctness beats speed; profile before arguing about performance.
- Don't copy a `T` whose methods are on `*T` (`sync.Mutex`, `bytes.Buffer`).
  Value receivers and by-value arguments hide copies, so take and return
  pointers for such types. Check the godoc for whether copying is safe.

### Declarations

- Use the zero value for an empty value ready for later use (`var coords
  Point`). A `mu sync.Mutex` field can be a value, which means the containing
  type is passed by pointer.
- `:=` for non-zero initialization (`i := 42`); composite literals when you know
  the elements; `new(T)` and `&T{}` are both fine for a pointer to a zero value.
- Maps must be initialized before writing; reading a nil map is fine.
- `var i int` versus `i := 0`, and `&File{}` versus `new(File)`, are not
  disputes: either is fine.

### Generics

- Allowed where they meet real requirements; be wary of premature use. Often
  slices, maps and interfaces do the job.
- Don't use them just because an algorithm or data structure ignores element
  type. With one instantiation, write it for that type; adding polymorphism
  later is easy.
- Don't invent DSLs or error-handling frameworks with them. Document exported
  generic APIs and add runnable examples.
- If several types share a useful interface, model that. Prefer generics to `any`
  plus heavy type switching.

### Global state

- Libraries shouldn't force clients onto APIs that rely on global state or
  export package variables that change behaviour for everyone. Let clients
  create instances and pass them as explicit dependencies.
- Risky forms: top-level variables, global service locators, registries for
  callbacks, singleton clients.
- Unsafe when: independent functions or tests interact through the state, users
  want to swap it for a test double, or users must think about ordering
  (`init`, flag parsing).
- Safe when: the state is logically constant, the package is observably
  stateless (a cache callers can't detect), nothing leaks outside the program, or
  no predictable behaviour is expected. `image.RegisterFormat` is the guide's
  example of a safe registry.
- A default instance for convenience is acceptable but not recommended: also
  offer instance construction, make the package-level API a thin proxy for it
  (`http.Handle` and `DefaultServeMux`), use it only from binaries, document and
  enforce its invariants, and provide a reset.
- A global `Register` that panics or calls `log.Fatal` can't suit every program
  stage. Libraries should return errors.
- Define flags only in `package main`; libraries take arguments or struct
  fields, and importing one must not add flags.
- Initialization errors propagate to `main`, which exits with an actionable
  message, not a stack trace.

## 7. Concurrency

- Make goroutine lifetimes obvious: when you start one, make clear when or
  whether it exits. Blocked sends and receives leak goroutines; sending on a
  closed channel panics; goroutines that outlive their purpose cause races,
  unpredictable memory use and untestable code.
- Keep synchronization within a function's scope and factor logic into
  synchronous functions. If it is still unclear, document when and why the
  goroutines exit. A `context.Context` is the conventional mechanism; a
  `sync.WaitGroup`, signal channel or condition variable also works if the end
  is evident.

  ```go
  func (w *Worker) Run(ctx context.Context) error {
  	var wg sync.WaitGroup
  	for item := range w.q {
  		wg.Add(1)
  		go func() {
  			defer wg.Done()
  			process(ctx, item) // returns at the latest when ctx is cancelled
  		}()
  	}
  	wg.Wait() // no goroutine outlives this function
  	return nil
  }
  ```

  Bad: `go process(item)` with no way to know when it ends.
- Prefer synchronous functions: they return results directly and finish callbacks
  and channel work first. They localize goroutines, are easier to test, and
  callers can add concurrency, whereas removing it is hard.
- Specify channel direction (`values <-chan int`). The compiler catches misuse
  and the type conveys ownership.
- Document thread safety where unclear (section 4). `errgroup` suits operations
  that fail or cancel together.
- Don't call `t.Fatal` from goroutines other than the test's (section 8).

## 8. Testing

Use the standard `testing` package. The guide permits no assertion libraries and
no third-party test frameworks. A failure should be diagnosable without reading
the test: cause, inputs, actual result, expected result.

### Failure messages

The conventional form is `YourFunc(input) = got, want want`.

```go
got, err := Parse(in)
if err != nil {
	t.Fatalf("Parse(%q) returned error: %v", in, err)
}
if got != want {
	t.Errorf("Parse(%q) = %v, want %v", in, got, want)
}
```

- Name the function, even though the test name seems to say it. Include short
  inputs; for large ones, give the case a description and print it.
- Got before want, and say "got" and "want", not "actual" and "expected".
- `%q` for strings that may be empty or contain control characters; `%+v` for
  small structs.
- Never identify a row by index, and don't rely on the subtest name for the
  input.
- Setup failures need less detail. Complex interactions should say which call
  failed ("second call to Do(%q)").
- Compare whole values against an expected value rather than field by field,
  unless irrelevant fields obscure the test. Multiple return values can be
  compared one at a time.
- Compare stable results. Don't compare another package's formatted output
  (serialized JSON bytes); compare the parsed content.
- Test error semantics, not text: `errors.Is`, `errors.As`, or just `err != nil`.
  Checking that a message mentions a parameter name is acceptable.
- For large values, print a diff, say which side is which (`(-want +got)`), and
  start it on a new line.

### Keep going

- Tests keep going after a failure so one run shows everything: `t.Error` for
  each mismatch.
- `t.Fatal` when continuing would be meaningless or misleading: failed setup, or
  a value you need next is wrong.
- In a table test without subtests, use `t.Error` and `continue` for a row
  failure. Inside `t.Run`, `t.Fatal` ends only that subtest.
- Never call `t.Fatal`/`t.FailNow` from another goroutine; use `t.Error` and
  return. `t.Parallel` doesn't make `t.Fatal` unsafe.

### Table-driven tests

Use them when many cases share logic: comparing output to an expected value, or
checking that outputs satisfy the same invariants.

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

- Use field names, especially for big tables and adjacent same-typed fields.
- Cases needing different logic go in separate test functions. A simple extra
  such as `wantErr bool` is acceptable if it adds no conditional flow, but it tends
  to grow. Avoid rows whose values select behaviour (a field choosing a fake
  versus a real dependency).
- Same setup, different logic: skip the table and call a shared helper. One table
  for outputs and one for errors combine well.
- One input needs neither a table nor subtests.

### Subtests

- Use `t.Run` for cleanup or parallelism control and for filtering by name; they
  are never mandatory.
- Don't chain unrelated subtests as "run-on tests". Steps that share state belong
  in one body without `t.Run`. Subtests must not depend on each other, since
  `-run` can run one alone.
- Names read like function identifiers: short and easy to type. Spaces become
  underscores and non-printing characters are escaped, so avoid them. Avoid
  slashes, which clash with filters. Put long descriptions in a separate field.

### Helpers

- A helper does setup or cleanup; its failures mean the environment is broken.
  Call `t.Helper()` first, so failures point at the caller. A helper that can't
  fail needs no `t`.
- Helpers fail with `t.Fatalf` and a message saying where and why. A `must`
  prefix is conventional. `t.Cleanup` works inside helpers.
- Assertion helpers are not idiomatic. Leave the failing to the Test function.
  Don't create "assertion libraries"; they stop early or hide detail, and
  fragment style. Inline the check, put it in a table loop, or have a validation
  function return an error or value that the test turns into a message.
- Scope setup to the tests that need it, not `init`. Use `sync.Once` for
  expensive setup used by some tests that needs no teardown, and `TestMain` as a
  last resort. Tests should be hermetic and reset any global state they change.
- For user implementations of your interfaces, an acceptance test lives in a
  package named for yours plus `test` (like `fstest.TestFS` for `fs.FS`). It takes
  the implementation, and either fails fast or aggregates failures. It doesn't
  call `t.Fatal` unless setup fails.
- Same-package tests reach unexported names. Use `package foo_test` for
  black-box and integration tests and to avoid import cycles.

## 9. Miscellaneous

- Strings: `+` for a few pieces, `fmt.Sprintf` when formatting, `strings.Builder`
  to build piecemeal (repeated `+` or `Sprintf` is quadratic). Writing to an
  `io.Writer`? Use `fmt.Fprintf`, not a temporary `Sprintf`. Use backticks for
  constant multi-line strings.
- Prefer `%q` to `"%s"` or `'%s'`; it makes empty strings and control characters
  visible.
- Don't use `math/rand` for keys, even throwaway ones; use `crypto/rand`.
- Size hints (`make([]T, 0, n)`): only when the size is known or measured. Most
  code needs none, and over-allocating wastes memory.
- Prefer `any` to `interface{}`. Type aliases are rare, mainly for migrations.
- Shadowing: `:=` in a new scope creates a new variable (a `ctx` shortened inside
  an `if` is ignored after it); use `=` to assign the outer one. Reusing a name
  at the same scope ("stomping") is fine when the old value is no longer needed.
- `MustXYZ` helpers stop the program on failure. Call them only at startup or to
  initialize package-level variables (`regexp.MustCompile`). Not on user input
  or in request paths, and not where ordinary error handling is possible. In
  tests, a `must` helper marked `t.Helper` that calls `t.Fatal` is fine.

## 10. Checklist for reviewers

1. `gofmt`/`goimports` clean; `make check` passes.
2. Names: specific lowercase packages, no stutter, right initialisms, no `Get`,
   short consistent receivers, constants named for role.
3. Imports grouped; no dot imports; blank imports only in `main` and tests.
4. Exported names have doc comments starting with the name; one package comment;
   comments say why.
5. Error strings lowercase and unpunctuated, no "failed to", no redundant context.
6. Errors are handled or returned once, not logged and returned.
7. `%w` only when the cause is documented API (at the end unless a sentinel);
   callers use `errors.Is`/`errors.As`, never strings.
8. Error flow is indented; no in-band errors.
9. No panics for bad input; panics only for impossible states or `init`/`Must`.
10. Option struct or variadic options chosen deliberately; no `Context` in option
    structs.
11. `ctx` first, never stored in a struct, no custom context types.
12. Interfaces serve a real need, are small, consumer-defined; functions return
    concrete types.
13. Receivers consistent; nothing with a mutex or `bytes.Buffer` is copied.
14. No client-configured package state; any default instance is a thin proxy with
    an instance API and a reset.
15. Every goroutine has an obvious exit; synchronous functions preferred;
    channels have direction.
16. Tests use plain `if` with `t.Errorf`/`t.Fatalf`; no assertion helpers.
17. Messages read `Func(input) = got, want want`, got first, actual input printed.
18. Tests keep going; `t.Fatal` for setup; none from other goroutines.
19. Table tests have named cases and field names, no per-row logic; subtests are
    independent with filter-friendly names.
20. Helpers call `t.Helper()` first and use `t.Cleanup`; no comparing unstable
    output or error text.
21. Simplicity: could a core construct or a standard function replace new
    machinery?
22. Section 11 rules hold: read-only API, pure Go, `*fs.PathError` with standard
    sentinels, registry rules, fuzzed decoders, `fstest.TestFS`.

## 11. Repo additions (not from the Google guide)

These come from this repo's needs, Go conventions outside the guide, or newer Go
releases. The guide's text does not contain them.

### Dependencies and tests

- The standard library is preferred. `golang.org/x/...` is allowed. Any other
  third-party dependency needs a clear reason.
- Deliberate deviation: the guide recommends go-cmp (`cmp.Equal`, `cmp.Diff`) and
  discourages `reflect.DeepEqual`. This repo doesn't depend on go-cmp, so compare
  with `==`, `slices.Equal`, `maps.Equal`, `bytes.Equal`, `errors.Is` and
  `errors.As`. Use `reflect.DeepEqual` only for structures with no better option,
  and mind its problems (it sees unexported fields; nil and empty differ). When
  output must be readable, write the diff by hand, and say which side is which:

  ```go
  if !reflect.DeepEqual(got, want) {
  	t.Errorf("List(%q) =\n%#v\nwant\n%#v", dir, got, want)
  }
  ```

  For large values, print one line per element, or write a helper that returns the
  first differing index or field.
- Prefer real components to mocks. For NFS, run a local fake server over
  `net.Pipe` or loopback that speaks real XDR.
- Validate every `fs.FS` implementation with `testing/fstest.TestFS`.
- Fuzz the XDR and RPC decoders (`FuzzDecode...`, corpus in `testdata/fuzz`). A
  decoder fed arbitrary bytes returns an error and never panics.
- Golden files live in `testdata/`, regenerate with an `-update` flag, and stay
  deterministic (sorted, no timestamps). Use them only for large expectations such
  as wire captures.
- Use `t.TempDir`, `t.Setenv`, `t.Cleanup` and `t.Context()` (Go 1.24). Register
  test backends under unique names and restore registry state in `t.Cleanup`.

### Library behaviour

- No panics on bad input: malformed server replies, truncated XDR, bad paths and
  nil arguments return errors.
- No `os.Exit`, `log.Fatal` or `log.Fatalf` in library packages. Libraries
  generally don't log; if one must, accept a `*slog.Logger` through its options.
- No global mutable state beyond registries. `init()` is limited to registration
  and trivial setup: no I/O, environment or flag reading, or goroutines.
- Registry design, in line with the guide's default-instance advice: a `Registry`
  type with `New()` that tests can instantiate, plus a package-level default that
  is a thin proxy for it. `Register` panics on an empty name, nil factory or
  duplicate name (as `database/sql` does), since those are programmer errors at
  init time. Lookups are safe for concurrent use, and a listing returns a sorted
  copy.
- Blank-import a backend only from the binary or test that wants it, never from
  the registry package.
- Document concurrency on every exported type ("A Union is safe for concurrent
  use by multiple goroutines").
- Keep version suffixes as written in names (`NFSv4Client`).

### FS and NFS conventions

- `fs.FS` methods return `*fs.PathError` with `Op`, `Path` and `Err`. Map
  protocol statuses to the standard sentinels (`fs.ErrNotExist`,
  `fs.ErrPermission`, `fs.ErrInvalid`, `fs.ErrExist`) so
  `errors.Is(err, fs.ErrNotExist)` works. `*fs.PathError` already carries the
  operation and path, so don't repeat them when wrapping.
- Keep protocol detail (the NFS status code) in a typed error that unwraps to the
  standard sentinel, and have callers use `errors.As`:

  ```go
  var nfsErr *StatusError
  if errors.As(err, &nfsErr) && nfsErr.Code == StatusStale { ... }
  ```

- Name protocol constants in MixedCaps with the spec name in the comment
  (`ErrStale` for `NFS4ERR_STALE`), with a shared prefix for groups (`OpOpen`,
  `StatusOK`). Give printed enum types a `String` method.
- Cite the RFC section for protocol behaviour, for example
  `// RFC 7530 §16.2.4: servers may return NFS4ERR_DELAY; retry with backoff.`
- Optional capabilities follow `io/fs`: small extra interfaces found by type
  assertion (`fsys.(fs.ReadDirFS)`) with a fallback helper (`fs.ReadDir`). Add
  compile-time checks such as `var _ fs.FS = (*Client)(nil)`.
- `io/fs` methods take no context. For NFS I/O, take the context when dialing, for
  connection lifetime, or offer context-aware variants (`OpenContext`), and
  document which governs cancellation.
- `Close` on a client stops its reader and keepalive goroutines and waits for them.
- Paths use `path` (not `path/filepath`), are slash-separated, and are checked
  with `fs.ValidPath`.

### Newer Go features

- `wg.Go(func() { ... })` (Go 1.25) instead of `Add`/`Done` pairs.
- `for range n`, `min`, `max`, `clear`, `slices`, `maps`, and `iter.Seq`/
  `iter.Seq2` instead of returning channels for iteration.
- `sync.OnceValue` and `atomic.Int64` for lazy init and counters.
- Loop variables are per-iteration since Go 1.22: no `tc := tc` copies.
- Never `time.Sleep` to synchronize; stop timers you no longer need.
