# AGENTS.md

Guidance for AI agents and contributors working on `personal/fs`.

## Language constraints

- **Pure Go only.** Everything in this project must be written in Go.
- **No cgo.** Do not `import "C"` or add any dependency that requires cgo. The module must build with `CGO_ENABLED=0`.
- **No shared object loading.** Do not use `github.com/ebitengine/purego` (or similar `dlopen`-style loaders, `plugin`) to load `.so`/`.dylib`/`.dll` files.

These rules are enforced by the `pure-go` pre-commit hook (`scripts/check-pure-go.sh`) and the `depguard` linter in `.golangci.yml`.

## Workflow

- The library is read-only: `FS` = `io/fs.FS` + `Type() string`. Do not add write operations.
- Run `make check` (or `pre-commit run --all-files`) before committing: goimports, go vet, golangci-lint, go test, go test -race.
