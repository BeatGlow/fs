#!/usr/bin/env bash
# Enforces AGENTS.md: pure Go only. Fails if this module or any non-stdlib
# dependency uses cgo, or if purego/plugin is imported anywhere in the build.
set -euo pipefail
export CGO_ENABLED=1 # make go list report cgo files instead of hiding them
cgo="$(go list -deps -test -f '{{if and (not .Standard) .CgoFiles}}{{.ImportPath}}: {{join .CgoFiles " "}}{{end}}' ./...)"
banned="$(go list -deps -test -f '{{.ImportPath}}' ./... | grep -E '^(github.com/ebitengine/purego(/.*)?|plugin)$' || true)"
status=0
if [[ -n "$cgo" ]]; then
  echo "cgo is not allowed (see AGENTS.md):" >&2; echo "$cgo" >&2; status=1
fi
if [[ -n "$banned" ]]; then
  echo "shared object loading is not allowed (see AGENTS.md):" >&2; echo "$banned" >&2; status=1
fi
CGO_ENABLED=0 go build ./...
exit $status
