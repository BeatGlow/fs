#!/usr/bin/env bash
# Fails if any Go file is not goimports-formatted (local prefix github.com/beatglow/fs).
set -euo pipefail
GOIMPORTS="$(command -v goimports || echo "$(go env GOPATH)/bin/goimports")"
if [[ ! -x "$GOIMPORTS" ]]; then
  echo "goimports not found; install with: go install golang.org/x/tools/cmd/goimports@latest" >&2
  exit 1
fi
out="$("$GOIMPORTS" -l -local github.com/beatglow/fs .)"
if [[ -n "$out" ]]; then
  echo "Files need goimports formatting (run 'make fmt'):" >&2
  echo "$out" >&2
  exit 1
fi
