#!/usr/bin/env bash
# Fails if go.mod or go.sum differ from what `go mod tidy` would write.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
if ! diff="$(go mod tidy -diff 2>&1)"; then
  echo "go.mod/go.sum are not tidy (run 'go mod tidy' and commit the result):" >&2
  echo "$diff" >&2
  exit 1
fi
