#!/usr/bin/env bash
# Rejects commit messages with AI attribution: Co-Authored-By trailers for
# AI tools, "Generated with ..." lines and AI vendor noreply addresses.
#
#   check-commit-msg.sh FILE          check one message (the commit-msg hook)
#   check-commit-msg.sh --range A..B  check every commit in a range
set -euo pipefail

pattern='^co-authored-by:.*(claude|anthropic|openai|chatgpt|copilot|gemini|codex|cursor|devin)'
pattern+='|generated (with|by) .*(claude|chatgpt|copilot|gemini|codex|cursor|devin|\bai\b)'
pattern+='|noreply@(anthropic\.com|openai\.com)'

# check prints the offending lines of the message on stdin, skipping git's
# comment lines and everything below the scissors line of `commit -v`.
check() {
  sed -e '/^# -\{24\} >8 -\{24\}$/,$d' -e '/^#/d' | grep -inE "$pattern" || true
}

if [[ "${1:-}" == "--range" ]]; then
  [[ $# -eq 2 ]] || { echo "usage: $0 --range A..B" >&2; exit 2; }
  status=0
  for c in $(git rev-list "$2"); do
    bad="$(git log -1 --format=%B "$c" | check)"
    if [[ -n "$bad" ]]; then
      echo "commit $(git log -1 --format='%h %s' "$c") has AI attribution:" >&2
      echo "$bad" >&2
      status=1
    fi
  done
  exit $status
fi

[[ $# -eq 1 ]] || { echo "usage: $0 FILE | --range A..B" >&2; exit 2; }
bad="$(check < "$1")"
if [[ -n "$bad" ]]; then
  echo "commit message has AI attribution, which this repository does not allow:" >&2
  echo "$bad" >&2
  exit 1
fi
