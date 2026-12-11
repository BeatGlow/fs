#!/usr/bin/env bash
# Prints the statement coverage of every package and lists those below the
# target. It is a report: it exits 0 whatever the result.
#
# Packages without test files show as "no tests". Test-support packages
# (internal/*test, fakeserver, gentest, cmd) are in the table but not in the
# list of packages below the target.
#
# Usage: scripts/cover.sh [target-percent] [profile]
set -uo pipefail

target=${1:-85}
profile=${2:-coverage.out}

cd "$(dirname "$0")/.."

CGO_ENABLED=0 go test -count=1 -coverprofile="$profile" ./... 2>&1 |
	awk -v target="$target" '
		function support(p) { return p ~ /(test|fakeserver|gentest|\/cmd)(\/|$)/ }
		/^ok / {
			pct = "n/a"
			if (match($0, /coverage: [0-9.]+%/)) pct = substr($0, RSTART + 10, RLENGTH - 10)
			else if ($0 ~ /\[no statements\]/) pct = "no statements"
			printf "%-60s %s\n", $2, pct
			if (pct ~ /%$/ && !support($2) && pct + 0 < target) low[++n] = $2 " " pct
			next
		}
		/^[ \t]+github.com.*coverage: 0.0%/ { printf "%-60s no tests\n", $1; next }
		/^\?/ { printf "%-60s no tests\n", $2; next }
		{ print }
		END {
			printf "\nBelow %d%%:\n", target
			if (n == 0) print "  none"
			for (i = 1; i <= n; i++) print "  " low[i]
		}'
exit 0
