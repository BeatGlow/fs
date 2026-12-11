#!/usr/bin/env bash
# Prints the statement coverage of every package and lists those below the
# target. It is a report: it exits 0 whatever the result.
#
# Generated code is excluded: files whose header carries the standard
# "// Code generated ... DO NOT EDIT." line are dropped from the profile
# before the percentages are computed, so the numbers describe hand-written
# code only. The percentage is summed from that filtered profile, not taken
# from the "coverage:" line that go test prints.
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

module=$(go list -m)
generated=$(mktemp)
filtered=$(mktemp)
trap 'rm -f "$generated" "$filtered"' EXIT

# Profile paths are import paths, so list the generated files the same way.
grep -rl --include='*.go' -E '^// Code generated .* DO NOT EDIT\.$' . |
	sed -e "s|^\./|$module/|" >"$generated"

out=$(CGO_ENABLED=0 go test -count=1 -coverprofile="$profile" ./... 2>&1)

# Drop the mode line and every profile line of a generated file.
awk -v gen="$generated" '
	BEGIN { while ((getline f < gen) > 0) skip[f] = 1 }
	NR == 1 { next }
	{ split($0, a, ":"); if (!(a[1] in skip)) print }
' "$profile" >"$filtered"

printf '%s\n' "$out" |
	awk -v target="$target" -v prof="$filtered" '
		function support(p) { return p ~ /(test|fakeserver|gentest|\/cmd)(\/|$)/ }
		BEGIN {
			while ((getline line < prof) > 0) {
				split(line, a, ":")
				pkg = a[1]; sub(/\/[^\/]*$/, "", pkg)
				m = split(line, f, " ")
				total[pkg] += f[m - 1]
				if (f[m] > 0) covered[pkg] += f[m - 1]
				seen[pkg] = 1
			}
		}
		/^ok / {
			pct = "n/a"
			if ($2 in seen && total[$2] > 0) pct = sprintf("%.1f%%", 100 * covered[$2] / total[$2])
			else if ($0 ~ /coverage:/) pct = "no statements"
			printf "%-60s %s\n", $2, pct
			if (pct ~ /%$/ && !support($2) && pct + 0 < target) low[++k] = $2 " " pct
			next
		}
		/^[ \t]+github.com.*coverage: 0.0%/ { printf "%-60s no tests\n", $1; next }
		/^\?/ { printf "%-60s no tests\n", $2; next }
		{ print }
		END {
			printf "\nBelow %d%%:\n", target
			if (k == 0) print "  none"
			for (i = 1; i <= k; i++) print "  " low[i]
		}'
exit 0
