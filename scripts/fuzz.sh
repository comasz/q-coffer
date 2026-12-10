#!/bin/sh
# Run every fuzz test for a short, fixed time.
set -eu
cd "$(git rev-parse --show-toplevel)"
for pkg in $(go list ./...); do
	for f in $(go test -list '^Fuzz' "$pkg" 2>/dev/null | grep '^Fuzz' || true); do
		# Minimising what the fuzzer finds can take a minute for each find, which
		# would use up the whole run on the larger inputs (signatures are 3 KB), so
		# it is capped.
		go test "$pkg" -run '^$' -fuzz "^${f}\$" -fuzztime 10s -fuzzminimizetime 3s
	done
done
