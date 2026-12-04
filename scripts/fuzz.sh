#!/bin/sh
# Run every fuzz test for a short, fixed time.
set -eu
cd "$(git rev-parse --show-toplevel)"
for pkg in $(go list ./...); do
	for f in $(go test -list '^Fuzz' "$pkg" 2>/dev/null | grep '^Fuzz' || true); do
		go test "$pkg" -run '^$' -fuzz "^${f}\$" -fuzztime 10s
	done
done
