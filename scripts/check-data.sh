#!/bin/sh
# Fail if a vault database, export, backup, key file or .env is tracked by git.
set -eu
cd "$(git rev-parse --show-toplevel)"
bad=$(git ls-files | grep -E '(^|/)\.env($|\.)|\.(db|db-wal|db-shm|sqlite|sqlite3|pem|key)$|(^|/)recovery-kit|(^|/)(exports|backups|data)/' | grep -v -E '(^|/)\.env\.example$' || true)
if [ -n "$bad" ]; then
	echo "check-data: these files must not be tracked:" >&2
	echo "$bad" >&2
	exit 1
fi
echo "check-data: ok"
