#!/bin/sh
# Fail if a Go dependency is missing from scripts/licences.allow or carries a
# licence that is not compatible with Apache-2.0.
set -eu
cd "$(git rev-parse --show-toplevel)"
# 0BSD is the BSD licence with no conditions at all, so it is as permissive as ISC.
ok="MIT BSD-2-Clause BSD-3-Clause 0BSD ISC Apache-2.0 MPL-2.0"
status=0
for mod in $(go list -m -f '{{if not .Main}}{{.Path}}{{end}}' all); do
	spdx=$(awk -v m="$mod" '$1 == m { print $2 }' scripts/licences.allow)
	if [ -z "$spdx" ]; then
		echo "check-licences: $mod is not listed in scripts/licences.allow" >&2
		status=1
		continue
	fi
	case " $ok " in
	*" $spdx "*) ;;
	*)
		echo "check-licences: $mod has licence $spdx, which is not allowed" >&2
		status=1
		;;
	esac
done
[ "$status" -eq 0 ] && echo "check-licences: ok"
exit "$status"
