#!/bin/bash
# Usage: bpf-spec-diff.sh <before-dir> <after-dir> [rename.sed]
# Applies the rename map (sed script) to the "before" names, then requires the
# lists to be equal per environment. Prints removed (<) and added (>) names.
set -uo pipefail
rc=0
for mode in iptables nft; do
  b=$(mktemp); if [ -n "${3:-}" ]; then sed -E -f "$3" "$1/$mode.txt" | sort > "$b"; else cp "$1/$mode.txt" "$b"; fi
  echo "== $mode: before $(wc -l < "$1/$mode.txt"), after $(wc -l < "$2/$mode.txt")"
  if ! diff "$b" "$2/$mode.txt"; then rc=1; fi
  rm -f "$b"
done
[ $rc = 0 ] && echo "OK: no spec lost or added (after renames)"
exit $rc
