#!/bin/bash
# Usage: bpf-spec-table-diff.sh <before-dir> <after-dir> [rename.sed]
#        bpf-spec-table-diff.sh --coverage <map.tsv> <before-dir> <after-dir>
# Requires every spec path to run in the same set of variants before and after.
# With --coverage, removed runs are allowed if the map names a covering run.
set -uo pipefail
here=$(dirname "$0"); rc=0
if [ "${1:-}" = --coverage ]; then
  shift; exec "$here/bpf-spec-coverage.sh" "$@"
fi
"$here/bpf-spec-table.sh" "$1" >/dev/null && "$here/bpf-spec-table.sh" "$2" >/dev/null || exit 2
for mode in iptables nft; do
  b=$(mktemp); a=$(mktemp)
  # Rename maps match full names, so give paths a placeholder descriptor while renaming.
  if [ -n "${3:-}" ]; then
    paste <(cut -f1 "$1/$mode.table.tsv" | sed 's/^/V > /' | sed -E -f "$3" | sed 's/^V > //') \
          <(cut -f3 "$1/$mode.table.tsv")
  else cut -f1,3 "$1/$mode.table.tsv"; fi | LC_ALL=C sort > "$b"
  cut -f1,3 "$2/$mode.table.tsv" | LC_ALL=C sort > "$a"
  echo "== $mode: before $(wc -l < "$b") spec paths, after $(wc -l < "$a")"
  diff "$b" "$a" | grep -E '^[<>]' | sed -E 's/\t/\n      variants: /'
  cmp -s "$b" "$a" || rc=1
  rm -f "$b" "$a"
done
[ $rc = 0 ] && echo "OK: every spec path runs in the same variants (after renames)"
exit $rc
