#!/bin/bash
# Usage: bpf-spec-coverage.sh <map.tsv> <before-dir> <after-dir>
# Map lines: <spec path>\t<removed variant>\t<covering variant>[\t<covering spec path>].
# Fails (1) if a run was added, a removed run has no map line, a map line names a
# run that was not removed, or a covering run does not exist after. Exit 2 on error.
set -uo pipefail
here=$(dirname "$0"); map=$1; before=$2; after=$3; rc=0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
grep -v -e '^#' -e '^[[:space:]]*$' "$map" > "$tmp/map" || true
if awk -F'\t' 'NF < 3 || $3 == "" { print "bad map line " NR ": " $0; bad = 1 } END { exit !bad }' "$tmp/map"; then
  exit 2
fi
cut -f1,2 "$tmp/map" | LC_ALL=C sort > "$tmp/mapped"
dups=$(uniq -d "$tmp/mapped"); [ -n "$dups" ] && { echo "duplicate map lines:"; echo "$dups"; rc=1; }
: > "$tmp/removed-any"
for mode in iptables nft; do
  "$here/bpf-spec-runs.sh" "$before" "$mode" > "$tmp/b" || exit 2
  "$here/bpf-spec-runs.sh" "$after" "$mode" > "$tmp/a" || exit 2
  LC_ALL=C comm -23 "$tmp/b" "$tmp/a" > "$tmp/removed"
  LC_ALL=C comm -13 "$tmp/b" "$tmp/a" > "$tmp/added"
  cat "$tmp/removed" >> "$tmp/removed-any"
  echo "== $mode: before $(wc -l < "$tmp/b") runs, after $(wc -l < "$tmp/a"), removed $(wc -l < "$tmp/removed")"
  if [ -s "$tmp/added" ]; then echo "added runs:"; sed 's/^/  /' "$tmp/added"; rc=1; fi
  missing=$(LC_ALL=C comm -23 "$tmp/removed" "$tmp/mapped")
  if [ -n "$missing" ]; then echo "removed runs missing from the map:"; echo "$missing" | sed 's/^/  /'; rc=1; fi
  # Covering run of every map line whose removed run was removed in this mode.
  awk -F'\t' 'NR == FNR { rem[$1 "\t" $2] = 1; next }
              ($1 "\t" $2) in rem { print (NF >= 4 && $4 != "" ? $4 : $1) "\t" $3 }' \
      "$tmp/removed" "$tmp/map" | LC_ALL=C sort -u > "$tmp/covering"
  nocover=$(LC_ALL=C comm -23 "$tmp/covering" "$tmp/a")
  if [ -n "$nocover" ]; then echo "covering runs that do not exist after:"; echo "$nocover" | sed 's/^/  /'; rc=1; fi
done
LC_ALL=C sort -u "$tmp/removed-any" -o "$tmp/removed-any"
stale=$(LC_ALL=C comm -13 "$tmp/removed-any" <(uniq "$tmp/mapped"))
if [ -n "$stale" ]; then echo "map lines naming runs that were not removed:"; echo "$stale" | sed 's/^/  /'; rc=1; fi
[ $rc = 0 ] && echo "OK: every removed run is mapped to a covering run that still exists"
exit $rc
