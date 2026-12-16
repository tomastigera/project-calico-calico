#!/bin/bash
# Usage: bpf-spec-table.sh <specs-dir>
# Writes <mode>.table.tsv: spec path, variant count, variants.
# Variants are "; "-joined because they contain commas.
set -euo pipefail
dir=$1
for mode in iptables nft; do
  jq -r '.[].SpecReports[] | select(.LeafNodeType=="It") | select(.State!="skipped")
         | (.ContainerHierarchyTexts[0] | (capture("BPF tests \\((?<v>[^)]*)\\)").v // .)) as $v
         | [((.ContainerHierarchyTexts[1:] + [.LeafNodeText]) | join(" > ")), $v] | @tsv' "$dir/$mode.json" \
    | LC_ALL=C sort -u \
    | awk -F'\t' '$1 != p { if (NR > 1) print p "\t" n "\t" vs; p = $1; n = 0; vs = "" }
                  { n++; vs = vs (vs == "" ? "" : "; ") $2 }
                  END { if (NR) print p "\t" n "\t" vs }' > "$dir/$mode.table.tsv"
  echo "== $mode: $(wc -l < "$dir/$mode.table.tsv") spec paths, $(awk -F'\t' '{s += $2} END {print s+0}' "$dir/$mode.table.tsv") specs"
  echo "   variants -> spec paths:"
  cut -f2 "$dir/$mode.table.tsv" | sort -n | uniq -c | awk '{printf "   %8d -> %d\n", $2, $1}'
done
