#!/bin/bash
# Usage: bpf-spec-runs.sh <specs-dir> <mode>
# Prints one "<spec path>\t<variant>" line per run, sorted with LC_ALL=C.
set -euo pipefail
jq -r '.[].SpecReports[] | select(.LeafNodeType=="It") | select(.State!="skipped")
       | (.ContainerHierarchyTexts[0] | (capture("BPF tests \\((?<v>[^)]*)\\)").v // .)) as $v
       | [((.ContainerHierarchyTexts[1:] + [.LeafNodeText]) | join(" > ")), $v] | @tsv' "$1/$2.json" \
  | LC_ALL=C sort -u
