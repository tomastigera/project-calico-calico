#!/bin/bash
# Usage: bpf-spec-removed.sh <before-dir> <after-dir>
# Prints the runs removed in either environment as coverage-map lines with an
# empty covering column, ready to fill in for bpf-spec-table-diff.sh --coverage.
set -euo pipefail
here=$(dirname "$0")
for mode in iptables nft; do
  LC_ALL=C comm -23 <("$here/bpf-spec-runs.sh" "$1" "$mode") <("$here/bpf-spec-runs.sh" "$2" "$mode")
done | LC_ALL=C sort -u | sed 's/$/\t/'
