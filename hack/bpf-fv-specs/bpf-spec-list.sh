#!/bin/bash
# Usage: bpf-spec-list.sh <fv.test> <outdir>
# Lists every spec of the describeBPFTests suite (dry run, no containers) for the
# BPF+iptables and BPF+nftables FV environments, one full spec name per line.
set -euo pipefail
bin=$(realpath "$1"); out=$(realpath -m "$2"); mkdir -p "$out"
focus="${BPF_SPEC_FOCUS:-BPF tests \(}"
for mode in iptables nft; do
  nft=""; [ "$mode" = nft ] && nft=Enabled
  ( cd "$(dirname "$bin")" && FV_BATCH=1 FV_NUM_BATCHES=1 FELIX_FV_ENABLE_BPF=true FELIX_FV_NFTABLES=$nft \
      "$bin" --ginkgo.dry-run --ginkgo.focus="$focus" \
      --ginkgo.json-report="$out/$mode.json" >/dev/null )
  jq -r '.[].SpecReports[] | select(.LeafNodeType=="It") | select(.State!="skipped")
         | (.ContainerHierarchyTexts + [.LeafNodeText]) | join(" > ")' "$out/$mode.json" \
    | sort > "$out/$mode.txt"
  echo "$mode: $(wc -l < "$out/$mode.txt") specs ($(sort -u "$out/$mode.txt" | wc -l) unique)"
done
