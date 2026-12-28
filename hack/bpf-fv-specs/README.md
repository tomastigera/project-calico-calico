# bpf-fv-specs

Review tooling for the `felix/fv/bpf_test.go` refactor (CAL-468). Not for master.

```sh
make -C felix fv/fv.test            # on the base commit, then on the PR head
hack/bpf-fv-specs/bpf-spec-list.sh felix/fv/fv.test /tmp/specs-base
hack/bpf-fv-specs/bpf-spec-list.sh felix/fv/fv.test /tmp/specs-pr
hack/bpf-fv-specs/bpf-spec-diff.sh /tmp/specs-base /tmp/specs-pr hack/bpf-fv-specs/rename-<pr>.sed
```

`bpf-spec-list.sh` dry-runs the `describeBPFTests` suite (no containers) with BPF on, for
iptables and nftables, and writes one full spec name per line. `bpf-spec-diff.sh` applies
the PR's rename map (a sed script) to the base names and requires the two lists to match.

Spec x variant table (which `BPF tests (...)` variants each spec runs in):

```sh
hack/bpf-fv-specs/bpf-spec-table.sh /tmp/specs-pr       # writes <mode>.table.tsv, prints a histogram
hack/bpf-fv-specs/bpf-spec-table-diff.sh /tmp/specs-base /tmp/specs-pr [rename.sed]
```

The table diff fails if any spec path (name without the variant descriptor) gains or loses a
variant, or appears or disappears. Rename maps must not delete lines (`d`).

Narrowing PRs remove runs on purpose. Check that each removed run has a covering run:

```sh
hack/bpf-fv-specs/bpf-spec-removed.sh /tmp/specs-base /tmp/specs-pr > map.tsv   # fill in column 3
hack/bpf-fv-specs/bpf-spec-table-diff.sh --coverage map.tsv /tmp/specs-base /tmp/specs-pr
```

Map lines are `<spec path>\t<removed variant>\t<covering variant>[\t<covering spec path>]`,
using the path and variant text of `table.tsv`. The check fails if a run was added, a removed
run has no line, a line names a run that was not removed, or a covering run does not exist.
`coverage-<pr>.tsv` files are the maps of past narrowing PRs.
