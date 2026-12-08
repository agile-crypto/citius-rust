#!/bin/zsh
# AES-256-GCM, C path before and after, against RustCrypto alone, in interleaved rounds
# (docs/perf-results/2026-11-25-macos-m4pro-gcm-baseline/README.md).
#
# B must hold two worktrees with their header checkouts next to them, each already built with
# `cargo xtask bench --quick --only latency` (which builds target/c-bench/bench):
#   $B/before/citius-rust (tag perf-baseline-before) + $B/before/citius-c-api (its HEADERS_PIN)
#   $B/after/citius-rust  (main)                     + $B/after/citius-c-api  (its HEADERS_PIN)
# This program is built into $B/l0-target. Results go to the current directory.
set -e
B=${B:?set B to the directory holding before/ and after/}
cargo build --release -q --manifest-path ${0:A:h}/Cargo.toml --target-dir $B/l0-target
L0=$B/l0-target/release/gcm-l0
for r in 1 2 3 4 5 6 7; do
  order=(before after l0)
  k=$(( (r - 1) % 3 ))                     # rotate the start each round
  order=(${order[@]:$k} ${order[@]:0:$k})
  for v in $order; do
    case $v in
      l0) $L0 0.25 > l0-$r.txt ;;
      *)  $B/$v/citius-rust/target/c-bench/bench --quick --only latency > $v-$r.txt ;;
    esac
    echo "round $r $v done"
  done
done
