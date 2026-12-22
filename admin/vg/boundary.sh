#!/bin/sh
# The boundary gate: runs vg-boundary's checking shim on this machine's
# architecture (x86_64 or aarch64) in place of the real verified-garbage-asm
# crate, so every dispatcher call is checked against its safety contract
# before the verified assembly runs. It runs
#
#   1. vg-boundary's own tests: the precondition table is current, adversarial
#      inputs that end at a guard page pass the checks and agree with Graviola,
#      and the negative controls (calls that break a bullet) are rejected;
#   2. verified-garbage's own test suite (tag v/0.1.1) behind the shim, which
#      must raise no violation, and counts which dispatchers it reached.
#
# It prints the precondition coverage (bullets the shim fully checks, partly
# checks, or only lists) and the dispatchers reached by the upstream suite.
#
# usage: vg/boundary.sh [--quick]    --quick skips the upstream suite (2)
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
quick=0
[ "${1:-}" = --quick ] && quick=1
case $(uname -m) in
x86_64) arch=x86_64 ;;
aarch64 | arm64) arch=aarch64 ;;
*) echo "unsupported host architecture: $(uname -m)" >&2; exit 2 ;;
esac
work=${VG_QUAL_WORK:-$root/.work/tmp/vg-hardening}/boundary-$arch
mkdir -p "$work"
export CARGO_BUILD_RUSTC_WRAPPER='' CARGO_TARGET_DIR="$work/target"

echo "== the pinned verified-garbage-asm crates (cargo resolves both architectures)"
for a in x86_64 aarch64; do
    VG_BOUNDARY_ARCH=$a sh "$root/vg-boundary/setup.sh"
done

echo "== vg-boundary tests"
cd "$root/vg-boundary"
status=0
cargo test --locked >"$work/tests.log" 2>&1 || status=$?
awk '/^test result|FAILED|panicked|^error/' "$work/tests.log"
if [ "$status" != 0 ]; then
    echo "vg/boundary: FAIL (vg-boundary tests exited $status)" >&2
    exit 1
fi
cargo test --locked --test table -- --nocapture 2>/dev/null | awk '/^\| /'

if [ "$quick" = 1 ]; then
    echo "vg/boundary: ok (quick: the upstream suite was not run)"
    exit 0
fi

echo "== verified-garbage's own tests behind the shim"
status=0
sh "$root/vg-boundary/upstream.sh" >"$work/upstream.log" 2>&1 || status=$?
awk '/^test result|FAILED|panicked|VG boundary violation|^error|^upstream/' "$work/upstream.log"
if [ "$status" != 0 ]; then
    echo "vg/boundary: FAIL (the upstream suite exited $status)" >&2
    exit 1
fi
reached=$(cat "$root/.work/vg-boundary/upstream-calls"/calls.* | awk '{ print $1 }' | sort -u | wc -l)
echo "dispatchers reached by the upstream suite: $reached"
[ "$reached" -gt 0 ] || { echo "vg/boundary: FAIL (the upstream suite reached no dispatcher)" >&2; exit 1; }
echo "vg/boundary: ok ($arch)"
