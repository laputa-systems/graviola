#!/bin/sh
# ctgrind gate for the verified-garbage primitives and ChaCha20-Poly1305 (B1).
#
# Runs Graviola's constant-time tests under valgrind's memcheck (admin/ctgrind)
# with the ChaCha20-Poly1305 key marked secret by the library, on:
#
#   - P-384 and ChaCha20-Poly1305 on verified-garbage's assembly,
#   - ChaCha20-Poly1305 on Graviola's own code (the baseline), built with
#     optimizations: the debug build keeps the debug_assert!s in the generic
#     Poly1305, which branch on the key by design and do not ship,
#
# and then a negative control: a test that branches on the key after the
# library marked it must make valgrind fail (exit status 99).
#
# valgrind needs a glibc host. Without it on PATH the gate runs in a Debian
# container (docker, or the ctrs engine's docker socket) from the same source,
# which vg/ctgrind-container.sh prepares.
#
# usage: vg/ctgrind.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${VG_QUAL_WORK:-$root/.work/tmp/vg-hardening}

if [ "${VG_CTGRIND_INSIDE:-0}" != 1 ] && ! command -v valgrind >/dev/null 2>&1; then
    command -v docker >/dev/null 2>&1 || { echo "vg/ctgrind: no valgrind and no docker" >&2; exit 77; }
    image=${VG_CTGRIND_IMAGE:-debian:trixie}
    exec docker run --rm --memory "${VG_CTGRIND_MEMORY:-6g}" --cpus "${VG_CTGRIND_CPUS:-6}" \
        -v "$root:/src:ro" -v vg-ctgrind-cache:/cache -e VG_CTGRIND_INSIDE=1 -e VG_QUAL_WORK=/cache/qual -w /src \
        "$image" sh /src/admin/vg/ctgrind-container.sh
fi

cd "$root"
mkdir -p "$work"

# run LABEL ARGS...: runs admin/ctgrind with ARGS, reports memcheck's verdict,
# and fails unless it passed, ran at least one test, and ran each test in
# $must, which ARGS must select.
run() {
    label=$1
    shift
    log=$work/ctgrind-$label.log
    status=0
    sh admin/ctgrind "$@" >"$log" 2>&1 || status=$?
    awk '/^test result|ERROR SUMMARY/' "$log"
    if [ "$status" != 0 ]; then
        tail -n 40 "$log" >&2
        echo "vg/ctgrind: FAIL ($label exited $status)" >&2
        exit 1
    fi
    for name in $must; do
        awk -v t="$name" 'index($0, "test " t " ... ok") == 1 { found = 1 } END { exit !found }' "$log" || {
            echo "vg/ctgrind: FAIL ($label did not run $name)" >&2
            exit 1
        }
    done
    awk '/^test result: ok\. [1-9][0-9]* passed/ { found = 1 } END { exit !found }' "$log" || {
        echo "vg/ctgrind: FAIL ($label ran no test)" >&2
        exit 1
    }
}

supp_note="memcheck suppressions: admin/ctgrind-verified-garbage.supp"
must="mid::chacha20poly1305::tests::test_vector mid::chacha20poly1305::tests::decrypt_runs_with_the_key_secret"
echo "== ctgrind, verified-garbage feature: P-384 and ChaCha20-Poly1305 ($supp_note)"
run vg --features verified-garbage -- mid::chacha20poly1305 mid::p384 high::ecdsa
echo "== ctgrind, Graviola's own ChaCha20-Poly1305"
run graviola --release -- mid::chacha20poly1305
echo "== ctgrind negative control: a key-dependent branch must be reported"
set +e
sh admin/ctgrind --features verified-garbage -- --ignored ctgrind_negative_control >"$work/ctgrind-negative.out" 2>&1
status=$?
set -e
tail -n 12 "$work/ctgrind-negative.out"
if [ $status = 99 ]; then
    echo "negative control: valgrind reported the key-dependent branch (exit 99): ok"
else
    echo "negative control: expected exit 99, got $status" >&2
    exit 1
fi
echo "vg/ctgrind: ok"
