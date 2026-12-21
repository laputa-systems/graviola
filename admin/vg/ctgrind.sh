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

if [ "${VG_CTGRIND_INSIDE:-0}" != 1 ] && ! command -v valgrind >/dev/null 2>&1; then
    command -v docker >/dev/null 2>&1 || { echo "vg/ctgrind: no valgrind and no docker" >&2; exit 77; }
    image=${VG_CTGRIND_IMAGE:-debian:trixie}
    exec docker run --rm --memory "${VG_CTGRIND_MEMORY:-6g}" --cpus "${VG_CTGRIND_CPUS:-6}" \
        -v "$root:/src:ro" -v vg-ctgrind-cache:/cache -e VG_CTGRIND_INSIDE=1 -w /src \
        "$image" sh /src/admin/vg/ctgrind-container.sh
fi

cd "$root"
supp_note="memcheck suppressions: admin/ctgrind-verified-garbage.supp"
echo "== ctgrind, verified-garbage feature: P-384 and ChaCha20-Poly1305 ($supp_note)"
sh admin/ctgrind --features verified-garbage -- mid::chacha20poly1305 mid::p384 high::ecdsa
echo "== ctgrind, Graviola's own ChaCha20-Poly1305"
sh admin/ctgrind --release -- mid::chacha20poly1305
echo "== ctgrind negative control: a key-dependent branch must be reported"
set +e
sh admin/ctgrind --features verified-garbage -- --ignored ctgrind_negative_control >"${TMPDIR:-/tmp}/ctgrind-negative.out" 2>&1
status=$?
set -e
tail -n 12 "${TMPDIR:-/tmp}/ctgrind-negative.out"
if [ $status = 99 ]; then
    echo "negative control: valgrind reported the key-dependent branch (exit 99): ok"
else
    echo "negative control: expected exit 99, got $status" >&2
    exit 1
fi
echo "vg/ctgrind: ok"
