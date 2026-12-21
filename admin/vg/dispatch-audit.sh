#!/bin/sh
# Forced-off timing paths gate (A2).
#
# The primitives Graviola moves to verified-garbage (P-384 key generation,
# ECDH and ECDSA verification, ChaCha20-Poly1305) must not be able to select an
# instruction whose timing has no sign-off (admin/vg/forbidden-instructions,
# VSHA512* on x86-64). verified-garbage's dispatchers choose among variants at
# run time and the only way to turn one off there is VG_CPU_FEATURES, a test
# control. So the gate checks the linked binary instead: an instruction that is
# not in the binary cannot run.
#
# It builds the consumer with the verified-garbage feature and fails if the
# disassembly holds a forbidden instruction. As a control it builds the
# consumer again with verified-garbage's SHA-384 also in use, and fails unless
# the audit finds the instruction there.
#
# Exits 78 (not applicable, not a pass) on an architecture whose list is empty.
#
# usage: vg/dispatch-audit.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${VG_QUAL_WORK:-$root/.work/tmp/vg-hardening}/dispatch
consumer=$root/admin/vg-consumer
case $(uname -m) in
x86_64) arch=x86_64 ;;
aarch64 | arm64) arch=aarch64 ;;
*) echo "unsupported host architecture: $(uname -m)" >&2; exit 2 ;;
esac
target=$arch-unknown-linux-musl
mkdir -p "$work"
export CARGO_BUILD_RUSTC_WRAPPER=
fail=0

awk -v a="$arch" '$1 == a { print $2 }' "$here/forbidden-instructions" >"$work/forbidden"
nforbidden=$(wc -l <"$work/forbidden" | tr -d ' ')

objdump=llvm-objdump
if ! command -v "$objdump" >/dev/null 2>&1; then
    objdump=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | awk '/^host:/ { print $2 }')/bin/llvm-objdump
fi

audit() { # label, features, want (absent|present)
    label=$1
    features=$2
    want=$3
    CARGO_TARGET_DIR=$work/target-$label cargo build --release --manifest-path "$consumer/Cargo.toml" \
        --target "$target" -p vg-consumer --features "$features" >"$work/$label.log" 2>&1 || {
        tail -20 "$work/$label.log" >&2
        echo "build failed: $label" >&2
        exit 1
    }
    bin=$work/target-$label/$target/release/vg-consumer
    "$objdump" -d --no-show-raw-insn "$bin" >"$work/$label.dis"
    awk -v list="$work/forbidden" '
        BEGIN { while ((getline m < list) > 0) bad[m] = 1 }
        /^[ \t]+[0-9a-f]+:/ {
            line = $0
            sub(/^[ \t]+[0-9a-f]+:[ \t]*/, "", line)
            split(line, w, /[ \t]+/)
            if (w[1] in bad) found[w[1]]++
        }
        END { for (m in found) printf "%s x%d\n", m, found[m] }' "$work/$label.dis" | sort >"$work/$label.found"
    count=$(wc -l <"$work/$label.found" | tr -d ' ')
    if [ "$want" = absent ] && [ "$count" = 0 ]; then
        echo "  ok   $label: none of the $nforbidden forbidden instructions in the linked binary"
    elif [ "$want" = present ] && [ "$count" != 0 ]; then
        echo "  ok   $label (control): the audit finds $(tr '\n' ' ' <"$work/$label.found")"
    else
        echo "  FAIL $label: wanted $want; found: $(tr '\n' ' ' <"$work/$label.found")" >&2
        fail=1
    fi
}

echo "== forbidden instructions in linked binaries ($target)"
if [ "$nforbidden" = 0 ]; then
    echo "  no forbidden instruction listed for $arch: not applicable" >&2
    exit 78
fi
audit adopted verified-garbage absent
audit control sha384-control present
[ $fail = 0 ] || { echo "vg/dispatch-audit: FAIL" >&2; exit 1; }
echo "vg/dispatch-audit: ok"
