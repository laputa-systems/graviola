#!/bin/sh
# Adds a landing pad to every naked function of a verified-garbage-asm-* crate.
#
# verified-garbage's dispatchers call its asm through a function pointer, and
# its naked functions begin with no landing pad, so under IBT (x86-64) or BTI
# (AArch64) the indirect call would fault. This is the one mechanical change a
# consumer that enforces branch protection needs: ENDBR64 and BTI C are no-ops
# on a CPU without the feature and write no register, flag or memory.
#
# usage: vg/landing-pads.sh SRC_CRATE_DIR OUT_DIR
#
# SRC_CRATE_DIR is an unpacked verified-garbage-asm-x86_64 or -aarch64 crate.
# OUT_DIR is created and receives the whole crate with the pad added as the
# first template of every naked_asm! block. The script fails unless it padded
# exactly as many functions as the crate has naked_asm! blocks, and prints how
# many lines differ so that the change is auditable: one added line per block.
set -eu

[ $# -eq 2 ] || { echo "usage: $0 SRC_CRATE_DIR OUT_DIR" >&2; exit 2; }
src=$1
out=$2
[ -f "$src/Cargo.toml" ] && [ -d "$src/src" ] || { echo "$src is not an unpacked crate" >&2; exit 2; }
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 2; }

case $(basename "$src") in
verified-garbage-asm-x86_64-*) pad='endbr64' ;;
verified-garbage-asm-aarch64-*) pad='.inst 0xd503245f' ;;
*) echo "unsupported crate: $(basename "$src")" >&2; exit 2 ;;
esac

mkdir -p "$out"
(cd "$src" && tar cf - .) | (cd "$out" && tar xf -)

blocks=0
for f in $(cd "$out" && find src -name '*.rs' | sort); do
    counts=$(awk '/naked_asm!/ { all++ } /naked_asm!\($/ { opened++ } END { print all + 0, opened + 0 }' "$out/$f")
    all=${counts% *}
    opened=${counts#* }
    [ "$all" = "$opened" ] || { echo "$f: $all naked_asm! uses, $opened of the expected shape" >&2; exit 1; }
    [ "$all" -gt 0 ] || continue
    blocks=$((blocks + all))
    awk -v pad="$pad" '{ print } /naked_asm!\($/ { print "        \"" pad "\"," }' "$out/$f" >"$out/$f.new"
    mv "$out/$f.new" "$out/$f"
    # Removing the added lines must give the original file back.
    awk -v pad="$pad" '
        skip && $0 == "        \"" pad "\"," { skip = 0; next }
        { skip = 0; print }
        /naked_asm!\($/ { skip = 1 }' "$out/$f" | cmp -s - "$src/$f" || { echo "$f: not the original once the pads are removed" >&2; exit 1; }
done
[ "$blocks" -gt 0 ] || { echo "no naked_asm! blocks in $src" >&2; exit 1; }
echo "landing-pads: $blocks naked functions padded with \"$pad\" (one added line each, nothing else changed)"
