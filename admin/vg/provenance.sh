#!/bin/sh
# Assembly provenance gate (A4).
#
# Regenerates every verified-garbage-asm-* source from the pinned Lean emission
# and compares it byte for byte with the crates Graviola's Cargo.lock ships.
# The gate:
#
#   1. fetches the pinned verified-garbage commit and Lean toolchain (checking
#      the commit and the toolchain's sha256) unless they are already in place;
#   2. runs lake build (every proof, about 36 minutes and 24 GB the first time,
#      a no-op afterwards) and Emit.lean --check (the emitter's own comparison
#      with the checkout's crates), then Emit.lean into a fresh directory;
#   3. checks each shipped crate's sha256 against Cargo.lock and its
#      .cargo_vcs_info.json against the pinned commit;
#   4. compares each regenerated src/ file with the shipped one;
#   5. as a negative control, tampers with one regenerated file and requires
#      the comparison to fail.
#
# usage: vg/provenance.sh [--compare-only]
#
# Environment:
#   VG_PROVENANCE_DIR      work directory (default .work/tmp/vg-provenance);
#                          holds src/ (the checkout) and lean/ (the toolchain)
#   VG_PROVENANCE_WRAPPER  a command to run lean and lake through; a musl host
#                          needs one that supplies a glibc (see docs/vg-hardening.md)
#
# Lean's toolchain is glibc-only. CI runs this on ubuntu with no wrapper. The
# first run needs network access; a pinned toolchain and checkout need none.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
compare_only=0
case ${1:-} in
--compare-only) compare_only=1 ;;
'') ;;
*) echo "usage: $0 [--compare-only]" >&2; exit 2 ;;
esac

first_of() { # the first existing path among the arguments, none if there is none
    for f in "$@"; do
        if [ -e "$f" ]; then
            printf '%s\n' "$f"
            return 0
        fi
    done
    return 1
}

pin() { awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$here/provenance.pins"; }
vg_repo=$(pin vg_repo)
vg_commit=$(pin vg_commit)
lean_version=$(pin lean_version)
lean_url=$(pin lean_url)
lean_sha256=$(pin lean_sha256)
crates=$(pin crates)

dir=${VG_PROVENANCE_DIR:-$root/.work/tmp/vg-provenance}
wrapper=${VG_PROVENANCE_WRAPPER:-}
src=$dir/src
leandir=$dir/lean
regen=$dir/regen
compare=$dir/compare
mkdir -p "$dir"

lean() { # command, args...
    # shellcheck disable=SC2086
    (cd "$src/lean" && PATH="$leandir/bin:$PATH" $wrapper "$@")
}

if [ $compare_only = 0 ]; then
    if [ ! -d "$src/.git" ]; then
        git init -q "$src"
        git -C "$src" remote add origin "$vg_repo"
        git -C "$src" fetch -q --depth 1 origin "$vg_commit"
        git -C "$src" checkout -q FETCH_HEAD
    fi
    [ "$(git -C "$src" rev-parse HEAD)" = "$vg_commit" ] || { echo "checkout is not $vg_commit" >&2; exit 1; }
    if [ ! -x "$leandir/bin/lake" ]; then
        archive=$dir/lean-$lean_version.tar.zst
        [ -f "$archive" ] || curl -fsSL -o "$archive" "$lean_url"
        echo "$lean_sha256  $archive" | sha256sum -c - >/dev/null || { echo "lean toolchain sha256 mismatch" >&2; exit 1; }
        mkdir -p "$leandir"
        zstd -dc "$archive" | tar -x -C "$leandir" --strip-components=1
    fi
    [ "$(git -C "$src" status --porcelain | wc -l | tr -d ' ')" = 0 ] || { echo "checkout is not clean before the build" >&2; exit 1; }

    echo "== lake build"
    lean lake build --log-level=warning
    echo "== Emit.lean --check"
    lean lake env lean --run Emit.lean --check
    echo "== Emit.lean into a fresh directory"
    rm -rf "$regen"
    lean lake env lean --run Emit.lean "$regen"
    [ "$(git -C "$src" status --porcelain | wc -l | tr -d ' ')" = 0 ] || { echo "the build changed the checkout (pins moved)" >&2; exit 1; }
fi

[ -d "$regen" ] || { echo "no regenerated sources in $regen; run without --compare-only" >&2; exit 1; }

echo "== shipped crates against Cargo.lock"
(cd "$root" && cargo fetch --locked >/dev/null 2>&1) || { echo "cargo fetch --locked failed" >&2; exit 1; }
rm -rf "$compare"
mkdir -p "$compare"
fail=0
total=0
for crate in $crates; do
    version=$(awk -v n="$crate" '$1 == "name" && $3 == "\"" n "\"" { want = 1; next } want && $1 == "version" { gsub(/"/, "", $3); print $3; exit }' "$root/Cargo.lock")
    sum=$(awk -v n="$crate" '$1 == "name" && $3 == "\"" n "\"" { want = 1; next } want && $1 == "checksum" { gsub(/"/, "", $3); print $3; exit }' "$root/Cargo.lock")
    file=$(first_of "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$crate-$version.crate" || true)
    [ -n "$version" ] && [ -n "$sum" ] && [ -f "$file" ] || { echo "  FAIL $crate: not in Cargo.lock and the cargo cache" >&2; fail=1; continue; }
    actual=$(sha256sum "$file" | awk '{ print $1 }')
    [ "$actual" = "$sum" ] || { echo "  FAIL $crate: crate sha256 $actual is not Cargo.lock's $sum" >&2; fail=1; continue; }
    mkdir -p "$compare/$crate"
    tar xzf "$file" -C "$compare/$crate" --strip-components=1
    vcs=$(awk -F'"' '/"sha1"/ { print $4 }' "$compare/$crate/.cargo_vcs_info.json")
    [ "$vcs" = "$vg_commit" ] || { echo "  FAIL $crate: published from $vcs, not $vg_commit" >&2; fail=1; continue; }
    (cd "$compare/$crate/src" && find . -type f | sort | xargs sha256sum) >"$compare/$crate.shipped"
    if [ ! -d "$regen/$crate/src" ]; then
        echo "  FAIL $crate: the emitter produced no $crate" >&2
        fail=1
        continue
    fi
    (cd "$regen/$crate/src" && find . -type f | sort | xargs sha256sum) >"$compare/$crate.regen"
    files=$(wc -l <"$compare/$crate.shipped" | tr -d ' ')
    differ=$(diff "$compare/$crate.shipped" "$compare/$crate.regen" | awk '/^[<>]/ { n++ } END { print n + 0 }')
    digest=$(awk '{ print $1 }' "$compare/$crate.regen" | sha256sum | cut -c1-12)
    if [ "$differ" = 0 ]; then
        echo "  ok   $crate $version: $files files identical (digest $digest)"
        total=$((total + files))
    else
        echo "  FAIL $crate $version: $differ differing lines between shipped and regenerated" >&2
        diff "$compare/$crate.shipped" "$compare/$crate.regen" | head -n 10 >&2
        fail=1
    fi
done
[ $fail = 0 ] || { echo "vg/provenance: FAIL" >&2; exit 1; }
echo "  $total sources regenerated from commit $vg_commit match what Cargo.lock ships"

echo "== negative control"
neg=$dir/regen-tampered
rm -rf "$neg"
cp -R "$regen" "$neg"
first=$(cd "$neg/verified-garbage-asm-x86_64/src" && first_of ./* )
echo "// tampered" >>"$neg/verified-garbage-asm-x86_64/src/$first"
(cd "$neg/verified-garbage-asm-x86_64/src" && find . -type f | sort | xargs sha256sum) >"$compare/tampered.regen"
if diff "$compare/verified-garbage-asm-x86_64.shipped" "$compare/tampered.regen" >/dev/null; then
    echo "  FAIL: the comparison did not notice a tampered $first" >&2
    exit 1
fi
echo "  ok   a tampered $first is detected"
rm -rf "$neg"
echo "vg/provenance: ok"
