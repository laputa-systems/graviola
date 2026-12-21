#!/bin/sh
# Landing-pad and GNU property gate for the verified-garbage feature (A1).
#
# Builds the consumer in admin/vg-consumer as a static musl binary for this
# host's own architecture, without and with the verified-garbage feature, under
# the compiler's branch-protection flags (-Zcf-protection=full on x86-64,
# -Zbranch-protection=bti,pac-ret on AArch64), and checks:
#
#   1. The linker (lld's -z cet-report, bti-report and pauth-report) names no
#      input this build compiled (Graviola, verified-garbage, the consumer and
#      their dependencies) as lacking the GNU property. The toolchain's libc,
#      crt, libunwind and prebuilt std lack it; they are reported, not judged,
#      and linking verified-garbage adds none of this build's inputs.
#   2. Every Rust or asm function whose address is taken, or which a relocation
#      names, starts with a landing pad: endbr64, or bti / paciasp / pacibsp.
#      Those are the only functions an indirect branch can reach.
#
# verified-garbage's dispatchers call its asm through a function pointer and
# its naked functions begin with no pad, so the stock crates fail check 2. With
# --vg padded the gate builds against crates changed by vg/landing-pads.sh,
# which adds the pad to every naked function, and that passes.
#
# usage: vg/hardening.sh [--vg stock|padded] [--negative] [--target TRIPLE]
#
# --negative builds without branch protection and succeeds only if the checks
# fail, to show that they catch a dropped property.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
negative=0
vg=padded
target=
while [ $# -gt 0 ]; do
    case $1 in
    --negative) negative=1 ;;
    --vg) shift; vg=$1 ;;
    --target) shift; target=$1 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done
case $vg in stock | padded) ;; *) echo "--vg takes stock or padded" >&2; exit 2 ;; esac

case $(uname -m) in
x86_64) arch=x86_64 ;;
aarch64 | arm64) arch=aarch64 ;;
*) echo "unsupported host architecture: $(uname -m)" >&2; exit 2 ;;
esac
[ -n "$target" ] || target=$arch-unknown-linux-musl
case $target in
x86_64-*)
    [ "$arch" = x86_64 ] || { echo "$target must be built on an x86_64 host" >&2; exit 2; }
    if [ $negative = 1 ]; then protect=-Zcf-protection=none; else protect=-Zcf-protection=full; fi
    reports="-Clink-arg=-Wl,-z,cet-report=warning"
    pad_re='^endbr64'
    ;;
aarch64-*)
    [ "$arch" = aarch64 ] || { echo "$target must be built on an aarch64 host" >&2; exit 2; }
    # The prebuilt std is not built with branch protection, and rustc refuses
    # the mix unless told the mismatch is accepted. The linker report below
    # names std's objects, so the gate still sees them.
    if [ $negative = 1 ]; then
        protect=
    else
        protect="-Zbranch-protection=bti,pac-ret -Cunsafe-allow-abi-mismatch=branch-protection"
    fi
    reports="-Clink-arg=-Wl,-z,bti-report=warning -Clink-arg=-Wl,-z,pauth-report=warning"
    pad_re='^(bti|paciasp|pacibsp)'
    ;;
*) echo "unsupported target: $target" >&2; exit 2 ;;
esac

work=${VG_QUAL_WORK:-$root/.work/tmp/vg-hardening}
tag=$vg
[ $negative = 0 ] || tag=$vg-negative
mkdir -p "$work"
consumer=$root/admin/vg-consumer
fail=0

asm_crate=verified-garbage-asm-$arch
asm_version=$(awk -v n="$asm_crate" '$1 == "name" && $3 == "\"" n "\"" { want = 1; next } want && $1 == "version" { gsub(/"/, "", $3); print $3; exit }' "$consumer/Cargo.lock")
[ -n "$asm_version" ] || { echo "$asm_crate is not in $consumer/Cargo.lock" >&2; exit 1; }

first_of() { # the first existing path among the arguments, none if there is none
    for f in "$@"; do
        if [ -e "$f" ]; then
            printf '%s\n' "$f"
            return 0
        fi
    done
    return 1
}
padded=
if [ "$vg" = padded ]; then
    (cd "$consumer" && cargo fetch --locked --target "$target" >/dev/null 2>&1) || { echo "cargo fetch failed" >&2; exit 1; }
    src=$(first_of "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$asm_crate-$asm_version" || true)
    [ -d "$src" ] || { echo "$asm_crate-$asm_version is not in the cargo registry cache" >&2; exit 1; }
    padded=$work/padded/$asm_crate-$asm_version
    rm -rf "$work/padded"
    sh "$here/landing-pads.sh" "$src" "$padded"
fi

build() { # variant features
    variant=$1
    features=$2
    out=$work/$variant.$vg.$target.log
    cp "$consumer/Cargo.lock" "$work/Cargo.lock.saved"
    set -- cargo build --release --manifest-path "$consumer/Cargo.toml" --target "$target" -p vg-consumer
    [ -n "$features" ] && set -- "$@" --features "$features"
    if [ -n "$padded" ]; then
        set -- "$@" --config "patch.crates-io.$asm_crate.path=\"$padded\""
    else
        set -- "$@" --locked
    fi
    if env CARGO_BUILD_RUSTC_WRAPPER= CARGO_PROFILE_RELEASE_LTO=false \
        CARGO_TARGET_DIR="$work/target-$variant-$tag" \
        RUSTFLAGS="$protect -Clink-arg=-fuse-ld=lld $reports" "$@" >"$out" 2>&1; then
        status=0
    else
        status=1
    fi
    cp "$work/Cargo.lock.saved" "$consumer/Cargo.lock"
    if [ $status != 0 ]; then
        tail -30 "$out" >&2
        echo "build failed: $variant" >&2
        exit 1
    fi
}

missing() { # log -> lines "file<TAB>property"
    awk '
        /ld\.lld: .*: -z (cet|bti|pauth)-report: file does not have/ {
            line = $0
            sub(/^[ \t]*ld\.lld: /, "", line)
            file = line
            sub(/: -z .*/, "", file)
            prop = line
            sub(/.* does not have /, "", prop)
            sub(/ property.*/, "", prop)
            print file "\t" prop
        }' "$1" | sort -u
}

echo "== $target, verified-garbage asm: $vg$([ $negative = 1 ] && echo ', negative control')"
build native ""
build vg verified-garbage
vbin=$work/target-vg-$tag/$target/release/vg-consumer

# 1. Inputs lacking the property.
for v in native vg; do
    missing "$work/$v.$vg.$target.log" >"$work/$v.$vg.$target.missing"
    awk -F'\t' -v v=$v -v work="$work/" '
        { n++; if (index($1, work) == 1) { bad++; print "  OUR INPUT " $1 " lacks " $2 } }
        END { printf "  %s link: %d report lines for the toolchain libc, crt and prebuilt std, %d for inputs this build compiled\n", v, n - bad, bad > "/dev/stderr" }' \
        "$work/$v.$vg.$target.missing" >"$work/$v.$vg.$target.foreign" 2>"$work/$v.$vg.$target.summary"
    cat "$work/$v.$vg.$target.summary"
    if [ -s "$work/$v.$vg.$target.foreign" ]; then
        head -n 10 "$work/$v.$vg.$target.foreign"
        fail=1
    fi
done
awk -F'\t' -v work="$work/" 'NR == FNR { seen[$0] = 1; next } !($0 in seen) && index($1, work) == 1 { print "  ADDED BY verified-garbage: " $1 " lacks " $2 }' \
    "$work/native.$vg.$target.missing" "$work/vg.$vg.$target.missing" >"$work/added.$vg.$target"
if [ -s "$work/added.$vg.$target" ]; then
    head -n 10 "$work/added.$vg.$target"
    fail=1
fi

# 2. Landing pads at every indirect-branch target.
objdump=llvm-objdump
if ! command -v "$objdump" >/dev/null 2>&1; then
    objdump=$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | awk '/^host:/ { print $2 }')/bin/llvm-objdump
    [ -x "$objdump" ] || objdump=objdump
fi
"$objdump" -d --no-show-raw-insn "$vbin" >"$work/vg.$vg.$target.dis"
readelf -rW "$vbin" 2>/dev/null | awk '/RELATIVE/ { print $NF }' >"$work/vg.$vg.$target.relative"
nm "$vbin" | awk '$2 ~ /^[tT]$/ && $3 ~ /^_R/ { print $1 " " $3 }' >"$work/vg.$vg.$target.syms"

audit_ok=0
awk -v arch=$arch -v padre="$pad_re" -v symfile="$work/vg.$vg.$target.syms" -v relfile="$work/vg.$vg.$target.relative" '
    BEGIN {
        while ((getline l < symfile) > 0) {
            split(l, p, " ")
            addr[p[1] + 0] = p[2]
            byaddr[tolower(p[1])] = p[2]
        }
        while ((getline l < relfile) > 0) {
            h = tolower(l)
            sub(/^0x/, "", h)
            sub(/^0+/, "", h)
            if (h in byaddr2) taken[byaddr2[h]] = "relocation"
            relhex[h] = 1
        }
        for (a in byaddr) { h = a; sub(/^0+/, "", h); byaddr2[h] = byaddr[a] }
        for (h in relhex) if (h in byaddr2) taken[byaddr2[h]] = "relocation"
    }
    /^[0-9a-f]+ <.*>:$/ {
        cur = $2; sub(/^</, "", cur); sub(/>:$/, "", cur)
        rust = (cur ~ /^_R/ && cur ~ /(verified_garbage|graviola|vg_consumer|getrandom)/)
        naked = (cur ~ /verified_garbage_asm/ && cur !~ /8dispatch/)
        first = 1
        next
    }
    /^[ \t]+[0-9a-f]+:/ {
        text = $0
        sub(/^[ \t]+[0-9a-f]+:[ \t]*/, "", text)
        split(text, w, /[ \t]+/)
        mn = w[1]
        if (first) {
            first = 0
            if (rust) {
                pad[cur] = (text ~ padre) ? 1 : 0
                nfuncs++
                if (naked) { nnaked++; if (pad[cur]) nnakedpad++ }
            }
        }
        indirect = 0
        if (arch == "x86_64") { if ((mn ~ /^(call|jmp)/) && text ~ /\*/) indirect = 1 }
        else if (mn ~ /^(br|blr|braa|brab|blraa|blrab|braaz|brabz|blraaz|blrabz)$/) indirect = 1
        if (naked && indirect) nakedindirect++
        if (match(text, /<[^>+]+>/)) {
            tgt = substr(text, RSTART + 1, RLENGTH - 2)
            if (tgt ~ /^_R/ && tgt != cur) {
                direct = 0
                if (arch == "x86_64") direct = (mn ~ /^(callq?|jmpq?|j[a-z]+)$/) && text !~ /\*/
                else direct = (mn ~ /^(b|bl|b\.[a-z]+|cbz|cbnz|tbz|tbnz)$/)
                if (!direct && !(tgt in taken)) taken[tgt] = "address taken in " cur
            }
        }
    }
    END {
        for (t in taken) {
            if (!(t in pad)) continue
            ntaken++
            if (naked_name(t)) nakedtaken++
            if (!pad[t]) { nobad++; if (nobad <= 6) badlist = badlist "    " t "  (" taken[t] ")\n" }
        }
        printf "  Rust and asm functions in the binary: %d, verified-garbage naked functions: %d (%d with a pad)\n", nfuncs, nnaked, nnakedpad
        printf "  indirect branches inside naked functions: %d\n", nakedindirect + 0
        printf "  functions reachable by an indirect branch: %d (%d of them naked)\n", ntaken, nakedtaken + 0
        printf "  of those, without a landing pad: %d\n", nobad + 0
        if (nobad) printf "%s", badlist
        if (!nnaked) { print "  no verified-garbage naked functions found" ; exit 1 }
        exit (nobad > 0 || nakedindirect > 0) ? 1 : 0
    }
    function naked_name(n) { return (n ~ /verified_garbage_asm/ && n !~ /8dispatch/) }
' "$work/vg.$vg.$target.dis" || audit_ok=1
if [ $audit_ok != 0 ]; then
    echo "  landing pad audit: FAIL"
    fail=1
else
    echo "  landing pad audit: ok"
fi

echo "  readelf -n of the linked binary:"
readelf -n "$vbin" | awk '/x86 feature|AArch64 feature|NT_GNU_PROPERTY/ { print "    " $0; found = 1 } END { if (!found) print "    (no GNU property note: the toolchain libc and crt objects lack it, so the link drops it)" }'
for crate in graviola $asm_crate; do
    stem=$(echo "$crate" | tr - _)
    rlib=$(find "$work/target-vg-$tag/$target" -name "lib$stem-*.rlib" 2>/dev/null | head -n 1)
    [ -n "$rlib" ] || continue
    dir=$work/objs/$vg/$target/$stem
    rm -rf "$dir"
    mkdir -p "$dir"
    (cd "$dir" && { llvm-ar x "$rlib" 2>/dev/null || ar x "$rlib"; })
    obj=$(first_of "$dir"/*.o)
    echo "  readelf -n of $stem ($(basename "$obj" | cut -c1-60)):"
    readelf -n "$obj" | awk '/x86 feature|AArch64 feature|NT_GNU_PROPERTY|x86 ISA/ { print "    " $0; found = 1 } END { if (!found) print "    (no GNU property note)" }'
done

if [ $negative = 1 ]; then
    if [ $fail = 1 ]; then echo "negative control caught a dropped property: ok"; exit 0; fi
    echo "negative control: the checks passed without branch protection" >&2
    exit 1
fi
[ $fail = 0 ] || { echo "vg/hardening: FAIL ($vg)" >&2; exit 1; }
echo "vg/hardening: ok ($vg)"
