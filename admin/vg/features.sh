#!/bin/sh
# Feature-unification gate for verified-garbage's test-only dispatch controls (A3).
#
# verified-garbage steers its CPU dispatch from VG_CPU_FEATURES when any crate
# in a build enables its cpu-features-env feature (or verified-garbage-cpu's
# env feature). Graviola enables neither. Cargo unifies features, so another
# crate can enable them in a consumer's build. This gate runs against the
# consumer-shaped workspace in admin/vg-consumer, whose vg-testkit member
# enables both, and shows:
#
#   1. a build of the consumer package alone, the way a release is built, has
#      neither feature in its graph, even though a dev-dependency asks for them;
#   2. a workspace-wide build does unify them, which cargo tree shows, and so
#      does a resolver 1 workspace, which only the compiler invocations show
#      (these are the controls: the check can see the feature);
#   3. in the unified build VG_CPU_FEATURES really steers verified-garbage, and
#      Graviola still runs its own code when the variable is set
#      (graviola::util::verified_garbage_active() is false), and runs
#      verified-garbage when it is not.
#
# usage: vg/features.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${VG_QUAL_WORK:-$root/.work/tmp/vg-hardening}/features
consumer=$root/admin/vg-consumer
case $(uname -m) in
x86_64) target=x86_64-unknown-linux-musl ;;
aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
*) echo "unsupported host architecture: $(uname -m)" >&2; exit 2 ;;
esac
mkdir -p "$work"
fail=0
export CARGO_BUILD_RUSTC_WRAPPER=

capture() { # log, command... -> runs the command, exits unless it succeeded
    log=$1
    shift
    rc=0
    "$@" >"$log" 2>&1 || rc=$?
    [ "$rc" = 0 ] || {
        tail -n 20 "$log" >&2
        echo "vg/features: FAIL: $* exited $rc" >&2
        exit 1
    }
}

forcing() { # manifest, tree args... -> sets found to the forcing features in the graph
    manifest=$1
    shift
    capture "$work/tree.log" cargo tree --manifest-path "$manifest" --target "$target" -e features -i verified-garbage-cpu "$@"
    found=$(awk '/feature "(env|cpu-features-env)"/ { gsub(/^[^a-z]*/, ""); print }' "$work/tree.log" | sort -u)
}

expect() { # label, want (absent|present), found
    label=$1
    want=$2
    found=$3
    if [ "$want" = absent ] && [ -z "$found" ]; then
        echo "  ok   $label: no forcing feature in the graph"
    elif [ "$want" = present ] && [ -n "$found" ]; then
        echo "  ok   $label: forcing feature present, as the control expects ($(echo "$found" | tr '\n' ',' | sed 's/,$//'))"
    else
        echo "  FAIL $label: wanted $want, found: $found" >&2
        fail=1
    fi
}

echo "== cargo tree -e features on admin/vg-consumer ($target)"
forcing "$root/graviola/Cargo.toml" -e normal,build,features --features verified-garbage
expect "graviola alone, normal and build edges" absent "$found"
forcing "$consumer/Cargo.toml" -p vg-consumer --features verified-garbage -e normal,build
expect "consumer package, normal and build edges" absent "$found"
forcing "$consumer/Cargo.toml" -p vg-consumer --features verified-garbage -e normal,build,dev
expect "consumer package with its dev-dependency (control)" present "$found"
forcing "$consumer/Cargo.toml" --workspace --features vg-consumer/verified-garbage -e normal,build
expect "workspace-wide build (control)" present "$found"

rm -rf "$work/resolver1"
mkdir -p "$work/resolver1"
(cd "$consumer" && tar cf - Cargo.toml Cargo.lock app testkit) | (cd "$work/resolver1" && tar xf -)
awk '{ sub(/resolver = "2"/, "resolver = \"1\""); print }' "$work/resolver1/Cargo.toml" >"$work/resolver1/Cargo.toml.new"
mv "$work/resolver1/Cargo.toml.new" "$work/resolver1/Cargo.toml"
awk -v g="$root/graviola" '{ sub(/path = "..\/..\/..\/graviola"/, "path = \"" g "\""); print }' "$work/resolver1/app/Cargo.toml" >"$work/resolver1/app/Cargo.toml.new"
mv "$work/resolver1/app/Cargo.toml.new" "$work/resolver1/app/Cargo.toml"

compiled() { # manifest, tag -> sets found to the forcing features rustc is given when the consumer package alone is checked
    rm -rf "$work/compiled-$2"
    capture "$work/check-$2.log" env CARGO_TARGET_DIR="$work/compiled-$2" cargo check --release --manifest-path "$1" --target "$target" \
        -p vg-consumer --features verified-garbage -v
    found=$(awk '/Running.*crate-name verified_garbage/ { while (match($0, /feature="(env|cpu-features-env)"/)) { print substr($0, RSTART, RLENGTH); $0 = substr($0, RSTART + RLENGTH) } }' "$work/check-$2.log" | sort -u)
}
compiled "$consumer/Cargo.toml" r2
expect "resolver 2, rustc invocations for the consumer package alone" absent "$found"
compiled "$work/resolver1/Cargo.toml" r1
expect "resolver 1, rustc invocations for the consumer package alone (control: cargo tree cannot see this)" present "$found"

echo "== release builds"
build() { # target dir, args...
    dir=$1
    shift
    CARGO_TARGET_DIR=$dir cargo build --release --manifest-path "$consumer/Cargo.toml" --target "$target" "$@" >"$work/build.log" 2>&1 || {
        tail -20 "$work/build.log" >&2
        echo "build failed: $*" >&2
        exit 1
    }
}
build "$work/target-prod" -p vg-consumer --features verified-garbage
build "$work/target-unified" --workspace --features vg-consumer/verified-garbage
prod=$work/target-prod/$target/release
unified=$work/target-unified/$target/release

run() { # label, want-substring, env..., command
    label=$1
    want=$2
    shift 2
    out=$(env "$@" 2>&1) || { echo "  FAIL $label: exit status; output: $out" >&2; fail=1; return; }
    case $out in
    *"$want"*) echo "  ok   $label: $out" ;;
    *) echo "  FAIL $label: wanted '$want', got: $out" >&2; fail=1 ;;
    esac
}

echo "== production build (consumer package alone)"
run "no variable" "verified-garbage-active=true" "$prod/vg-consumer"
run "VG_CPU_FEATURES=none" "verified-garbage-active=false" VG_CPU_FEATURES=none "$prod/vg-consumer"
echo "== unified build (workspace-wide, forcing compiled in)"
full=$(env "$unified/vg-testkit" | awk '{ sub(/.*detected=/, ""); print }')
none=$(env VG_CPU_FEATURES=none "$unified/vg-testkit" | awk '{ sub(/.*detected=/, ""); print }')
if [ -n "$full" ] && [ -n "$none" ] && [ "$full" != "$none" ]; then
    echo "  ok   control: VG_CPU_FEATURES=none reduces verified-garbage's detected features from $full to $none"
else
    echo "  FAIL control: forcing had no effect in the unified build ($full, $none)" >&2
    fail=1
fi
run "no variable" "verified-garbage-active=true" "$unified/vg-consumer"
run "VG_CPU_FEATURES=none" "verified-garbage-active=false" VG_CPU_FEATURES=none "$unified/vg-consumer"

[ $fail = 0 ] || { echo "vg/features: FAIL" >&2; exit 1; }
echo "vg/features: ok"
