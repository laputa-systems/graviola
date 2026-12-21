#!/bin/sh
# Runs verified-garbage's own test suite (tag v/0.1.1) with the checking
# shim in place of verified-garbage-asm-x86_64, so that every dispatcher call
# its tests make is checked against the call's safety contract. Writes the
# per-dispatcher call counts to $work/upstream-calls. Extra arguments go to
# cargo test after --.
set -eu

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
here=$repo/vg-boundary
work=$repo/.work/vg-boundary
commit=5e994175760f86828b6b6b503ad7bd97ba4969dc
src=${VG_UPSTREAM:-$work/upstream-src}
copy=$work/upstream

[ -d "$work/vg-asm-real/src" ] || "$here/setup.sh" >/dev/null
if [ ! -d "$src" ]; then
  timeout 600 git clone --quiet --depth 1 --branch v/0.1.1 https://github.com/pyca/verified-garbage "$src"
fi
head=$(git -C "$src" rev-parse HEAD)
[ "$head" = "$commit" ] || { printf 'upstream checkout is at %s, not %s\n' "$head" "$commit" >&2; exit 1; }
dirty=$(git -C "$src" status --porcelain)
[ -z "$dirty" ] || { printf 'upstream checkout has local changes\n' >&2; exit 1; }

rm -rf "$copy"
mkdir -p "$copy/crates/verified-garbage-asm-x86_64" "$copy/real"
cp "$src/Cargo.toml" "$src/Cargo.lock" "$copy/"
for d in src tests vectors; do
  ln -s "$src/$d" "$copy/$d"
done
for c in rustls-verified-garbage verified-garbage-cpu verified-garbage-test-vectors \
  verified-garbage-asm-aarch64 verified-garbage-asm-arm verified-garbage-asm-powerpc64le \
  verified-garbage-asm-riscv64 verified-garbage-asm-x86; do
  ln -s "$src/crates/$c" "$copy/crates/$c"
done
ln -s "$work/vg-asm-real/src" "$copy/real/src"
cat >"$copy/real/Cargo.toml" <<EOF
[package]
name = "vg-asm-real"
version = "0.1.1"
edition = "2024"
publish = false

[dependencies]
verified-garbage-cpu.workspace = true
EOF
cat >"$copy/crates/verified-garbage-asm-x86_64/Cargo.toml" <<EOF
[package]
name = "verified-garbage-asm-x86_64"
version = "0.1.1"
edition = "2024"
publish = false
build = "$here/shim/build.rs"

[lib]
path = "$here/shim/src/lib.rs"

[dependencies]
real = { package = "vg-asm-real", path = "../../real" }
verified-garbage-cpu.workspace = true
EOF

rm -rf "$work/upstream-calls"
mkdir -p "$work/upstream-calls"
cd "$copy"
VG_ASM_REAL=$work/vg-asm-real VG_BOUNDARY_COVERAGE=$work/upstream-calls \
  cargo test -p verified-garbage --lib --test tests --test cavp -- "$@"
