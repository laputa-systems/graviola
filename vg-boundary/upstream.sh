#!/bin/sh
# Runs verified-garbage's own test suite (tag v/0.1.1) with the checking
# shim in place of the verified-garbage-asm crate of this machine's
# architecture (VG_BOUNDARY_ARCH overrides), so that every dispatcher call
# its tests make is checked against the call's safety contract. Writes the
# per-dispatcher call counts to $work/upstream-calls. Extra arguments go to
# cargo test after --.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
here=$repo/vg-boundary
work=$repo/.work/vg-boundary
commit=5e994175760f86828b6b6b503ad7bd97ba4969dc
src=${VG_UPSTREAM:-$work/upstream-src}
copy=$work/upstream
case ${VG_BOUNDARY_ARCH:-$(uname -m)} in
x86_64) name=verified-garbage-asm-x86_64 other=verified-garbage-asm-aarch64 pkg=vg-asm-real ;;
aarch64 | arm64) name=verified-garbage-asm-aarch64 other=verified-garbage-asm-x86_64 pkg=vg-asm-real-aarch64 ;;
*) printf 'unsupported architecture\n' >&2; exit 2 ;;
esac

[ -d "$work/$pkg/src" ] || "$here/setup.sh" >/dev/null
if [ ! -d "$src" ]; then
  timeout 600 git clone --quiet --depth 1 --branch v/0.1.1 https://github.com/pyca/verified-garbage "$src"
fi
head=$(git -C "$src" rev-parse HEAD)
[ "$head" = "$commit" ] || { printf 'upstream checkout is at %s, not %s\n' "$head" "$commit" >&2; exit 1; }
git -C "$src" update-index -q --refresh || true
dirty=$(git -C "$src" status --porcelain)
[ -z "$dirty" ] || { printf 'upstream checkout has local changes\n' >&2; exit 1; }

rm -rf "$copy"
mkdir -p "$copy/crates/$name" "$copy/real"
cp "$src/Cargo.toml" "$src/Cargo.lock" "$copy/"
for d in src tests vectors; do
  ln -s "$src/$d" "$copy/$d"
done
for c in rustls-verified-garbage verified-garbage-cpu verified-garbage-test-vectors \
  $other verified-garbage-asm-arm verified-garbage-asm-powerpc64le \
  verified-garbage-asm-riscv64 verified-garbage-asm-x86; do
  ln -s "$src/crates/$c" "$copy/crates/$c"
done
ln -s "$work/$pkg/src" "$copy/real/src"
cat >"$copy/real/Cargo.toml" <<EOF
[package]
name = "$pkg"
version = "0.1.1"
edition = "2024"
publish = false

[dependencies]
verified-garbage-cpu.workspace = true
EOF
cat >"$copy/crates/$name/Cargo.toml" <<EOF
[package]
name = "$name"
version = "0.1.1"
edition = "2024"
publish = false
build = "$here/shim/build.rs"

[lib]
path = "$here/shim/src/lib.rs"

[dependencies]
real = { package = "$pkg", path = "../../real" }
verified-garbage-cpu.workspace = true
EOF

rm -rf "$work/upstream-calls"
mkdir -p "$work/upstream-calls"
cd "$copy"
VG_ASM_REAL=$work/$pkg VG_BOUNDARY_COVERAGE=$work/upstream-calls \
  cargo test -p verified-garbage --lib --test tests --test cavp -- "$@"
