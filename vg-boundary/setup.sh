#!/bin/sh
# Fetches the pinned verified-garbage-asm 0.1.1 crate of this machine's
# architecture (x86_64 or aarch64; VG_BOUNDARY_ARCH overrides), checks its
# sha256 against the crates.io index checksum, and unpacks it as the package
# vg-asm-real (vg-asm-real-aarch64 on aarch64), the real assembly the checking
# shim in shim/ (shim-aarch64/) forwards to. Prints the unpacked directory.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$repo/.work/vg-boundary
arch=${VG_BOUNDARY_ARCH:-$(uname -m)}
case $arch in
x86_64)
  name=verified-garbage-asm-x86_64
  sha256=2795216cd8192c7693536815c962b8d9c1df407266333be691064fddc38dd05f
  pkg=vg-asm-real
  ;;
aarch64 | arm64)
  name=verified-garbage-asm-aarch64
  sha256=318040d8f445a454ebf715023011eba4607b0d0497303f034cea442e96b70948
  pkg=vg-asm-real-aarch64
  ;;
*)
  printf 'unsupported architecture: %s\n' "$arch" >&2
  exit 2
  ;;
esac
crate=$name-0.1.1
real=$work/$pkg

part=$work/dl/$crate.crate.part
cleanup() { rm -f "$part"; }
trap cleanup EXIT
trap 'cleanup; trap - INT; kill -INT $$' INT
trap 'cleanup; trap - TERM; kill -TERM $$' TERM

mkdir -p "$work/dl"
if [ ! -f "$work/dl/$crate.crate" ]; then
  timeout 300 curl -fsSL -A vg-boundary-setup -o "$part" \
    "https://static.crates.io/crates/$name/$crate.crate"
  mv "$part" "$work/dl/$crate.crate"
fi
printf '%s  %s\n' "$sha256" "$work/dl/$crate.crate" | sha256sum -c - >/dev/null

rm -rf "$work/unpack" "$real"
mkdir -p "$work/unpack"
tar -C "$work/unpack" -xzf "$work/dl/$crate.crate"
mv "$work/unpack/$crate" "$real"
rmdir "$work/unpack"
cat >"$real/Cargo.toml" <<EOF
[package]
name = "$pkg"
version = "0.1.1"
edition = "2024"
rust-version = "1.95"
publish = false

[lib]
path = "src/lib.rs"

[dependencies]
verified-garbage-cpu = "=0.1.1"
EOF
printf '%s\n' "$real"
