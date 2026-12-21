#!/bin/sh
# Fetches the pinned verified-garbage-asm-x86_64 0.1.1 crate, checks its
# sha256 against the crates.io index checksum, and unpacks it as the package
# vg-asm-real, the real assembly the checking shim in shim/ forwards to.
set -eu

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
work=$repo/.work/vg-boundary
crate=verified-garbage-asm-x86_64-0.1.1
sha256=2795216cd8192c7693536815c962b8d9c1df407266333be691064fddc38dd05f
real=$work/vg-asm-real

part=$work/dl/$crate.crate.part
cleanup() { rm -f "$part"; }
trap cleanup EXIT
trap 'cleanup; trap - INT; kill -INT $$' INT
trap 'cleanup; trap - TERM; kill -TERM $$' TERM

mkdir -p "$work/dl"
if [ ! -f "$work/dl/$crate.crate" ]; then
  timeout 300 curl -fsSL -A crate-survey/0.1 -o "$part" \
    "https://static.crates.io/crates/verified-garbage-asm-x86_64/$crate.crate"
  mv "$part" "$work/dl/$crate.crate"
fi
printf '%s  %s\n' "$sha256" "$work/dl/$crate.crate" | sha256sum -c - >/dev/null

rm -rf "$work/unpack" "$real"
mkdir -p "$work/unpack"
tar -C "$work/unpack" -xzf "$work/dl/$crate.crate"
mv "$work/unpack/$crate" "$real"
rmdir "$work/unpack"
cat >"$real/Cargo.toml" <<'EOF'
[package]
name = "vg-asm-real"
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
