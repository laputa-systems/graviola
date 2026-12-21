#!/bin/sh
# Prepares a Debian container for vg/ctgrind.sh: valgrind, a C compiler (the
# crabgrind client-request shim builds one) and the repository's pinned Rust
# toolchain, kept in the vg-ctgrind-cache volume. Runs as root in the container.
set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl gcc libc6-dev valgrind clang libclang-dev >/dev/null

export RUSTUP_HOME=/cache/rustup CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target TMPDIR=/cache/tmp
mkdir -p "$TMPDIR"
PATH=$CARGO_HOME/bin:$PATH
if ! command -v rustup >/dev/null 2>&1; then
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none >/dev/null
fi
cd /src
rustup show active-toolchain >/dev/null 2>&1 || rustup toolchain install --profile minimal >/dev/null
exec sh /src/admin/vg/ctgrind.sh
