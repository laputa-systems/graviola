#!/bin/sh
# Footprint builds for graviola baseline, graviola+verified-garbage feature and
# the full rustls-verified-garbage provider, on the vg-qual harness (rustls 0.24.0-dev.3).
# Usage: footprint.sh <dir holding vg-qual/ and graviola/> <outdir> <name>...
# name: base|gvg|vgfull, optionally with -floor, -a64 or -a64-floor.
set -u
wt=$1; out=$2; shift 2
mkdir -p "$out"
x86floor="-Clink-arg=-B/usr/local/libexec/mold -Ctarget-cpu=x86-64-v3 -Ctarget-feature=+adx,+aes,+pclmulqdq"
a64base="-Clink-arg=-B/usr/local/libexec/mold -Clink-arg=--target=aarch64-unknown-linux-musl"
a64floor="$a64base -Ctarget-feature=+neon,+aes,+sha2"
for name in "$@"; do
  case $name in
    base*) feat=graviola; bin=graviola-client ;;
    gvg*) feat=graviola,graviola/verified-garbage; bin=graviola-client ;;
    vgfull*) feat=vg; bin=vg-client ;;
  esac
  case $name in
    *-a64*) target=aarch64-unknown-linux-musl ;;
    *) target=x86_64-unknown-linux-musl ;;
  esac
  td="$out/target-$name"
  rm -rf "$td"
  unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS
  case $name in
    *-a64-floor) export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$a64floor" ;;
    *-a64) export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$a64base" ;;
    *-floor) export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="$x86floor" ;;
  esac
  (cd "$wt/vg-qual" && CARGO_TARGET_DIR="$td" cargo build --release --locked --timings --target "$target" --no-default-features --features "$feat" --bin "$bin") > "$out/$name.build.log" 2>&1
  rc=$?
  secs=$(rg -o 'Finished .* in [0-9.]+s' "$out/$name.build.log" | rg -o '[0-9.]+s$')
  b="$td/$target/release/$bin"
  if [ "$rc" -eq 0 ] && [ -f "$b" ]; then
    cp "$b" "$out/$name.bin"
    llvm-strip -o "$out/$name.stripped" "$b" 2>/dev/null || strip -o "$out/$name.stripped" "$b"
    unstripped=$(stat -c %s "$b"); stripped=$(stat -c %s "$out/$name.stripped")
    interp=$(readelf -lW "$b" | rg -c INTERP || true)
    needed=$(readelf -dW "$b" | rg -c NEEDED || true)
    echo "FP name=$name target=$target rc=$rc cargo_time=${secs:-none} unstripped=$unstripped stripped=$stripped interp=${interp:-0} needed=${needed:-0}"
  else
    echo "FP name=$name target=$target rc=$rc cargo_time=${secs:-none} build_failed"
  fi
  cp "$td"/cargo-timings/cargo-timing.html "$out/$name.timing.html" 2>/dev/null || true
done
