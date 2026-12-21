#!/usr/bin/env python3
"""Prepares a GitHub runner for admin/vg-qualify.

usage: ci-setup.py PACKAGE...

Installs the apt packages, installs the pinned Rust toolchain from
rust-toolchain.toml, adds the host's musl target (the hardening gate builds
static musl binaries), and puts the toolchain's llvm-tools on PATH for later
steps through GITHUB_PATH.
"""

import os
import subprocess
import sys


def run(*cmd: str) -> None:
    print("+", *cmd, flush=True)
    subprocess.run(cmd, check=True)


def output(*cmd: str) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def main(packages: list[str]) -> None:
    run("sudo", "apt-get", "update", "-qq")
    run("sudo", "apt-get", "install", "-y", "-qq", "--no-install-recommends", *packages)
    run("rustup", "toolchain", "install")
    host = next(
        line.split()[1] for line in output("rustc", "-vV").splitlines() if line.startswith("host:")
    )
    arch = host.split("-")[0]
    run("rustup", "target", "add", f"{arch}-unknown-linux-musl")
    sysroot = output("rustc", "--print", "sysroot").strip()
    with open(os.environ["GITHUB_PATH"], "a") as path:
        print(f"{sysroot}/lib/rustlib/{host}/bin", file=path)


if __name__ == "__main__":
    main(sys.argv[1:])
