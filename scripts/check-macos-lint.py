#!/usr/bin/env python3
"""Lint the macOS build on any host, without a macOS SDK.

Usage: scripts/check-macos-lint.py

Runs the macOS suite's first check, clippy on every Rust target with warnings
as errors, for aarch64-apple-darwin in the checkout containing the current
directory. Code gated to one platform, such as an import only Linux tests use,
fails here as it does on a macOS runner.

It adds that target's standard library and clippy to the pinned rustup
toolchain when they are missing, and downloads the locked crates. C and
Objective-C sources get a compiler that writes nothing, which is safe because
checking never links; their warnings and every macOS test still need the
macOS suite.

Exit 0 when the lint passes, 1 when clippy fails, and 2 when the lint cannot
run. Clippy failing usually means errors in syq's own code, but a dependency's
build script that needs a real C compiler fails the same way.
"""
import os
import shutil
import sys

from tooling import ForwardSignals, ToolError, output, report_errors

TARGET = "aarch64-apple-darwin"


def main():
    if sys.argv[1:]:
        print("usage: scripts/check-macos-lint.py", file=sys.stderr)
        return 2
    for tool in ("rustup", "cargo", "true"):
        if not shutil.which(tool):
            raise ToolError(f"the macOS lint needs {tool}", 2)
    children = ForwardSignals()
    # rust-toolchain.toml in this checkout selects the pinned toolchain, which a
    # fresh CI runner installs without clippy.
    installed = output("rustup", "component", "list", "--installed", status=2).split()
    for component, command in [(f"rust-std-{TARGET}", ("target", "add", TARGET)),
                               ("clippy-", ("component", "add", "clippy"))]:
        if not any(name.startswith(component) for name in installed):
            status, _ = children.run("rustup", *command)
            if status:
                raise ToolError(f"cannot add {command[-1]} to the pinned Rust toolchain", 2)
    # Download first, so a network, registry, or lockfile problem means the lint
    # could not run rather than that it failed. Fetching for one target would
    # miss the host's build scripts and proc macros.
    status, _ = children.run("cargo", "fetch", "--locked")
    if status:
        raise ToolError("cannot download the locked crates", 2)
    # Build scripts compile C for the target, which needs Apple's SDK. Checking
    # never links those objects, so a compiler that writes nothing suffices.
    environment = dict(os.environ)
    # Give cc-rs an explicit no-op wrapper for the target compilers. Otherwise
    # it also wraps them in Cargo's sccache, which cannot identify true as a compiler.
    environment["CC_KNOWN_WRAPPER_CUSTOM"] = "true"
    for variable, command in (("CC", "true true"), ("CXX", "true true"), ("AR", shutil.which("true"))):
        for suffix in (TARGET, TARGET.replace("-", "_")):
            environment[f"{variable}_{suffix}"] = command
    print(f"Linting every Rust target for {TARGET}", file=sys.stderr, flush=True)
    status, _ = children.run("cargo", "clippy", "--locked", "--workspace", "--all-targets",
                             "--all-features", "--target", TARGET, "--", "-D", "warnings", env=environment)
    return 1 if status else 0


if __name__ == "__main__":
    sys.exit(report_errors(main))
