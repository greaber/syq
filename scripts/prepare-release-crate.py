#!/usr/bin/env python3
"""Compile the registry package before any permanent release publication, or
with --verify, repack cheaply and compare against that compiled package.
cargo publish --no-verify uses the same locked inputs after the comparison.

Usage: scripts/prepare-release-crate.py vVERSION OUTPUT_DIR
       scripts/prepare-release-crate.py --verify vVERSION PREPARED_DIR
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile


def output(*args):
    completed = subprocess.run(list(args), stdout=subprocess.PIPE, text=True)
    if completed.returncode:
        sys.exit(completed.returncode)
    return completed.stdout


def main():
    arguments = sys.argv[1:]
    verify = arguments[:1] == ["--verify"]
    if verify:
        arguments = arguments[1:]
    if len(arguments) != 2:
        print(f"usage: {sys.argv[0]} [--verify] vVERSION DIRECTORY", file=sys.stderr)
        return 2
    tag, directory = arguments
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        print(f"invalid release tag: {tag}", file=sys.stderr)
        return 2
    version = tag[1:]
    if output("git", "status", "--porcelain").rstrip("\n"):
        print("source package needs a clean checkout", file=sys.stderr)
        return 1
    metadata = json.loads(output("cargo", "metadata", "--locked", "--no-deps",
                                 "--format-version", "1"))
    packages = [
        package for package in metadata["packages"]
        if package.get("publish") is None or "crates-io" in package.get("publish", [])
    ]
    syq_versions = [package["version"] for package in packages if package["name"] == "syq"]
    if syq_versions != [version]:
        print(f"Cargo metadata reports syq {', '.join(syq_versions) or 'missing'}, not {version}",
              file=sys.stderr)
        return 1
    mismatched = [
        f"{package['name']} {package['version']}"
        for package in packages
        if package["version"] != version
    ]
    if mismatched:
        print(f"Cargo metadata reports mismatched workspace crate versions: {', '.join(mismatched)} (expected {version})",
              file=sys.stderr)
        return 1
    names = sorted(package["name"] for package in packages)
    package_dir = os.path.join(metadata["target_directory"], "package")
    for name in names:
        archive = f"{name}-{version}.crate"
        validated = os.path.join(directory, archive)
        if verify and (not os.path.isfile(validated) or os.path.islink(validated)):
            print(f"missing regular prepared crate: {validated}", file=sys.stderr)
            return 1
        package = os.path.join(package_dir, archive)
        if os.path.lexists(package):
            os.remove(package)
    # Root Cargo.toml sets default-members to every workspace package, so
    # `cargo package --locked` packs and verifies all publishable members in
    # dependency order using locally assembled sibling archives.
    # Cargo treats the temporary registry at <build>/package/tmp-registry
    # as immutable for a given name and version. Two commits can instead
    # produce different sibling archives at the same workspace version.
    # Give the registry a new path for each verification. Keep Cargo's
    # debug tree together so paths to generated files stay relative to
    # this build root. A symlink to debug would leave absolute references
    # to the temporary path in the next run's dependency fingerprints.
    command = ["cargo", "package", "--locked"]
    if verify:
        packaged = subprocess.run([*command, "--no-verify"])
    else:
        build = metadata["build_directory"]
        os.makedirs(build, exist_ok=True)
        # Move only the cache owned by this script. Other Cargo commands
        # can keep using the normal debug directory throughout.
        cached = os.path.join(build, "syq-package-debug")
        with tempfile.TemporaryDirectory(dir=build, prefix="package-check-") as scratch:
            debug = os.path.join(scratch, "debug")
            if os.path.isdir(cached):
                os.rename(cached, debug)
            try:
                packaged = subprocess.run(command, env={**os.environ, "CARGO_BUILD_BUILD_DIR": scratch})
            finally:
                if os.path.isdir(debug):
                    os.rename(debug, cached)
    if packaged.returncode:
        return packaged.returncode
    if verify:
        sys.stdout.flush()
        for name in names:
            archive = f"{name}-{version}.crate"
            validated = os.path.join(directory, archive)
            package = os.path.join(package_dir, archive)
            if subprocess.run(["cmp", validated, package]).returncode:
                print(f"source package {archive} differs from the validated artifact; refusing publication",
                      file=sys.stderr)
                return 1
        print(f"Source package matches validated {tag} bytes ({', '.join(names)}).")
        return 0
    os.makedirs(directory, exist_ok=True)
    for name in names:
        shutil.copy(os.path.join(package_dir, f"{name}-{version}.crate"), directory)
    head = output("git", "rev-parse", "HEAD").rstrip("\n")
    print(f"Validated source crate {tag} at {head} ({', '.join(names)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
