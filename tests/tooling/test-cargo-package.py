#!/usr/bin/env python3
"""Build the registry packages outside the checkout and require Cargo's VCS
metadata to produce a stable source identity."""
from support import ROOT

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

from test_network import isolated
from tooling import cargo_version, sha256_file

REPOSITORY = ROOT


def run(*args, **kwargs):
    completed = subprocess.run([str(arg) for arg in args], **kwargs)
    if completed.returncode:
        sys.exit(completed.returncode)
    return completed


def strip_sibling_registry_fields(lock_text: str, sibling_checksums: dict[str, str]) -> str:
    """Verify each unpublished workspace sibling's registry checksum in the
    packaged Cargo.lock, then remove its `source` and `checksum` lines so
    Cargo can build against the extracted sibling `.crate` directories via
    `patch.crates-io` under `--locked`."""
    blocks = lock_text.split("[[package]]\n")
    out = [blocks[0]]
    seen: set[str] = set()
    for block in blocks[1:]:
        name_match = re.search(r'(?m)^name = "([^"]+)"$', block)
        name = name_match.group(1) if name_match else None
        if name in sibling_checksums:
            expected_source = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
            expected_checksum = f'checksum = "{sibling_checksums[name]}"'
            if expected_source not in block or expected_checksum not in block:
                raise SystemExit(
                    f"packaged Cargo.lock entry for {name} does not match its .crate checksum "
                    f"{sibling_checksums[name]}"
                )
            block = re.sub(r'(?m)^source = "registry\+https://github\.com/rust-lang/crates\.io-index"\n', "", block)
            block = re.sub(r'(?m)^checksum = "[0-9a-f]{64}"\n', "", block)
            seen.add(name)
        out.append(block)
    missing = sorted(set(sibling_checksums) - seen)
    if missing:
        raise SystemExit(f"packaged Cargo.lock is missing sibling crates: {', '.join(missing)}")
    return "[[package]]\n".join(out)


def main():
    manifest = REPOSITORY / "Cargo.toml"
    version = cargo_version(manifest)
    metadata = run("cargo", "metadata", "--no-deps", "--format-version", "1",
                   "--manifest-path", manifest, stdout=subprocess.PIPE, text=True)
    directories = json.loads(metadata.stdout)
    target_dir = directories["target_directory"]
    publishable = sorted(
        pkg["name"]
        for pkg in directories["packages"]
        if pkg.get("publish") is None or "crates-io" in pkg.get("publish", [])
    )
    if "syq" not in publishable:
        print("workspace metadata does not include publishable root crate syq", file=sys.stderr)
        return 1
    siblings = [name for name in publishable if name != "syq"]

    # Cargo can leave trailing bytes when replacing a same-version archive with a
    # shorter one. Remove only these generated packages so extraction verifies the
    # newly written archives rather than stale local target state.
    for name in publishable:
        Path(target_dir, "package", f"{name}-{version}.crate").unlink(missing_ok=True)
    # The extracted build below verifies the packages and identity in one build.
    run("cargo", "package", "--locked", "--no-verify", "--manifest-path", manifest)
    archives = {}
    for name in publishable:
        archive = Path(target_dir, "package", f"{name}-{version}.crate")
        if not archive.is_file() or archive.is_symlink():
            print(f"cargo did not create {archive}", file=sys.stderr)
            return 1
        archives[name] = archive

    with tempfile.TemporaryDirectory(prefix="syq-cargo-package.") as work:
        work_path = Path(work)
        revisions = {}
        for name, archive in archives.items():
            run("tar", "-xzf", archive, "-C", work)
            pkg_dir = work_path / f"{name}-{version}"
            vcs_info = json.loads((pkg_dir / ".cargo_vcs_info.json").read_text())
            rev = vcs_info.get("git", {}).get("sha1")
            if not isinstance(rev, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", rev):
                print(f"package {name} has no Git revision in .cargo_vcs_info.json", file=sys.stderr)
                return 1
            revisions[name] = rev
            # crates.io shows each crate's own license text.
            license_file = pkg_dir / "LICENSE"
            if not license_file.is_file() or license_file.read_bytes() != (REPOSITORY / "LICENSE").read_bytes():
                print(f"package {name} does not contain the repository LICENSE", file=sys.stderr)
                return 1
        # An unlocked install must build the internal crates of the same release.
        packaged = tomllib.loads((work_path / f"syq-{version}/Cargo.toml").read_text())
        for table in ("dependencies", "dev-dependencies"):
            for name, spec in packaged.get(table, {}).items():
                if name in siblings and spec.get("version") != f"={version}":
                    print(f"packaged syq {table} pins {name} to {spec.get('version')!r}, "
                          f"not ={version}", file=sys.stderr)
                    return 1
        if set(packaged.get("dependencies", {})) & set(siblings) != set(siblings):
            print("packaged syq does not depend on every workspace crate", file=sys.stderr)
            return 1
        revision = revisions["syq"]
        if len(set(revisions.values())) != 1:
            print(f"workspace packages disagree on Git revision: {revisions}", file=sys.stderr)
            return 1
        expected = f"v{version}+dev.{revision[:12]}"

        source_dir = work_path / f"syq-{version}"
        patch_args = []
        if siblings:
            sibling_checksums = {name: sha256_file(archives[name]) for name in siblings}
            lock_path = source_dir / "Cargo.lock"
            updated_lock = strip_sibling_registry_fields(lock_path.read_text(), sibling_checksums)
            # Keep build verification strictly locked to the packaged dependency graph.
            tomllib.loads(updated_lock)
            lock_path.write_text(updated_lock)
            for name in siblings:
                sibling_dir = (work_path / f"{name}-{version}").as_posix()
                patch_args += ["--config", f'patch.crates-io.{name}.path="{sibling_dir}"']

        # Cargo archives normalize mtimes. A restored build cache can otherwise mistake
        # a different commit's extracted sources/VCS metadata for the previous package.
        # Rebuild syq itself while keeping compiled dependencies across package checks.
        identity_target = Path(target_dir, "package-identity")
        # Resolve the checkout's intermediate directory before entering the temporary
        # package: a workspace-path template would otherwise create a cold cache each time.
        # This build only checks `--build-identity` (and, in CI, manifest
        # canonicalization in test-release-tools.py), not transfer throughput.
        build_env = {**os.environ, "CARGO_TARGET_DIR": str(identity_target),
                     "CARGO_BUILD_BUILD_DIR": str(Path(directories["build_directory"],
                                                       "package-identity")),
                     "CARGO_PROFILE_DEV_OPT_LEVEL": "0"}
        run("cargo", "clean", "--manifest-path", source_dir / "Cargo.toml", "--package", "syq",
            *patch_args, env=build_env)
        run("cargo", "build", "--locked", "--manifest-path", source_dir / "Cargo.toml",
            "--bin", "syq", *patch_args, env=build_env)
    actual = run(*isolated([identity_target / "debug/syq", "--build-identity"]), stdout=subprocess.PIPE,
                 text=True).stdout.rstrip("\n")
    if actual != expected:
        print(f"packaged source identity is {actual}, expected {expected}", file=sys.stderr)
        return 1
    print(f"cargo package source identity is stable at {expected} ({', '.join(publishable)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
