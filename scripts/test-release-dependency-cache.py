#!/usr/bin/env python3
"""Check Nix dependency reuse and build identities without compiling the product."""
import json
import pathlib
import shutil
import subprocess
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def output(tree, package, expression="p: p.outPath"):
    return json.loads(subprocess.check_output([
        "nix", "--extra-experimental-features", "nix-command flakes", "eval",
        "--no-update-lock-file", "--json", "--apply", expression, f"path:{tree}#{package}",
    ]))


def binary(tree):
    return output(tree, "release",
                  "p: [ p.outPath (p.SYQ_NIX_REVISION or null) (p.SYQ_RELEASE_BUILD or null) ]")


with tempfile.TemporaryDirectory(prefix="syq-release-cache-") as tmp:
    tree = pathlib.Path(tmp)
    for name in ("flake.nix", "flake.lock", "Cargo.toml", "Cargo.lock",
                 "build.rs", "rust-toolchain.toml", "src", "crates", "nix"):
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(source, tree / name)
        else:
            shutil.copyfile(source, tree / name)
    deps = output(tree, "release-deps")
    release, revision, official = binary(tree)
    source = tree / "src/main.rs"
    source.write_text(source.read_text() + "\n// Dependency-cache fixture.\n")
    assert output(tree, "release-deps") == deps, "source edit invalidated dependencies"
    source_release, edited_revision, edited_official = binary(tree)
    assert source_release != release, "source edit reused the final binary"

    manifest = tree / "Cargo.toml"
    parsed = tomllib.loads(manifest.read_text())
    pkg_version = parsed["package"]["version"]
    old = pkg_version if isinstance(pkg_version, str) else parsed["workspace"]["package"]["version"]
    if f"v{old}" == (tree / "src/incompatible-release.txt").read_text().strip():
        assert official is None and edited_official is None
        assert revision.startswith("source.") and edited_revision.startswith("source.")
        assert revision != edited_revision, "source edit reused the snapshot identity"
    else:
        assert official == edited_official == "1"
        assert revision is None and edited_revision is None
    manifest_text = manifest.read_text()
    ws_before = f'[workspace.package]\nversion = "{old}"'
    assert manifest_text.count(ws_before) == 1
    manifest_text = manifest_text.replace(ws_before, '[workspace.package]\nversion = "99.0.0"')
    for crate in ("syq-expr", "syq-proto", "syq-rooted", "syq-tune"):
        dep_before = f'{crate} = {{ version = "={old}", path = "crates/{crate}" }}'
        assert manifest_text.count(dep_before) == 1, dep_before
        manifest_text = manifest_text.replace(
            dep_before, f'{crate} = {{ version = "=99.0.0", path = "crates/{crate}" }}'
        )
    manifest.write_text(manifest_text)
    lock_path = tree / "Cargo.lock"
    lock_text = lock_path.read_text()
    for crate in ("syq", "syq-expr", "syq-proto", "syq-rooted", "syq-tune"):
        before = f'name = "{crate}"\nversion = "{old}"'
        assert lock_text.count(before) == 1, before
        lock_text = lock_text.replace(before, f'name = "{crate}"\nversion = "99.0.0"')
    lock_path.write_text(lock_text)
    assert output(tree, "release-deps") == deps, "version bump invalidated dependencies"
    changed_release, changed_revision, changed_official = binary(tree)
    assert changed_release != source_release, "version bump reused the final binary"
    assert changed_revision is None and changed_official == "1"

    manifest.write_text(manifest.read_text().replace('bytes = "1"',
                        'bytes = { version = "1", features = ["serde"] }'))
    assert output(tree, "release-deps") != deps, "dependency feature edit reused dependencies"
    shutil.copyfile(ROOT / "Cargo.toml", manifest)
    shutil.copyfile(ROOT / "Cargo.lock", tree / "Cargo.lock")
    manifest.write_text(manifest.read_text().replace('opt-level = 3', 'opt-level = 2'))
    assert output(tree, "release-deps") != deps, "optimization edit reused dependencies"

    # Only the Linux x86-64 build uses the recorded execution counts.
    # This fixture evaluates derivations without building the synthetic file.
    shutil.copyfile(ROOT / "Cargo.toml", manifest)
    caches = """systems: builtins.mapAttrs (_: p: {
      deps = p.release-deps.outPath;
      wrapper = toString p.release.RUSTC_WRAPPER;
      counts = p.release.SYQ_LIBRARY_PROFILE or null;
      training = p.release-deps.trainer.outPath or null;
    }) systems"""
    before = output(tree, "packages", caches)
    (tree / "nix/linux-x86_64.txt.zst").write_bytes(b"changed profile")
    after = output(tree, "packages", caches)
    changed = {system for system in before if before[system]["deps"] != after[system]["deps"]}
    assert changed == {"x86_64-linux"}, changed
    for system, inputs in before.items():
        assert inputs["wrapper"] == after[system]["wrapper"], system
        for state in (inputs, after[system]):
            expected = state["deps"] + "/libraries.profdata" if system == "x86_64-linux" else None
            assert state["counts"] == expected, system
        assert inputs["training"] == after[system]["training"], system
        assert bool(inputs["training"]) == (system == "x86_64-linux"), system
    print("Release cache preserves source/version reuse and invalidates dependency/profile changes.")
