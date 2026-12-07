#!/usr/bin/env python3
"""Check Nix dependency reuse and invalidation without compiling the product."""
import pathlib
import shutil
import subprocess
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def output(tree, package):
    return subprocess.check_output([
        "nix", "--extra-experimental-features", "nix-command flakes", "eval",
        "--no-update-lock-file", "--raw", f"path:{tree}#{package}.outPath",
    ], text=True).strip()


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
    release = output(tree, "release")
    source = tree / "src/main.rs"
    source.write_text(source.read_text() + "\n// Dependency-cache fixture.\n")
    assert output(tree, "release-deps") == deps, "source edit invalidated dependencies"
    source_release = output(tree, "release")
    assert source_release != release, "source edit reused the final binary"

    manifest = tree / "Cargo.toml"
    parsed = tomllib.loads(manifest.read_text())
    pkg_version = parsed["package"]["version"]
    old = pkg_version if isinstance(pkg_version, str) else parsed["workspace"]["package"]["version"]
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
    changed_release = output(tree, "release")
    assert changed_release != source_release, "version bump reused the final binary"

    manifest.write_text(manifest.read_text().replace('bytes = "1"',
                        'bytes = { version = "1", features = ["serde"] }'))
    assert output(tree, "release-deps") != deps, "dependency feature edit reused dependencies"
    shutil.copyfile(ROOT / "Cargo.toml", manifest)
    shutil.copyfile(ROOT / "Cargo.lock", tree / "Cargo.lock")
    manifest.write_text(manifest.read_text().replace('opt-level = 3', 'opt-level = 2'))
    assert output(tree, "release-deps") != deps, "optimization edit reused dependencies"
    print("Release cache preserves source/version reuse and invalidates dependency/profile changes.")
