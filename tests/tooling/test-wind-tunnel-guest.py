#!/usr/bin/env python3
"""Builds the wind tunnel's guest and runs its unit tests: when storage answers,
and what its files hold."""
import os
import platform
import subprocess
import sys
import tempfile

from support import ROOT, nextest_config_without_selection


def main():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        print("skipped: the wind tunnel runs on x86-64 Linux only")
        return 0
    environment = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target/wind-tunnel/guest"))
    environment.pop("NEXTEST_PROFILE", None)
    with tempfile.NamedTemporaryFile("w", suffix=".toml", encoding="utf-8") as config:
        config.write(nextest_config_without_selection())
        config.flush()
        return subprocess.run(["cargo", "nextest", "run", "--locked",
                               "--config-file", config.name,
                               "--manifest-path", str(ROOT / "tests/wind-tunnel/Cargo.toml")],
                              env=environment, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
