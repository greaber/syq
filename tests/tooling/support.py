"""Locate production tooling when a test is run directly."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))


def nextest_config_without_selection():
    """The repository's nextest settings for a package other than syq. Nextest
    rejects a default filter that names a test file the package lacks."""
    lines = (ROOT / ".config/nextest.toml").read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(line for line in lines if not line.startswith("default-filter"))
