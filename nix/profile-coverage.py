"""Estimate how much training still names functions in the release libraries."""
from pathlib import Path
import sys


def coverage(profile, symbols):
    weights = {}
    for record in profile.removeprefix(":ir\n").strip().split("\n\n"):
        name, _, count, *rest = record.splitlines()
        # LLVM prefixes local names with their module. Ignore value samples
        # after the counters and weight busy functions by their branch counts.
        name = name.rsplit(";", 1)[-1]
        weights[name] = weights.get(name, 0) + sum(map(int, rest[:int(count)]))
    total = sum(weights.values())
    for symbol in symbols:
        weights.pop(symbol.strip(), None)
    return (total - sum(weights.values())) / total


if __name__ == "__main__":
    fraction = coverage(Path(sys.argv[1]).read_text(), sys.stdin)
    # This is a proxy. Inlining can remove symbols, and a matching name
    # doesn't guarantee that the function's control flow is unchanged.
    print(f"Release libraries contain symbols for {fraction:.1%} of the recorded counts.")
    if fraction < 0.5:
        print("warning: most counts no longer match. See scripts/train-release-profile.py.",
              file=sys.stderr)
