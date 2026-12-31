#!/usr/bin/env python3
"""Prepare the Linux x86-64 library counts used by flake.nix.

Refresh after a compiler or dependency change if the measured benefit fades.
In a disposable x86-64 Linux tree, remove -Cprofile-use from the wrapper,
append -Cprofile-generate=. to the Linux RUSTFLAGS and build .#release.
Set LLVM_PROFILE_FILE to an absolute, empty directory plus /%p-%m.profraw
for each process. Use only synthetic copies with isolated local fixtures.

The current input covers HTTPS uploads and downloads of 1,024 and 2,048
4 KiB objects, local single files and trees (1,024 and 4,096 files, new
and unchanged), and both directions over TCP and pipes (2,048 small files
and 24 files of 2 MiB). Verify copies before merging counts. Scheduling
affects counts, so the build uses a fixed input instead of training again.

With llvm-profdata from the pinned Rust llvm-tools-preview component, run
    llvm-profdata merge --num-threads=1 -o copies.profdata *.profraw
    llvm-profdata merge --text copies.profdata > counts.txt
    python3 scripts/prepare-release-profile.py < counts.txt > libraries.txt
    zstd -q -19 -T1 -c < libraries.txt > linux-x86_64.txt.zst

Inspect the text and compare release builds before replacing the file in nix/.
"""
import re
import sys


def libraries(text):
    header = "# IR level Instrumentation Flag\n:ir\n"
    if not text.startswith(header):
        raise ValueError("expected an LLVM IR instrumentation profile")
    kept = []
    for block in text[len(header):].strip().split("\n\n"):
        # Retain function names, hashes, counters and indirect call targets.
        rows = [line for line in block.splitlines() if not line.startswith("#")]
        if len(rows) < 3 or not re.fullmatch(r"[-a-zA-Z0-9_$.;]+", rows[0]):
            raise ValueError("unexpected function record")
        count = int(rows[2])
        hits = rows[3:3 + count]
        if len(hits) != count or not all(n.isdecimal() for n in [rows[1], *hits]):
            raise ValueError("invalid counters")
        # A new workspace version can change the names of syq functions.
        # Keep cold blocks with many branches so LLVM can optimize for size.
        if "syq" in block or (count < 16 and not any(map(int, hits))):
            continue
        if not all(re.fullmatch(r"[-a-zA-Z0-9_$.*; :]+", s) for s in rows[3 + count:]):
            raise ValueError("unexpected indirect call data")
        kept.append("\n".join(rows))
    if not kept:
        raise ValueError("no library counters")
    return ":ir\n" + "\n\n".join(sorted(kept)) + "\n\n"


if __name__ == "__main__":
    sys.stdout.write(libraries(sys.stdin.read()))
