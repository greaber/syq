#!/usr/bin/env python3
"""Prepare the Linux x86-64 library counts used by flake.nix.

Use scripts/train-release-profile.py to refresh after a compiler, dependency
or build flag change. All three can change the names LLVM looks up.

The current input covers HTTPS uploads and downloads of 1,024 and 2,048
4 KiB objects, local single files and trees (1,024 and 4,096 files, new
and unchanged), and both directions over TCP and pipes (2,048 small files
and 24 files of 2 MiB). The refresh script uses the project's local HTTP
server for storage. Compare on HTTPS too before adopting a new profile.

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
        # Retain function names, hashes, counters and LLVM value samples.
        rows = [line for line in block.splitlines() if not line.startswith("#")]
        if len(rows) < 3 or not re.fullmatch(r"[-a-zA-Z0-9_$.;]+", rows[0]):
            raise ValueError("unexpected function record")
        if not re.fullmatch(r"[1-9][0-9]*", rows[2]):
            raise ValueError("invalid counter count")
        count = int(rows[2])
        hits = rows[3:3 + count]
        if len(hits) != count or not all(n.isascii() and n.isdecimal() for n in [rows[1], *hits]):
            raise ValueError("invalid counters")
        # A new workspace version can change the names of syq functions.
        # Keep cold blocks with many branches so LLVM can optimize for size.
        if rows[0] == "main" or "syq" in rows[0] or (count < 16 and not any(map(int, hits))):
            continue
        # A library can call back into the workspace. In that case drop its
        # value samples but keep the library's own branch counts.
        if "syq" in block:
            rows = rows[:3 + count]
        if not all(re.fullmatch(r"[-a-zA-Z0-9_$.*; :]+", s) for s in rows[3 + count:]):
            raise ValueError("unexpected value profile data")
        kept.append("\n".join(rows))
    if not kept:
        raise ValueError("no library counters")
    return ":ir\n" + "\n\n".join(sorted(kept)) + "\n\n"


if __name__ == "__main__":
    sys.stdout.write(libraries(sys.stdin.read()))
