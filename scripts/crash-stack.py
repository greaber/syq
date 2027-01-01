#!/usr/bin/env python3
"""Show the functions and lines in the call stack of a crash report.

A report's stack holds only positions, because released executables have no
symbols. SYQ has to be the same build with its symbols. Lines need an executable
with line numbers, and the addr2line of a system that can read it."""
import argparse
from bisect import bisect_right
import re
import shutil
import subprocess
import sys

from tooling import ToolError, output, report_errors

DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
START = "syq_crash_stack"


def distances(stack):
    """Return how far each address lies from START, as `src/unexpected.rs` tells it."""
    if not stack:
        raise ToolError("the call stack is empty")
    found, position, value, shift = [], 0, 0, 0
    for letter in stack:
        digit = DIGITS.find(letter)
        if digit < 0:
            raise ToolError(f"not a call stack: {stack!r}")
        value |= (digit & 31) << shift
        shift += 5
        if digit < 32:
            position += -(value >> 1) if value & 1 else value >> 1
            found.append(position)
            value = shift = 0
    if shift:
        raise ToolError("the call stack is cut off")
    return found


def functions(listing):
    """Return the sorted (address, name) of the functions that `nm` lists."""
    found = []
    for line in listing.splitlines():
        address, _, rest = line.partition(" ")
        kind, _, name = rest.partition(" ")
        if kind in ("t", "T", "w", "W"):
            found.append((int(address, 16), name))
    return sorted(found)


def places(stack, listing):
    """Return the (address, function) of each call."""
    known = functions(listing)
    # macOS puts an underscore before every name.
    start = [address for address, name in known if name.lstrip("_") == START]
    if len(start) != 1:
        raise ToolError(f"the executable has no symbols of a syq with {START}")
    addresses = [address for address, _ in known]
    found = []
    for distance in distances(stack):
        # An address is where the call returns to, which can be after the function.
        address = start[0] + distance - 1
        at = bisect_right(addresses, address)
        found.append((address, known[at - 1][1] if at else "?"))
    return found


def lines(syq, addresses):
    """Return the functions at each address with their lines, innermost first. What
    was inlined has no symbol of its own."""
    told = subprocess.run(["addr2line", "--addresses", "--demangle", "--functions", "--inlines", "-e", syq,
                           *map(hex, addresses)], capture_output=True, text=True).stdout
    return inlined(told, len(addresses))


def inlined(told, count):
    """Read what addr2line says: an address, and then pairs of a function and a line."""
    found = []
    for line in told.splitlines():
        if re.fullmatch("0x[0-9a-f]{8,16}", line):
            found.append([])
        elif found:
            found[-1].append(line)
    if len(found) != count:
        return [[]] * count
    return [[f"{name}  {line}" for name, line in zip(pairs[::2], pairs[1::2]) if not line.startswith("??")]
            for pairs in found]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("syq", help="an executable of the same build, with its symbols")
    parser.add_argument("stack", help="the call stack of the report, after --, as it can start with a dash")
    args = parser.parse_args()
    listing = output("nm", "--demangle", "--defined-only", args.syq)
    calls = places(args.stack, listing)
    found = lines(args.syq, [address for address, _ in calls]) if shutil.which("addr2line") else [[]] * len(calls)
    for (_, name), told in zip(calls, found):
        print("\n    ".join(told or [name]))


if __name__ == "__main__":
    sys.exit(report_errors(main))
