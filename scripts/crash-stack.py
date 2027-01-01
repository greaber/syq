#!/usr/bin/env python3
"""Name the functions in the call stack of a crash report.

A report's stack holds only positions, because released executables have no
symbols. SYQ has to be the same build with its symbols."""
import argparse
from bisect import bisect_right
import sys

from tooling import ToolError, output, report_errors

DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
START = "syq_crash_stack"


def distances(stack):
    """Return how far each address lies from START, as `src/unexpected.rs` tells it."""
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


def names(stack, listing):
    known = functions(listing)
    # macOS puts an underscore before every name.
    start = [address for address, name in known if name.lstrip("_") == START]
    if len(start) != 1:
        raise ToolError(f"the executable has no symbols of a syq with {START}")
    addresses = [address for address, _ in known]
    found = []
    for distance in distances(stack):
        # An address is where the call returns to, which can be after the function.
        at = bisect_right(addresses, start[0] + distance - 1)
        found.append(known[at - 1][1] if at else "?")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("syq", help="an executable of the same build, with its symbols")
    parser.add_argument("stack", help="the call stack of the report")
    args = parser.parse_args()
    listing = output("nm", "--demangle", "--defined-only", args.syq)
    for name in names(args.stack, listing):
        print(name)


if __name__ == "__main__":
    sys.exit(report_errors(main))
