#!/usr/bin/env python3
"""The call stack of a crash report leads back to the names of its functions."""
from support import SCRIPTS

import importlib.util
import unittest

spec = importlib.util.spec_from_file_location("crash_stack", SCRIPTS / "crash-stack.py")
crash_stack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(crash_stack)

LISTING = """\
0000000000001000 T main
0000000000002000 t syq::copy
0000000000003000 T syq_crash_stack
0000000000003800 r a::table
0000000000004000 W core::panicking::panic_fmt
"""


class CrashStackTests(unittest.TestCase):
    def test_distances(self):
        # 16 on, 4096 on, 8192 back: the lowest bit is the sign, and the lowest
        # five bits come first.
        self.assertEqual(crash_stack.distances("gBggIhgQ"), [16, 4112, -4080])

    def test_places(self):
        # The second address is where a call at the very end of its function returns to.
        for prefix in ("", "_"):
            listing = LISTING.replace("syq_crash_stack", prefix + "syq_crash_stack")
            self.assertEqual(crash_stack.places("gBggIhgQ", listing),
                             [(0x300f, prefix + "syq_crash_stack"), (0x400f, "core::panicking::panic_fmt"),
                              (0x200f, "syq::copy")])
        self.assertEqual(crash_stack.places("ggI", LISTING), [(0x3fff, "syq_crash_stack")])

    def test_a_stack_can_start_like_an_option(self):
        self.assertEqual(crash_stack.distances("-B"), [31])

    def test_what_is_no_stack_and_no_syq(self):
        for stack in ("a b", "gBg"):
            with self.subTest(stack=stack), self.assertRaises(crash_stack.ToolError):
                crash_stack.distances(stack)
        with self.assertRaises(crash_stack.ToolError):
            crash_stack.places("gB", LISTING.replace("syq_crash_stack", "other"))


if __name__ == "__main__":
    unittest.main()
