#!/usr/bin/env python3
"""Check the profile format without requiring Nix or a target toolchain."""
from support import ROOT, SCRIPTS
import runpy
import unittest

libraries = runpy.run_path(SCRIPTS / "prepare-release-profile.py")["libraries"]
coverage = runpy.run_path(ROOT / "nix/profile-coverage.py")["coverage"]
HEADER = "# IR level Instrumentation Flag\n:ir\n"


class LibraryProfile(unittest.TestCase):
    def test_workspace_calls_keep_library_counts_but_no_workspace_names(self):
        helper = "worker\n# Func Hash:\n5\n2\n1\n3"
        callback = "\n# Num Value Kinds:\n1\n0\n1\n1\nsyq_callback:3"
        result = libraries(HEADER + helper + callback + "\n\nmain\n7\n1\n1\n\nsyq_task\n8\n1\n1")
        self.assertEqual(result, ":ir\nworker\n5\n2\n1\n3\n\n")

    def test_keep_large_cold_functions_and_value_samples(self):
        large = "large\n1\n16\n" + "\n".join(["0"] * 16)
        busy = "busy\n2\n1\n4\n1\n0\n1\n1\nworker:4"
        records = [large, "small\n3\n1\n0", busy]
        self.assertEqual(libraries(HEADER + "\n\n".join(records)),
                         f":ir\n{busy}\n\n{large}\n\n")

    def test_bad_or_empty_profiles_are_rejected(self):
        for data in ("worker\n1\n1\n1", HEADER + "main\n0\n1\n8",
                     HEADER + "worker\n0\n0", HEADER + "worker\n1\n2\n9",
                     HEADER + "worker\n1\n1\n-1", HEADER + "/tmp/file\n1\n1\n1",
                     HEADER + "worker\n1\n1\n1\n/tmp/file:5"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                libraries(data)

    def test_coverage_counts_local_names_once_and_ignores_value_samples(self):
        profile = ":ir\na;worker\n1\n2\n3\n4\n\nb;worker\n2\n1\n1\n\nother\n3\n1\n2\n1\n0\n1\n1\nworker:2\n\n"
        self.assertEqual(coverage(profile, ["worker\n", "worker\n"]), 0.8)
        self.assertEqual(coverage(profile, ["renamed\n"]), 0)
        self.assertEqual(coverage(profile, ["worker\n", "other\n"]), 1)


if __name__ == "__main__":
    unittest.main()
