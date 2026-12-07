#!/usr/bin/env python3
"""Exercise scripts/check-perf-budgets.py without building syq or big fixtures."""
from support import ROOT, SCRIPTS

import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tooling import ToolError

spec = importlib.util.spec_from_file_location("check_perf_budgets", SCRIPTS / "check-perf-budgets.py")
perf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(perf)

FAKE_SYQ_BODY = """
import os, pathlib, shutil, sys, time

args = sys.argv[1:]
delay_ms = float(os.environ.get("FAKE_SYQ_DELAY_MS", "0"))
if delay_ms > 0:
    time.sleep(delay_ms / 1000.0)

if args == ["--version"]:
    print("syq 0.0.0-fake")
    raise SystemExit(0)
if args == ["--help"]:
    print("Usage: syq [COMMAND]")
    raise SystemExit(0)
if args and args[0] == "cp":
    if "--srcs-in" in args:
        src = pathlib.Path(args[args.index("--srcs-in") + 1])
        dst = pathlib.Path(args[args.index("--into") + 1])
        dst.mkdir(parents=True, exist_ok=True)
        for root, dirs, files in os.walk(src):
            rel = pathlib.Path(root).relative_to(src)
            for d in dirs:
                (dst / rel / d).mkdir(parents=True, exist_ok=True)
            for name in files:
                sp = pathlib.Path(root) / name
                dp = dst / rel / name
                if dp.exists() and dp.stat().st_size == sp.stat().st_size:
                    continue
                shutil.copy2(sp, dp)
        raise SystemExit(0)
    if "--src" in args:
        src = pathlib.Path(args[args.index("--src") + 1])
        dst = pathlib.Path(args[args.index("--as") + 1])
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        raise SystemExit(0)
print(f"unexpected args: {args}", file=sys.stderr)
raise SystemExit(2)
"""


class PerfBudgetsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="syq-perf-budgets-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def make_fake_syq(self, name="fake-syq", extra_padding=0):
        path = self.root / name
        pad = f"\n# {'x' * extra_padding}\n" if extra_padding else ""
        path.write_text(f"#!{sys.executable}\n{FAKE_SYQ_BODY}{pad}", encoding="utf-8")
        path.chmod(0o755)
        return path

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "check-perf-budgets.py"), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_example_budget_validates_cleanly(self):
        result = self.run_cli("--example-budget")
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(result.stdout)
        self.assertEqual(perf.validate_budget(parsed), parsed)

    def test_percentile_and_safe_ratio(self):
        self.assertEqual(perf.percentile([42.0], 0.90), 42.0)
        self.assertAlmostEqual(perf.percentile([10, 20, 30, 40, 50], 0.90), 46.0)
        self.assertAlmostEqual(perf.percentile([5, 1, 3, 2, 4], 0.50), 3.0)
        self.assertIsNone(perf.safe_ratio(10.0, 0.0))
        self.assertIsNone(perf.safe_ratio(10.0, None))
        self.assertIsNone(perf.safe_ratio(None, 10.0))
        self.assertAlmostEqual(perf.safe_ratio(15.0, 10.0), 1.5)

    def test_parse_strace_summary_variants(self):
        sample = """strace: Process 12345 attached
% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ----------------
 42.10    0.004210          10       421           read
 31.05    0.003105          15       207         4 openat
 12.00    0.001200           6       200           close
 14.85    0.001485          29        50         1 statx
------ ----------- ----------- --------- --------- ----------------
100.00    0.010000          11       878         5 total
"""
        parsed = perf.parse_strace_summary(sample)
        self.assertEqual(parsed["total_calls"], 878)
        self.assertEqual(parsed["total_errors"], 5)
        self.assertEqual(list(parsed["by_syscall"].keys()), ["read", "openat", "close", "statx"])
        self.assertEqual(parsed["by_syscall"]["openat"], {"calls": 207, "errors": 4})
        self.assertEqual(parsed["by_syscall"]["read"], {"calls": 421, "errors": 0})

        no_errors_sample = """% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ----------------
100.00    0.000100          10        10           write
------ ----------- ----------- --------- --------- ----------------
100.00    0.000100                    10           total
"""
        parsed2 = perf.parse_strace_summary(no_errors_sample)
        self.assertEqual(parsed2["total_calls"], 10)
        self.assertEqual(parsed2["total_errors"], 0)

        with self.assertRaisesRegex(ToolError, "separator"):
            perf.parse_strace_summary("not strace output\n")

    def test_time_usage_parsers(self):
        gnu = '{"user_seconds": "0.12", "system_seconds": "0.34", "peak_rss_kib": "4096"}\n'
        self.assertEqual(
            perf.parse_gnu_time_usage(gnu),
            {"user_seconds": 0.12, "system_seconds": 0.34, "ru_maxrss_bytes": 4096 * 1024},
        )
        darwin = """syq: note
        0.55 real         0.11 user         0.22 sys
            10485760  maximum resident set size
"""
        self.assertEqual(
            perf.parse_darwin_time_usage(darwin),
            {"user_seconds": 0.11, "system_seconds": 0.22, "ru_maxrss_bytes": 10485760},
        )
        with self.assertRaisesRegex(ToolError, "maximum resident set size"):
            perf.parse_darwin_time_usage("0.10 real 0.01 user 0.02 sys\n")

    def test_strace_availability_handling(self):
        path, reason = perf.check_strace_availability("off", "Linux")
        self.assertIsNone(path)
        self.assertIn("disabled", reason)

        path, reason = perf.check_strace_availability("auto", "Darwin")
        self.assertIsNone(path)
        self.assertIn("Linux-only", reason)

        with self.assertRaisesRegex(ToolError, "Linux-only"):
            perf.check_strace_availability("on", "Darwin")

        with mock.patch.object(perf.shutil, "which", return_value=None):
            path, reason = perf.check_strace_availability("auto", "Linux")
            self.assertIsNone(path)
            self.assertIn("not found", reason)
            with self.assertRaisesRegex(ToolError, "not found"):
                perf.check_strace_availability("on", "Linux")

    def test_validate_budget_rejects_bad_schemas(self):
        for bad, pattern in (
            ([], "JSON object"),
            ({"bogus": {}}, "unknown budget section"),
            ({"binary_size_bytes": {"max": 0}}, "positive integer"),
            ({"binary_size_bytes": {"max": True}}, "positive integer"),
            ({"binary_size_bytes": {"max_ratio": float("nan")}}, "positive finite"),
            ({"startup": {"nope": {"max_median_ms": 1.0}}}, "unknown budget.startup case"),
            ({"startup": {"startup_version": {"bad_rule": 1.0}}}, "unknown rule"),
            ({"transfers": {"small_tree_cp": {"max_peak_rss_bytes": 1.5}}}, "positive integer"),
            ({"transfers": {"small_tree_cp": {"max_syscalls": -3}}}, "positive integer"),
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ToolError, pattern) as ctx:
                    perf.validate_budget(bad)
                self.assertEqual(ctx.exception.status, 2)

    def test_single_and_baseline_comparison_and_budget_enforcement(self):
        base_bin = self.make_fake_syq("base-syq", extra_padding=0)
        cand_bin = self.make_fake_syq("cand-syq", extra_padding=2048)
        json_out = self.root / "report.json"

        # Single-binary run (markdown stdout + atomic JSON output).
        result = self.run_cli(
            "--bin", str(cand_bin),
            "--rounds", "2",
            "--warmup", "0",
            "--small-files", "6",
            "--small-file-bytes", "128",
            "--medium-bytes", "4096",
            "--strace", "off",
            "--scratch", str(self.root),
            "--json-out", str(json_out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("### syq Performance Budget Report", result.stdout)
        self.assertIn("`startup_version`", result.stdout)
        self.assertIn("`small_tree_noop_rerun`", result.stdout)
        self.assertIn("_Skipped: disabled by --strace=off_", result.stdout)
        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["candidate"]["binary_size_bytes"], cand_bin.stat().st_size)
        self.assertIsNone(report["baseline"])
        self.assertEqual(report["candidate"]["startup"]["startup_version"]["count"], 2)
        for case in perf.TRANSFER_CASES:
            t = report["candidate"]["transfers"][case]
            self.assertEqual(t["wall_ms"]["count"], 2)
            self.assertGreater(t["peak_rss_bytes"]["median"], 0)
            if platform.system() == "Darwin":
                self.assertEqual(t["peak_rss_sources"], ["darwin_ru_maxrss"])
        # No temporary fixture directory left behind.
        self.assertEqual(list(self.root.glob("syq-perf-budgets-*")), [])

        # Paired baseline comparison with passing budget.
        pass_budget = self.root / "pass-budget.json"
        pass_budget.write_text(json.dumps({
            "binary_size_bytes": {"max": cand_bin.stat().st_size, "max_ratio": 10.0},
            "startup": {"startup_version": {"max_median_ms": 60_000.0, "max_syscalls": 999999}},
            "transfers": {"medium_file_cp": {"max_peak_rss_bytes": 4 * 1024 * 1024 * 1024}},
        }), encoding="utf-8")
        cmp_out = self.root / "compare.json"
        result = self.run_cli(
            "--bin", str(cand_bin),
            "--baseline", str(base_bin),
            "--rounds", "1",
            "--warmup", "0",
            "--small-files", "4",
            "--small-file-bytes", "64",
            "--medium-bytes", "1024",
            "--strace", "off",
            "--budget", str(pass_budget),
            "--json-out", str(cmp_out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Budget Check: **PASSED**", result.stdout)
        cmp_report = json.loads(cmp_out.read_text(encoding="utf-8"))
        self.assertGreater(cmp_report["comparison"]["binary_size_bytes"]["ratio"], 1.0)
        self.assertEqual(cmp_report["budget"]["skipped_count"], 1)  # max_syscalls skipped

        # Failing budget exits 1 AFTER emitting full report + JSON.
        fail_budget = self.root / "fail-budget.json"
        fail_budget.write_text(json.dumps({
            "binary_size_bytes": {"max_ratio": 1.01},
        }), encoding="utf-8")
        fail_out = self.root / "fail.json"
        result = self.run_cli(
            "--bin", str(cand_bin),
            "--baseline", str(base_bin),
            "--rounds", "1",
            "--warmup", "0",
            "--small-files", "2",
            "--small-file-bytes", "32",
            "--medium-bytes", "512",
            "--strace", "off",
            "--budget", str(fail_budget),
            "--json-out", str(fail_out),
            "--format", "json",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("binary_size_bytes.max_ratio", result.stderr)
        fail_report = json.loads(result.stdout)
        self.assertFalse(fail_report["budget"]["passed"])
        self.assertEqual(fail_report["budget"]["failed"], 1)
        self.assertTrue(fail_out.is_file())

    def test_verify_tree_counts_catches_stray_temp_and_wrong_bytes(self):
        tree = self.root / "tree"
        tree.mkdir()
        (tree / "a.bin").write_bytes(b"1234")
        perf.verify_tree_counts(tree, 1, 4, "ok")
        with self.assertRaisesRegex(ToolError, "verification failed"):
            perf.verify_tree_counts(tree, 1, 5, "size")
        (tree / ".a.bin.syq-tmp.123").write_bytes(b"x")
        with self.assertRaisesRegex(ToolError, "stray temporary"):
            perf.verify_tree_counts(tree, 2, 5, "tmp")

    def test_invalid_cli_arguments_fail_fast(self):
        result = self.run_cli("--bin", str(self.root / "missing"), "--rounds", "1")
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not exist", result.stderr)

        fake = self.make_fake_syq()
        result = self.run_cli("--bin", str(fake), "--timeout", "nan")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--timeout", result.stderr)

    def test_evaluate_budget_zero_baseline_and_syscalls(self):
        def _fake_side(size, wall, cpu, rss, calls):
            return {
                "binary_size_bytes": size,
                "startup": {
                    case: {"median": wall, "p90": wall * 1.1, "min": wall, "max": wall * 1.2, "count": 1, "samples": [wall]}
                    for case in perf.STARTUP_CASES
                },
                "transfers": {
                    case: {
                        "wall_ms": {"median": wall, "p90": wall * 1.1},
                        "user_cpu_ms": {"median": cpu, "p90": cpu},
                        "system_cpu_ms": {"median": 0.0, "p90": 0.0},
                        "total_cpu_ms": {"median": cpu, "p90": cpu},
                        "peak_rss_bytes": {"median": rss, "p90": rss},
                    }
                    for case in perf.TRANSFER_CASES
                },
                "syscalls": {
                    "status": "ok",
                    "cases": {
                        case: {"total_calls": calls, "total_errors": 0, "by_syscall": {"read": {"calls": calls, "errors": 0}}}
                        for case in perf.STARTUP_CASES + perf.TRANSFER_CASES
                    },
                },
            }

        base = _fake_side(1000, 10.0, 0.0, 10000, 100)
        cand = _fake_side(1000, 11.0, 5.0, 10000, 130)
        comp = perf.build_comparison(cand, base)
        budget = perf.validate_budget({
            "transfers": {
                "small_tree_cp": {
                    "max_cpu_ratio": 1.1,
                    "max_syscalls_ratio": 1.2,
                }
            }
        })
        res = perf.evaluate_budget(budget, cand, base, comp)
        self.assertFalse(res["passed"])
        self.assertEqual([v["rule"] for v in res["violations"]], ["transfers.small_tree_cp.max_syscalls_ratio"])
        self.assertEqual([s["rule"] for s in res["skipped"]], ["transfers.small_tree_cp.max_cpu_ratio"])


if __name__ == "__main__":
    unittest.main()
