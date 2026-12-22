#!/usr/bin/env python3
"""The cheap checks use synthetic timings and traces, never a timed CI copy."""
from support import SCRIPTS

from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import tuner_cases
import tuner_copy
import tuner_report
from tooling import ToolError

spec = importlib.util.spec_from_file_location("evaluate", SCRIPTS / "evaluate-tuner.py")
evaluate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluate)


def sample(t, workers=4):
    return dict(first_us=10, p25_us=20, p75_us=40, last_us=50, elapsed_us=t,
                bytes=4096, peak_open=workers, connections=workers, learned=None,
                active_worker_us=t * workers, open_worker_us=t * workers,
                peak_read_queue=0, peak_write_queue=0, peak_unacknowledged=4,
                recovery=[], path=[[0, workers]])


def write(root, data):
    root.mkdir()
    plan = dict(cases={case: [dict(files=4, sizes=[1024])] for case in data},
                seeds=[1, 2, 3], workers=[4], limit=8)
    meta = dict(schema=1, mode="simulate", plan=plan, sources={"candidate": "source"},
                evaluator="test", environment={})
    (root / "manifest.json").write_text(json.dumps(meta))
    with (root / "runs.ndjson").open("x") as stream:
        for case, times in data.items():
            for seed in reversed(plan["seeds"]):
                for n in (4, 0):
                    r = dict(variant="candidate", case=case, seed=seed, copy=1,
                             workers=n, policy=1, metrics=sample(100 if n else times[seed-1]))
                    print(json.dumps(r), file=stream)
    (root / "complete").touch()


class ComparisonTests(unittest.TestCase):
    def test_select_a_reproducible_count_and_score_on_unseen_rounds(self):
        rows = {0: [sample(100)] * 4, 8: [sample(100)] * 4,
                4: [sample(104)] * 4, 16: [sample(n) for n in [55, 190, 55, 190]]}
        result = tuner_report.compare(rows, [1, 2, 3, 4], 4)
        self.assertEqual((result["best"], result["within_5"]), (8, 4))
        self.assertEqual(result["ratio"]["median"], 1)
        self.assertEqual(result["cross_fit"]["choices"], [8, 16])
        self.assertEqual(result["cross_fit"]["ratios"], [1, 100 / 190, 1, 100 / 190])

    def test_show_a_gain_and_a_single_regression_hidden_by_medians(self):
        with tempfile.TemporaryDirectory() as temp:
            old, new = Path(temp) / "old", Path(temp) / "new"
            write(old, {"gain": [200] * 3, "stall": [100] * 3})
            write(new, {"gain": [100] * 3, "stall": [100, 220, 100]})
            result = tuner_report.report(new, old, display=False)
            gain, stall = result["results"]
            self.assertEqual(gain["change"]["median"], .5)
            self.assertEqual(stall["change"]["median"], 1)
            self.assertEqual(result["change"]["paired_worst"][0], (2.2, "stall", 1, 2))
            self.assertEqual(result["change"]["paired_above_1_1"], 1)
            self.assertEqual(stall["controls"][4]["high"], 1)

    def test_short_tail_is_missing_recovery_evidence(self):
        a = sample(300) | {"recovery": [dict(at_us=200, first_us=1, next_256_us=None)]}
        b = sample(400) | {"recovery": [dict(at_us=200, first_us=0, next_256_us=80)]}
        recovery = tuner_report.profile([a, b], 1024)["recovery"][0]
        self.assertEqual(recovery["first_us"]["observed"], 2)
        self.assertEqual(recovery["next_256_us"]["observed"], 1)
        self.assertEqual(recovery["next_256_us"]["delay"]["median"], 80)

    def test_reject_incomplete_inconsistent_and_mismatched_results(self):
        with tempfile.TemporaryDirectory() as temp:
            new, old = Path(temp) / "new", Path(temp) / "old"
            write(new, {"pause": [100] * 3})
            write(old, {"plateau": [100] * 3})
            with self.assertRaisesRegex(ToolError, "different inputs"):
                tuner_report.report(new, old)
            path = new / "runs.ndjson"
            lines = path.read_text().splitlines()
            for altered, reason in [
                (lines[:-1], "missing measurement"),
                (lines + [lines[0]], "duplicate"),
                ([lines[0].replace('"bytes": 4096', '"bytes": 0')] + lines[1:], "fixtures"),
                ([lines[0].replace('"first_us": 10', '"first_us": 45')] + lines[1:], "timings"),
            ]:
                path.write_text("\n".join(altered))
                with self.assertRaisesRegex(ToolError, reason):
                    tuner_report.report(new)
            (new / "complete").unlink()
            with self.assertRaisesRegex(ToolError, "incomplete"):
                tuner_report.report(new)

    def test_replay_preserves_random_shape_and_seed(self):
        args = SimpleNamespace(mode="simulate", suite="random", samples=20, seed=7,
                               rounds=3, case=None, limit=17, workers=None)
        all_cases = evaluate.plan(args)
        args.case = ["random-14"]
        replay = evaluate.plan(args)
        self.assertEqual(replay["cases"]["random-14"], all_cases["cases"]["random-14"])
        self.assertEqual([r["seed"] for r in evaluate.trials(replay)], [7, 8, 9])
        self.assertEqual(replay["workers"], [1, 4, 8, 16, 17])
        args.workers = [17, 18]
        with self.assertRaisesRegex(ToolError, "within the limit"):
            evaluate.plan(args)
        self.assertFalse(set(tuner_cases.suite("matrix", 1, 0)) &
                         set(tuner_cases.suite("holdout", 1, 0)))


class CopyTests(unittest.TestCase):
    def test_require_the_final_progress_of_both_processes_and_all_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            endpoints = [{"kind": "local"}] * 2
            processes = [dict(local=local, cumulative_cpu=dict(user_ns=cpu, system_ns=15),
                              sample_age_ms=1) for local, cpu in [(True, 20), (False, 50)]]
            rows = [
                dict(type="run", endpoints=endpoints, syq_version="v"),
                dict(type="progress", files_done=0),
                dict(type="progress", files_done=4, activity=dict(
                    workers=dict(observed=3), processes=processes)),
                dict(type="result", status="success", files_transferred=4,
                     bytes_transferred=100, errors=0, timings={}),
            ]

            def measure():
                (root / "records").write_text("\n".join(map(json.dumps, rows)))
                snapshots = {"receiver": {}, "coordinator": {}}
                self.assertEqual(tuner_copy.measurements(root, 4, 100, snapshots), ("v", {}, 3))
                return snapshots

            self.assertEqual(measure()["receiver"]["user_ns"], 50)
            rows[-1]["files_transferred"] -= 1
            with self.assertRaisesRegex(ToolError, "incomplete copy"):
                measure()
            rows[-1]["files_transferred"] += 1
            processes.pop()
            with self.assertRaisesRegex(ToolError, "two syq processes"):
                measure()

    def test_reverse_a_whole_paired_block_and_isolate_history(self):
        args = SimpleNamespace(scratch=None, seed=7, limit=4, timeout=1, cold=False)
        config = dict(seeds=[7, 8], workers=[4], limit=4, cases={"repeat": [{}, {}]})
        with mock.patch.object(tuner_copy, "copy", return_value={}) as run, redirect_stdout(io.StringIO()):
            evaluate.copies(args, config, {"candidate": "one", "baseline": "two"}, io.StringIO())
            calls = [c.args for c in run.call_args_list]
        self.assertEqual(len(calls), 16)
        blocks = [(c[0], c[3]) for c in calls[::2]]
        self.assertEqual(blocks[:4], blocks[4:][::-1])
        self.assertEqual(len({c[7] for c in calls}), 8)
        for first, second in zip(calls[::2], calls[1::2]):
            self.assertEqual(first[7], second[7])
            self.assertFalse(first[7].parent.exists())

    def test_interleaved_trace_orders_publications_by_completion(self):
        lines = [
            '1 123.000010 renameat(4, "a", 4, "f000000" <unfinished ...>\n',
            '2 123.000020 renameat(5, "b", 5, "f000001") = 0 (DELAYED) <0.000005>\n',
            '1 123.000030 <... renameat resumed>) = 0 (DELAYED) <0.000020>\n',
            '1 123.000040 exit_group(0) = ?\n',
        ]
        spec = dict(files=2, write_us=1)
        self.assertEqual(tuner_copy.publications(lines, spec, 123000000), [25, 30])
        for bad in (lines[:2], lines[1:], [lines[1]] * 2, lines + [
                '3 123.000050 pread64(3, ""..., 512, 0) = 512 (DELAYED) <0.000009>\n']):
            with self.assertRaises(ToolError):
                tuner_copy.publications(bad, spec, 123000000)

    def test_fixture_includes_metadata_contents_and_exact_set_of_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            expected, initial, total = tuner_copy.fixture(root, dict(files=4, sizes=[10, 20]), 7)
            self.assertEqual(total, 60)
            self.assertNotEqual(initial, expected)
            src = root / "src"
            self.assertEqual(tuner_copy.manifest(src), expected)
            (src / "extra").write_bytes(b"")
            self.assertNotEqual(tuner_copy.manifest(src), expected)
            (src / "link").symlink_to("f000000")
            with self.assertRaisesRegex(ToolError, "unexpected entry"):
                tuner_copy.manifest(src)


if __name__ == "__main__":
    unittest.main()
