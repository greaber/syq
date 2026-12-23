#!/usr/bin/env python3
"""The cheap checks use synthetic timings and traces, never a timed CI copy."""
from support import SCRIPTS

from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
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
                active_worker_us=t * workers, open_worker_us=t * workers, busy_worker_us=t,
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
            self.assertEqual(result["slowdowns"], [
                dict(case="stall", copy=1, seed=2, change=2.2, fixed={4: 1.0})])
            # A single slow fixed run must stay visible even when the
            # fixed median is unchanged and the automatic run also slowed.
            file = new / "runs.ndjson"
            samples = [json.loads(line) for line in file.read_text().splitlines()]
            for r in samples:
                if r["case"] == "stall" and r["workers"] == 4 and r["seed"] == 2:
                    r["metrics"]["elapsed_us"] = 101
            file.write_text("\n".join(map(json.dumps, samples)))
            result = tuner_report.report(new, old, display=False)
            self.assertEqual(result["control_shifts"], [("stall", 1, 4, 2, 1.01)])
            self.assertEqual(result["slowdowns"][0]["fixed"], {4: 1.01})

    def test_short_tail_is_missing_recovery_evidence(self):
        a = sample(300) | {"recovery": [dict(at_us=200, first_us=1, next_256_us=None, next_2048_us=None)]}
        b = sample(400) | {"recovery": [dict(at_us=200, first_us=0, next_256_us=80, next_2048_us=None)]}
        recovery = tuner_report.profile([a, b], 1024)["recovery"][0]
        self.assertEqual(recovery["first_us"]["observed"], 2)
        self.assertEqual(recovery["next_256_us"]["observed"], 1)
        self.assertEqual(recovery["next_256_us"]["delay"]["median"], 80)
        change = tuner_report.recovery_change([a, b], [b, b])[0]
        self.assertEqual(change["first_us"]["paired"], 2)
        self.assertEqual(change["first_us"]["delta"]["high"], 1)
        self.assertEqual(change["next_256_us"]["paired"], 1)
        self.assertEqual(change["next_256_us"]["delta"]["median"], 0)
        self.assertEqual(change["next_2048_us"], dict(paired=0, delta=None))

    def test_require_interleaving_for_real_copies(self):
        with mock.patch.object(tuner_report, "read", return_value=(
                dict(mode="copy", sources={"candidate": "binary"}), {})):
            with self.assertRaisesRegex(ToolError, "copy --baseline"):
                tuner_report.report(Path("new"), Path("old"))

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
        args.seed = 19
        args.rounds = 1
        self.assertEqual(evaluate.plan(args)["cases"], replay["cases"])
        self.assertEqual(evaluate.plan(args)["seeds"], [19])
        args.case = ["random--12"]
        with self.assertRaisesRegex(ToolError, "random-42"):
            evaluate.plan(args)
        args.case = ["random-14"]
        args.workers = [17, 18]
        with self.assertRaisesRegex(ToolError, "within the limit"):
            evaluate.plan(args)
        args.workers = [0, 4]
        with self.assertRaisesRegex(ToolError, "within the limit"):
            evaluate.plan(args)
        args.workers = [0]
        self.assertEqual(evaluate.plan(args)["workers"], [])
        self.assertFalse(set(tuner_cases.suite("matrix", 1, 0)) &
                         set(tuner_cases.suite("holdout", 1, 0)))

    def test_automatic_only_reports_and_baseline_comparisons_need_no_fixed_arms(self):
        with tempfile.TemporaryDirectory() as temp:
            old, new = Path(temp) / "old", Path(temp) / "new"
            for root, times in ((old, [200, 200, 200]), (new, [100, 260, 100])):
                root.mkdir()
                plan = dict(cases={"one": [dict(files=4, sizes=[1024])]},
                            seeds=[1, 2, 3], workers=[], limit=8)
                meta = dict(schema=1, mode="simulate", plan=plan, sources={"candidate": "source"},
                            evaluator="test", environment={})
                (root / "manifest.json").write_text(json.dumps(meta))
                with (root / "runs.ndjson").open("x") as stream:
                    for seed, elapsed in zip(plan["seeds"], times):
                        row = dict(variant="candidate", case="one", seed=seed, copy=1,
                                   workers=0, policy=1, metrics=sample(elapsed))
                        print(json.dumps(row), file=stream)
                (root / "complete").touch()
            with redirect_stdout(io.StringIO()) as out:
                solo = tuner_report.report(new, display=True)
                paired = tuner_report.report(new, old, display=True)
            self.assertNotIn("fixed", solo)
            self.assertNotIn("best", solo["results"][0])
            self.assertEqual(paired["change"]["median"], 0.5)
            self.assertEqual(paired["slowdowns"], [dict(case="one", copy=1, seed=2, change=1.3, fixed={})])
            self.assertIn("one/1", out.getvalue())
            self.assertIn("Largest elapsed slowdowns\n", out.getvalue())

            empty = Path(temp) / "empty"
            empty.mkdir()
            plan = dict(cases={}, seeds=[1], workers=[], limit=8)
            meta = dict(schema=1, mode="simulate", plan=plan, sources={"candidate": "source"},
                        evaluator="test", environment={})
            (empty / "manifest.json").write_text(json.dumps(meta))
            (empty / "runs.ndjson").write_text("")
            (empty / "complete").touch()
            with self.assertRaisesRegex(ToolError, "no measurements"):
                tuner_report.report(empty, display=False)

    def test_simulate_builds_release_binary_once_and_runs_chunks_directly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = dict(seeds=[1, 2], workers=[], limit=8,
                          cases={"one": [dict(files=4, sizes=[1024])]})
            artifact = json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "syq_tune", "kind": ["lib"]},
                "profile": {"test": True},
                "executable": "/fake/release/syq_tune-1234",
            })
            built = []
            ran = []

            def fake_run(*command, cwd, env=None, capture=False, timeout=None):
                if command[0] == "cargo":
                    built.append((command, capture, env))
                    return 0, artifact + "\n"
                ran.append((command, env["SYQ_TUNER_PLAN"], timeout))
                plan_path = Path(env["SYQ_TUNER_PLAN"])
                rows = [json.loads(line) for line in plan_path.read_text().splitlines()]
                with plan_path.with_suffix(".results").open("w") as out:
                    for row in rows:
                        print(json.dumps({"case": row["case"], "seed": row["seed"], "copy": 1,
                                          "workers": 0, "policy": 1, "metrics": sample(100)}), file=out)
                return 0, None

            log = io.StringIO()
            clean_env = {k: v for k, v in os.environ.items() if k != "CARGO_PROFILE_RELEASE_LTO"}
            with (mock.patch.dict(os.environ, clean_env, clear=True),
                  mock.patch.object(evaluate.ForwardSignals, "run", side_effect=fake_run),
                  redirect_stdout(io.StringIO())):
                evaluate.simulate(root, config, log)
            self.assertEqual(len(built), 1)
            self.assertIn("--release", built[0][0])
            self.assertTrue(built[0][1])
            self.assertEqual(built[0][2]["CARGO_PROFILE_RELEASE_LTO"], "off")
            self.assertEqual(len(ran), 1)
            self.assertEqual(ran[0][0][0], "/fake/release/syq_tune-1234")
            self.assertEqual(ran[0][2], evaluate.CHUNK_TIMEOUT_S)
            self.assertEqual(len(log.getvalue().splitlines()), 2)

            def hang(*command, cwd, env=None, capture=False, timeout=None):
                if command[0] == "cargo":
                    return 0, artifact + "\n"
                raise evaluate.subprocess.TimeoutExpired(command, timeout)

            with (tempfile.TemporaryDirectory() as hang_dir,
                  mock.patch.object(evaluate.ForwardSignals, "run", side_effect=hang),
                  redirect_stdout(io.StringIO())):
                with self.assertRaisesRegex(ToolError, "timed out"):
                    evaluate.simulate(Path(hang_dir), config, io.StringIO())

    def test_checkout_revision_uses_cargo_vcs_info_outside_git(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".cargo_vcs_info.json").write_text(
                json.dumps({"git": {"sha1": "a" * 40}, "path_in_vcs": ""}), encoding="utf-8")
            self.assertEqual(evaluate.checkout_revision(root), ("a" * 40, False))

    def test_limit_work_per_chunk_without_splitting_a_copy_sequence(self):
        config = dict(seeds=list(range(70)), workers=[1, 4, 16, 32, 64, 128, 256], limit=256,
                      cases={"repeat": [dict(files=16384)] * 3, "tiny": [dict(files=4)]})
        chunks = list(evaluate.chunks(config))
        self.assertEqual([r for part in chunks for r in part], list(evaluate.trials(config)))
        for part in chunks:
            self.assertLessEqual(len(part), 64)
            work = sum(sum(c["files"] for c in r["copies"]) * len(r["workers"]) for r in part)
            self.assertLessEqual(work, 3_000_000)

    def test_dense_sweep_keeps_history_and_runs_each_count_once(self):
        copies = [dict(files=16384)] * 3
        config = dict(seeds=[7], workers=list(range(1, 257)), limit=256, cases={"repeat": copies})
        counts = []
        for part in evaluate.chunks(config):
            self.assertLessEqual(sum(len(r["workers"]) * 3 * 16384 for r in part), 3_000_000)
            for r in part:
                self.assertEqual(r["copies"], copies)
                counts.extend(r["workers"])
        self.assertEqual(counts, list(range(257)))


class CopyTests(unittest.TestCase):
    def test_process_cpu_includes_startup_and_excludes_child_ticks(self):
        stat = b"202 (syq) worker) R 1 2 3 4 5 6 7 8 9 10 23 61 47 99 0 0"
        self.assertEqual(tuner_copy.cpu_times(stat, 100),
                         dict(user_ns=230_000_000, system_ns=610_000_000))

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
                self.assertEqual(tuner_copy.measurements(root, 4, 100), ("v", {}, 3))

            measure()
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
        for a, b in zip(blocks[::2], blocks[1::2]):
            self.assertNotEqual(a[0], b[0])
            self.assertEqual(a[1], b[1])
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
            '3 123.000041 ???( <unfinished ...>\n',
        ]
        spec = dict(files=2, write_us=1)
        self.assertEqual(tuner_copy.publications(lines, spec, 123000000), [25, 30])
        for bad in (lines[:2], lines[1:], [lines[1]] * 2, lines + [
                '3 123.000050 pread64(3, ""..., 512, 0) = 512 (DELAYED) <0.000009>\n']):
            with self.assertRaises(ToolError):
                tuner_copy.publications(bad, spec, 123000000)

    def test_balanced_case_requires_every_staged_write_delay(self):
        spec = tuner_cases.CALIBRATION["balanced-short"][0]
        model = tuner_cases.simulated(spec)
        self.assertEqual(model["stamp_us"], spec["stamp_us"])
        self.assertLess(model["write_us"], model["stamp_us"])
        lines = [
            '1 123.000010 pread64(3, ""..., 4096, 0) = 4096 (DELAYED) <0.000002>\n',
            '2 123.035020 utimensat(4, NULL, [...], 0) = 0 (DELAYED) <0.000003>\n',
            '2 123.070030 renameat(4, "a", 4, "f000000") = 0 <0.000005>\n',
        ]
        self.assertEqual(tuner_copy.publications(lines, spec | {"files": 1}, 123000000), [70035])
        del lines[1]
        with self.assertRaisesRegex(ToolError, "wrong timestamp count"):
            tuner_copy.publications(lines, spec | {"files": 1}, 123000000)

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
