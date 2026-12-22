#!/usr/bin/env python3
"""Checks how the wind tunnel judges, searches and describes, without running copies."""
import json
import math
import random
import unittest

import support  # noqa: F401  (finds the tooling)
from tooling import ToolError
from wind_tunnel import evaluate, judge, machine, report, situations
from wind_tunnel.search import Hunt


def result(elapsed, workers=None, curve=None):
    """A copy that moved files evenly unless `curve` says otherwise."""
    return {"elapsed_s": elapsed, "correct": True, "costs": {}, "source": None,
            "destination": None,
            "arrived_s": curve or [elapsed * percent / 100 for percent in range(101)],
            "trace": workers and {"start": "default", "workers": workers, "decisions": []}}


# Storage that serves ten requests a second each, up to 32 at once.
STEADY = {count: 100 / min(count, 32) for count in judge.FIXED}


def steady_copy(workers):
    """How a copy of 1,000 files goes on that storage, given its worker counts
    as (seconds, count) steps."""
    done, at, curve = 0.0, 0.0, [0.0]
    for index, (start, count) in enumerate(workers):
        end = workers[index + 1][0] if index + 1 < len(workers) else math.inf
        rate = min(count, 32)
        while done < 100 and at < end - 1e-9:
            step = min(end - at, (math.floor(done + 1e-9) + 1 - done) / rate)
            at, done = at + step, done + step * rate
            if len(curve) <= done + 1e-9:
                curve.append(at)
    return result(at, [list(step) for step in workers], curve[:101])


class Judging(unittest.TestCase):
    def runs(self, automatic):
        return {count: [result(time)] for count, time in STEADY.items()} | {"build": [automatic]}

    def lost(self, *workers, dials=None):
        runs = self.runs(steady_copy(workers))
        best = judge.best_fixed(runs)
        self.assertEqual(best, 32)
        fixed = {count: runs[count][0] for count in judge.FIXED}
        return judge.losses(runs["build"][0], fixed, best, dials or {})

    def test_best_count_is_the_fewest_workers_that_are_as_fast(self):
        self.assertEqual(judge.best_fixed({count: [result(time)]
                                           for count, time in STEADY.items()}), 32)

    def test_sweep_closes_in_on_the_best_count_without_running_all(self):
        for best in judge.FIXED:
            curve = {count: 10 * 2 ** abs(math.log2(count / best)) for count in judge.FIXED}
            runs = {}
            while wanted := judge.untried(runs):
                runs |= {count: [result(curve[count])] for count in wanted}
            self.assertEqual(judge.best_fixed(runs), best)
            self.assertLess(len(runs), len(judge.FIXED))

    def test_time_lost_is_put_down_to_its_cause(self):
        causes = {
            "climbing": [(0, 4), (5, 32)],
            "stuck": [(0, 8)],
            "dropped": [(0, 32), (1, 8)],
        }
        for cause, workers in causes.items():
            lost = self.lost(*workers)
            behind = steady_copy(workers)["elapsed_s"] - STEADY[32]
            self.assertAlmostEqual(lost[cause], behind, places=6, msg=cause)
            self.assertAlmostEqual(sum(lost.values()), behind, places=6)
        self.assertAlmostEqual(sum(map(abs, self.lost((0, 32)).values())), 0, places=6)

    def test_too_many_workers_are_only_a_loss_where_they_slow_the_copy(self):
        self.assertAlmostEqual(self.lost((0, 256))["crowded"], 0)
        crowded = {8: [result(20)], 16: [result(10)], 32: [result(20)], 64: [result(40)],
                   "build": [result(40, [[0, 64]])]}
        lost = judge.losses(crowded["build"][0], {count: crowded[count][0] for count in
                                                  (8, 16, 32, 64)}, 16, {})
        self.assertAlmostEqual(lost["crowded"], 30)

    def test_speeds_are_compared_within_a_period_of_the_storage(self):
        # Stopped from 1 s to 2 s. Nobody loses time to a pause that no worker
        # count could have used.
        paused = [percent / 50 if percent <= 50 else 1 + percent / 50 for percent in range(101)]
        fixed = {8: result(3, curve=paused), 16: result(3, curve=paused)}
        lost = judge.losses(result(3, [[0, 8]], paused), fixed, 8,
                            {"change": {"at_s": 1, "by": 0, "for_s": 1}})
        self.assertAlmostEqual(sum(map(abs, lost.values())), 0, places=6)

    def test_a_difference_must_matter_to_a_person_and_hold_over_draws(self):
        def verdict(before, after):
            return judge.compare([result(time) for time in before],
                                 [result(time) for time in after])["verdict"]
        self.assertEqual(verdict([10, 10, 10], [10, 10, 10]), "same")
        self.assertEqual(verdict([10, 10, 10], [15, 15, 15]), "worse")
        self.assertEqual(verdict([15, 15, 15], [10, 10, 10]), "better")
        # Twice as long, but by a tenth of a second.
        self.assertEqual(verdict([0.1, 0.1, 0.1], [0.2, 0.2, 0.2]), "same")
        # One bad draw of three is worth a look, and is not hidden by a mean.
        self.assertEqual(verdict([10, 10, 10], [9, 9, 14]), "mixed")

    def test_judging_and_reporting_cover_a_whole_comparison(self):
        situation = situations.Situation("steady", "Steady", {"files": 1000})
        runs = self.runs(steady_copy([(0, 8)])) | {"other": [steady_copy([(0, 32)])]}
        judged = [judge.judge(situation, runs, "build", "other")]
        self.assertEqual(judged[0]["change"]["verdict"], "better")
        self.assertAlmostEqual(judged[0]["builds"]["build"]["behind"], 4)
        json.dumps(judged)
        text = report.changes(judged, "build", "other") + report.standings(judged, ["build"])
        self.assertIn("Faster in 1", text)
        self.assertIn("4.0× as fast", text)
        self.assertNotIn("First file later", text)
        self.assertIn("First file later in 1", report.changes([judge.judge(
            situation, runs | {"late": [result(3, curve=[2.0] * 100 + [3.0])]}, "other", "late")],
            "other", "late"))


class Situations(unittest.TestCase):
    def test_every_known_situation_can_be_run_and_described(self):
        names = [situation.name for situation in situations.KNOWN]
        self.assertEqual(len(names), len(set(names)))
        for situation in situations.KNOWN:
            self.assertTrue(situations.words(situation.dials).endswith("."))
            for workers in (None, 8):
                cases = situations.cases(situation.dials, 1, workers)
                json.dumps(cases)
                self.assertEqual(cases[-1]["automatic"], workers is None)

    def test_unknown_dials_are_refused(self):
        with self.assertRaises(ValueError):
            situations.full({"flies": 3})

    def test_drawn_situations_stay_affordable_and_repairing_settles(self):
        rng = random.Random(7)
        for _ in range(400):
            dials = situations.nudge(situations.draw(rng), rng)
            self.assertLessEqual(situations.rough_seconds(dials), situations.MOST_SECONDS * 1.01)
            self.assertEqual(situations.repair(dials), dials)
            for _, option in situations.simpler(dials):
                self.assertNotEqual(option, dials)

    def test_places_are_judged_only_where_they_can_be(self):
        def place(name):
            situation = situations.Situation(name, name, {"files": 10, "place": name})
            return (situations.possible(situation, real=False),
                    situations.possible(situation, real=True))
        self.assertEqual(place("mount"), (True, True))
        # Only the virtual machine can have a second machine, and only real
        # time can say how long computing takes.
        self.assertEqual(place("nfs"), (True, False))
        self.assertEqual(place("memory"), (False, True))

    def test_sentences_say_what_is_run(self):
        for dials, sentence in (
                ({"files": 1500, "request_ms": 20, "at_once": 8,
                  "change": {"at_s": 4, "by": 0.25, "of": "capacity"}},
                 "Update 1,500 files of 4 KB from a network mount. It takes 20 ms a request and "
                 "serves 8 at once. After 4 s its capacity is 4 times lower."),
                ({"files": 100, "crowd": [16, 0.5], "place": "disk", "slow": "destination",
                  "new": True, "change": {"at_s": 0, "by": 0, "for_s": 2}},
                 "Copy 100 files of 4 KB to a local disk. It takes 10 ms a request and is fastest "
                 "with 16 at once, losing 50% of its speed with every doubling. At first it stops "
                 "responding for 2 s."),
                ({"files": 0, "large_files": 2, "place": "ssh", "slow": "destination",
                  "request_ms": 50, "link_mb_s": 12, "memory_gb": 4, "earlier": {"copies": 2}},
                 "Update 2 files of 64 MB to a server over SSH. It is 50 ms away and sends "
                 "12 MB/s. The machine has 4 GB of free memory. 2 copies just like it ran "
                 "before.")):
            self.assertEqual(situations.words(dials), sentence)

    def test_timing_given_to_the_guest_matches_the_dials(self):
        dials = situations.full({"request_ms": 20, "crowd": [16, 0.5]})
        place = situations.volume(dials, 1, 1)
        # Storage is at its fastest with exactly the count it is said to be.
        self.assertAlmostEqual(place["requests_per_second"], 16 / 0.020)
        self.assertNotIn("disk", place)
        change = {"at_s": 4, "by": 0.25, "for_s": 3, "of": "capacity"}
        place = situations.volume(situations.full({"at_once": 8, "change": change}), 1, 1)
        self.assertEqual(place["schedule"], [
            {"at_s": 4, "speed": 1, "shared_speed": 0.25, "channels": 2}, {"at_s": 7}])
        far = situations.link(situations.full(
            {"place": "nfs", "request_ms": 10, "link_mb_s": 100, "change": change}), 1)
        self.assertEqual(far["schedule"][0]["megabytes_per_second"], 25)

    def test_a_calm_dial_goes_unmentioned(self):
        plain = situations.words({"files": 500})
        self.assertNotIn("CPU", plain)
        self.assertIn("2 CPUs", situations.words({"files": 500, "cpus": 2}))


class FakeRuns(evaluate.Runs):
    """Copies whose time follows a rule instead of being run."""

    def __init__(self, rule):
        super().__init__(None, machine.Build("base", "", None), machine.Build("new", "", None))
        self.rule = rule

    def add(self, wanted, _label):
        for situation, build, draws in wanted:
            runs = self.of(situation, build)
            runs += [result(self.rule(situations.full(situation.dials), build.name))
                     for _ in range(draws - len(runs))]


class Evaluating(unittest.TestCase):
    def add(self, outcome):
        class Tunnel:
            def run(self, copies, _label):
                return [outcome] * len(copies)
        runs = evaluate.Runs(Tunnel(), machine.Build("base", "", None))
        situation = situations.Situation("one", "One", {"files": 10})
        runs.add([(situation, 8, 1), (situation, runs.base, 2)])
        return runs.results["one"]

    def test_keeps_results_by_count_and_by_build(self):
        runs = self.add(result(3))
        self.assertEqual({name: len(found) for name, found in runs.items()}, {8: 1, "base": 2})

    def test_runs_only_the_draws_it_lacks(self):
        class Tunnel:
            seeds = []

            def run(self, copies, _label):
                self.seeds += [copy.cases[-1]["files"]["seed"] for copy in copies]
                return [result(3)] * len(copies)
        runs = evaluate.Runs(Tunnel(), machine.Build("base", "", None))
        situation = situations.Situation("one", "One", {"files": 10})
        for draws in (1, 3, 2):
            runs.add([(situation, runs.base, draws)])
        self.assertEqual(Tunnel.seeds, [1, 2, 3])

    def test_a_copy_that_never_ends_is_a_result_but_a_wrong_one_is_not(self):
        stopped = result(3000) | {"correct": False, "failure": {"timed_out": True}}
        self.assertEqual(judge.seconds(self.add(stopped)["base"]), [3000, 3000])
        wrong = result(3) | {"correct": False, "failure": {"timed_out": False}}
        for outcome in (wrong, {"error": "the machine stopped"}):
            with self.assertRaises(ToolError):
                self.add(outcome)


class Searching(unittest.TestCase):
    def test_finds_a_hidden_regression_and_leaves_only_its_conditions(self):
        # Slow only after a pause, on storage where requests take a while.
        def rule(dials, build):
            change = dials["change"] or {}
            hit = change.get("by") == 0 and dials["request_ms"] > 5
            return 20 if build == "new" and hit else 10
        runs = FakeRuns(rule)
        hunt = Hunt(runs, random.Random(3))
        hunt.explore(rounds=2, width=60)
        finds = hunt.finds(3)
        self.assertEqual([set(find.dials) for find in finds], [{"files", "request_ms", "change"}])
        self.assertAlmostEqual(finds[0].ratio, 2)

    def test_reports_nothing_when_builds_do_not_differ(self):
        hunt = Hunt(FakeRuns(lambda dials, build: 10), random.Random(3))
        hunt.explore(rounds=2, width=20)
        self.assertEqual(hunt.finds(3), [])


class Traces(unittest.TestCase):
    def test_keeps_the_last_copy_and_only_changes_of_the_count(self):
        def event(run, at, kind, **data):
            return json.dumps({"type": "event", "run": run,
                               "event": {"kind": kind, "elapsed_us": at, "data": data}})
        export = "\n".join([
            json.dumps({"type": "schema"}),
            event(1, 0, "workers_start", active=2),
            event(2, 10, "starting_count", reason="history", workers=8),
            event(2, 1_000, "workers_start", active=8, workers=8),
            event(2, 2_000_000, "transition", reason="candidate_ready", active=16, requested=16),
            event(2, 3_000_000, "transition", reason="other", active=16, requested=16),
            event(2, 4_000_000, "decision", reason="hold", active=16, requested=16),
        ])
        self.assertEqual(machine.condense(export), {
            "start": "history", "workers": [[0.001, 8], [2.0, 16]],
            "decisions": [[2.0, "candidate_ready", 16], [3.0, "other", 16], [4.0, "hold", 16]]})
        self.assertIsNone(machine.condense(""))


if __name__ == "__main__":
    unittest.main()
