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


STOPPED = result(situations.LIMIT_S) | {"correct": False, "arrived_s": None,
                                        "failure": {"timed_out": True}}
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

    def test_sweep_looks_beside_every_count_that_comes_close(self):
        # 32 is fastest of the first three, but the best is beside 128.
        curve = {8: 30, 16: 20, 32: 10, 64: 10, 128: 10.5, 256: 7}
        runs = {count: [result(curve[count])] for count in judge.FEW}
        self.assertEqual(judge.untried(runs), [16, 64, 256])

    def test_sweep_tries_every_count_when_the_storage_changes(self):
        runs = {count: [result(10)] for count in judge.FEW}
        self.assertEqual(sorted(judge.untried(runs, changing=True) + list(runs)),
                         list(judge.FIXED))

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

    def test_copies_that_never_end_are_never_called_no_difference(self):
        done = result(10)
        for before, after, verdict in (([STOPPED], [STOPPED], "unfinished"),
                                       ([done, done, done], [done, done, STOPPED], "worse"),
                                       ([STOPPED, STOPPED], [STOPPED, done], "unfinished"),
                                       ([STOPPED, done], [STOPPED, STOPPED], "worse"),
                                       ([done, done, STOPPED], [done, done, done], "better")):
            self.assertEqual(judge.compare(before, after)["verdict"], verdict)
        situation = situations.Situation("steady", "Steady", {"files": 1000})
        runs = self.runs(steady_copy([(0, 32)])) | {"other": [STOPPED]}
        runs = {name: found * 2 for name, found in runs.items()}
        runs["third"] = [runs["build"][0], STOPPED]
        for after, cell in (("other", "over 3000 s"), ("third", "over 3000 s in 1 of 2")):
            judged = [judge.judge(situation, runs, "build", after)]
            self.assertIn(cell, report.changes(judged, "build", after))
            self.assertIn(cell, report.details(judged, ["build", after]))
        judged = [judge.judge(situation, runs | {"same": runs["other"]}, "other", "same")]
        self.assertIn("Stopped at the time limit both before and after in 1\n  Steady",
                      report.changes(judged, "other", "same"))
        self.assertIn("stopped at the time limit in 1", report.headline(judged))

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

    def test_dials_that_would_not_do_what_they_say_are_refused(self):
        for dials in ({"flies": 3},
                      {"place": "nfs", "stragglers": 0.1},
                      {"place": "ssh", "at_once": 4},
                      {"place": "ssh", "slow": "both"},
                      {"place": "memory", "link_mb_s": 10},
                      {"change": {"at_s": 1, "by": 0}},
                      {"change": {"at_s": 1, "by": 0.5, "of": "capacity"}},
                      {"earlier": {"copies": 1, "files": 5}},
                      {"earlier": {"copies": 1, "crowd": [8, 0.5]}}):
            with self.assertRaises(ValueError, msg=dials):
                situations.full(dials)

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
            took = self.rule(situations.full(situation.dials), evaluate.name_of(build))
            runs += [result(took) for _ in range(draws - len(runs))]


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

    def test_the_best_count_gets_as_many_draws_as_the_builds(self):
        runs = FakeRuns(lambda dials, count: 10 * 2 ** abs(math.log2(count / 16)))
        situation = situations.Situation("one", "One", {"files": 10})
        runs.sweep([situation], 3)
        draws = {count: len(found) for count, found in runs.results["one"].items()}
        self.assertEqual(draws.pop(16), 3)
        self.assertEqual(set(draws.values()), {1})

    def test_a_copy_that_fell_back_from_tcp_is_not_passed_off_as_one_over_tcp(self):
        class Tunnel:
            transports = ["Ssh", "Local"]

            def run(self, copies, _label):
                trace = {"start": None, "transports": self.transports, "workers": [],
                         "decisions": []}
                return [result(3) | {"trace": trace if copy.cases[-1]["automatic"] else None}
                        for copy in copies]
        base = machine.Build("base", "", None)
        dials = {"files": 10, "place": "tcp", "link_mb_s": 10}
        situation = situations.Situation("one", "One", dials)
        with self.assertRaisesRegex(ToolError, "did not go over TCP"):
            evaluate.compare(Tunnel(), [situation], 1, base, None)
        self.assertEqual(Hunt(evaluate.Runs(Tunnel(), base), None).measure([dials]), [0])
        Tunnel.transports = ["Local", "EncryptedTcp"]
        self.assertEqual(len(evaluate.compare(Tunnel(), [situation], 1, base, None)), 1)

    def test_a_copy_that_never_ends_is_a_result_but_a_wrong_one_is_not(self):
        self.assertEqual(judge.seconds(self.add(STOPPED)["base"]), [3000, 3000])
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
            event(2, 20, "context", key={"source_transport": "Local",
                                         "destination_transport": "EncryptedTcp"}),
            event(2, 1_000, "workers_start", active=8, workers=8),
            event(2, 2_000_000, "transition", reason="candidate_ready", active=16, requested=16),
            event(2, 3_000_000, "transition", reason="other", active=16, requested=16),
            event(2, 4_000_000, "decision", reason="hold", active=16, requested=16),
        ])
        self.assertEqual(machine.condense(export), {
            "start": "history", "transports": ["Local", "EncryptedTcp"],
            "workers": [[0.001, 8], [2.0, 16]],
            "decisions": [[2.0, "candidate_ready", 16], [3.0, "other", 16], [4.0, "hold", 16]]})
        self.assertIsNone(machine.condense(""))


if __name__ == "__main__":
    unittest.main()
