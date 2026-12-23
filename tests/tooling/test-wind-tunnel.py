#!/usr/bin/env python3
"""Checks how the wind tunnel judges, searches and describes, without running copies."""
import argparse
import contextlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import support
from tooling import ToolError, output
from wind_tunnel import evaluate, judge, machine, report, simulator, situations
from wind_tunnel.search import Hunt


def command_line():
    path = support.SCRIPTS / "wind-tunnel.py"
    spec = importlib.util.spec_from_file_location("wind_tunnel_command_line", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def losses(automatic, fixed, best, moments):
    standings = judge.standings_of(fixed, best, judge.periods_of(moments))
    return judge.losses(automatic, fixed[best]["elapsed_s"], best, standings, moments)


class Judging(unittest.TestCase):
    def runs(self, automatic):
        return {count: [result(time)] for count, time in STEADY.items()} | {"build": [automatic]}

    def lost(self, *workers):
        runs = self.runs(steady_copy(workers))
        best = judge.best_fixed(runs)
        self.assertEqual(best, 32)
        fixed = {count: runs[count][0] for count in judge.FIXED}
        return losses(runs["build"][0], fixed, best, [])

    def test_best_count_is_the_fewest_workers_that_are_as_fast(self):
        self.assertEqual(judge.best_fixed({count: [result(time)]
                                           for count, time in STEADY.items()}), 32)

    def test_a_count_that_was_stopped_is_never_the_best(self):
        runs = {count: [STOPPED] for count in judge.FIXED}
        self.assertIsNone(judge.best_fixed(runs))
        self.assertEqual(judge.best_fixed(runs | {128: [result(2980)]}), 128)

    def test_time_before_any_worker_started_is_not_blamed_on_their_number(self):
        fixed = {2: result(20), 8: result(10)}
        lost = losses(result(10, [[9, 2], [9.5, 8]]), fixed, 8, [])
        self.assertAlmostEqual(lost["climbing"], 0.25)
        self.assertAlmostEqual(lost["rest"], -0.25)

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
        lost = losses(crowded["build"][0], {count: crowded[count][0] for count in
                                                  (8, 16, 32, 64)}, 16, [])
        self.assertAlmostEqual(lost["crowded"], 30)

    def test_a_count_is_dropped_only_if_it_went_down(self):
        # 8 workers are enough until the storage opens up at 2 s, when 32 can
        # move the second half in half a second and 8 still take 2 s.
        slow = [percent / 25 for percent in range(101)]
        fast = [percent / 25 if percent <= 50 else 2 + (percent - 50) / 100
                for percent in range(101)]
        fixed = {8: result(4, curve=slow), 32: result(2.5, curve=fast)}
        for workers, cause in (([[0, 8]], "stuck"),
                               ([[0, 8], [4, 9]], "climbing"),
                               ([[0, 32], [2, 8]], "dropped")):
            lost = losses(result(4, workers, slow), fixed, 32, [2])
            self.assertAlmostEqual(lost[cause], 1.5, places=6, msg=cause)
            self.assertAlmostEqual(sum(lost.values()), 1.5, places=6)

    def test_fewer_workers_than_were_tried_are_slower_in_proportion(self):
        self.assertAlmostEqual(judge.speed_of({2: 0.5, 4: 1}, 1), 0.25)
        self.assertAlmostEqual(judge.speed_of({2: 0.5, 8: 1}, 4), math.sqrt(0.5))
        self.assertAlmostEqual(judge.speed_of({2: 0.5, 4: 1}, 9), 1)

    def test_a_count_that_was_done_before_a_change_keeps_its_standing(self):
        fixed = {8: result(8), 32: result(2)}
        periods = judge.periods_of([4])
        self.assertEqual(judge.standings_of(fixed, 32, periods), [{8: 0.25, 32: 1}] * 2)
        # Nor is a copy whose arrivals are unknown taken for a standstill.
        fixed[8]["arrived_s"] = None
        self.assertEqual(judge.standings_of(fixed, 32, periods), [{8: 0.25, 32: 1}] * 2)

    def test_speeds_are_compared_within_a_period_of_the_storage(self):
        # Stopped from 1 s to 2 s. Nobody loses time to a pause that no worker
        # count could have used.
        paused = [percent / 50 if percent <= 50 else 1 + percent / 50 for percent in range(101)]
        fixed = {8: result(3, curve=paused), 16: result(3, curve=paused)}
        lost = losses(result(3, [[0, 8]], paused), fixed, 8, [1, 2])
        self.assertAlmostEqual(sum(map(abs, lost.values())), 0, places=6)

    def test_a_pause_that_moves_between_draws_is_not_blamed_on_workers(self):
        def paused(at):
            return [percent / 50 if percent / 50 <= at else 1 + percent / 50
                    for percent in range(101)]
        situation = situations.Situation("one", "One", {
            "files": 10, "change": {"at_s": 1, "by": 0, "for_s": 1}})
        starts = [situation.moments(draw)[0] for draw in range(1, 10)]
        self.assertGreater(max(starts) - min(starts), 0.5)
        # Only the best count has a copy for every draw.
        runs = {8: [result(3, curve=paused(at)) for at in starts],
                16: [result(3, curve=paused(1))],
                "build": [result(3, [[0, 16]], paused(at)) for at in starts]}
        lost = judge.judge(situation, runs, "build")["builds"]["build"]["lost"]
        self.assertAlmostEqual(sum(map(abs, lost.values())), 0, places=6)

    def test_nobody_is_to_blame_for_a_pause(self):
        """Not even if a slower count has not finished a file before it."""
        def paused(first):
            unpaused = [first + percent / 50 for percent in range(101)]
            return [at if at <= 1 else at + 5 for at in unpaused]
        situation = situations.Situation("one", "One", {
            "files": 10, "change": {"at_s": 1, "by": 0, "for_s": 5}})
        runs = {count: [result(curve[-1], [[0, count]], curve)] for count, curve in (
            (8, paused(1.15)), (32, paused(0.85)))}
        runs["build"] = runs[8]
        self.assertEqual(judge.best_fixed(runs), 32)
        # Nor if no count has, or with fewer workers than any count.
        early = {count: found[0] | {"arrived_s": paused(1.5)} for count, found in runs.items()
                 if isinstance(count, int)}
        self.assertEqual(judge.standings_of(early, 32, judge.periods_of([1, 6]))[1], None)
        lost = judge.judge(situation, runs, "build")["builds"]["build"]["lost"]
        self.assertAlmostEqual(lost["rest"], 0.3 / 7.85)
        self.assertAlmostEqual(sum(map(abs, lost.values())), 0.3 / 7.85)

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
        self.assertEqual(verdict([10, 10, 10], [1, 1, 50]), "mixed")
        # Neither most draws nor any by a quarter, and still a loss.
        self.assertEqual(verdict([10] * 9, [12] * 5 + [10] * 4), "mixed")
        self.assertEqual(verdict([10] * 9, [10.9] * 5 + [10.2] * 4), "mixed")
        self.assertEqual(verdict([10] * 9, [8] * 8 + [12]), "better")
        self.assertEqual(verdict([10] * 9, [10.9] + [10] * 8), "same")

    def test_the_best_count_is_looked_for_between_powers_of_two(self):
        # Storage that serves 92 at once and slows down with every one more.
        def seconds(count):
            return 100 * max(1, count / 92) / min(count, 92)
        runs = {count: [result(seconds(count))] for count in judge.FIXED}
        self.assertEqual(judge.between(runs), [91, 181])
        runs |= {count: [result(seconds(count))] for count in judge.between(runs)}
        self.assertEqual(judge.between(runs), [76, 108])
        self.assertEqual(judge.best_fixed(runs), 91)
        self.assertEqual(judge.between({2: [result(5)], 4: [result(9)]}), [3])
        self.assertEqual(judge.between({2: [result(5)], 3: [result(9)]}), [])
        self.assertEqual(judge.between({2: [STOPPED]}), [])

    def test_the_report_says_how_often_a_change_loses(self):
        for after, said in (
                ([9] * 7 + [15, 11.5], "1.50× as long at worst, over 10% slower in 2 of 9 draws"),
                ([20] * 8 + [10], "1.85× as long, over 10% slower in 8 of 9 draws"),
                # The others are slower too, only less so.
                ([10.8] * 8 + [12], "1.09× as long, over 10% slower in 1 of 9 draws"),
                ([20] * 9, "2.0× as long"),
                ([5] * 8 + [12], "1.81× as fast, over 10% slower in 1 of 9 draws")):
            change = judge.compare([result(10)] * 9, [result(time) for time in after])
            self.assertEqual(report.in_words(change), said)

    def test_draws_that_lie_far_apart_are_shown_as_a_range(self):
        situation = situations.Situation("one", "One", {"files": 10})
        runs = {count: [result(5)] * 3 for count in judge.FIXED} | {
            "base": [result(104), result(229), result(108)],
            "new": [result(200), result(205), result(210)]}
        text = report.changes([judge.judge(situation, runs, "base", "new")], "base", "new")
        self.assertRegex(text, r"One +137 s \(104–229\) +→ +205 s  ")

    def test_a_history_that_was_not_used_is_mentioned(self):
        def judged(dials, *starts):
            runs = {count: [result(5)] * len(starts) for count in judge.FIXED} | {"build": [
                result(9) | {"trace": {"start": start, "transports": [], "workers": [],
                                       "decisions": []}} for start in starts]}
            return judge.judge(situations.Situation("one", "One", {"files": 10} | dials), runs, "build")
        again = {"place": "disk", "earlier": {"copies": 1}}
        self.assertEqual(report.forgotten([judged(again, "default", "history"), judged({}, "default")]),
                         "")
        self.assertIn("In One nothing was remembered",
                      report.forgotten([judged(again, "default", "default")]))

    def test_the_worst_loss_comes_first(self):
        runs = {count: [result(5)] * 9 for count in judge.FIXED} | {"base": [result(10)] * 9}
        entries = []
        for name, after in (("Bump", [11.5] + [10] * 8), ("Spike", [36] + [8.5] * 8)):
            situation = situations.Situation(name, name, {"files": 10})
            entries.append(judge.judge(situation, runs | {"new": [result(time) for time in after]},
                                       "base", "new"))
        self.assertRegex(report.changes(entries, "base", "new"), r"(?s)in some draws in 2.*Spike.*Bump")

    def test_situations_that_do_not_reach_a_change_say_nothing_about_it(self):
        situation = situations.Situation("one", "One", {"files": 10})

        def copy(*steps, at=1.0, start=8):
            trace = {"start": "history", "transports": [], "workers": [[0, start]],
                     "decisions": [[at * place, *step] for place, step in enumerate(steps, 1)]}
            return result(10) | {"trace": trace}
        first = copy(("probe_proposed", 16), ("probe_accepted", 16))
        runs = {count: [result(5)] for count in judge.FIXED} | {"base": [first]}
        nothing = "say nothing about this change"
        for after, said in (
                # The same decisions a little later are no others.
                (copy(("probe_proposed", 16), ("probe_accepted", 16), at=1.01), nothing),
                (copy(("probe_proposed", 16), ("probe_rejected", 16)), "decided differently in 1 of"),
                (copy(("probe_proposed", 16), ("probe_accepted", 16), start=9), "differently in 1 of"),
                # Something else than the tuner made this one slower.
                (first | {"elapsed_s": 12}, "not seen to decide differently"),
                # And this one cannot tell.
                (result(10), "not seen to decide differently")):
            runs["new"] = [after]
            text = report.exercised([judge.judge(situation, runs, "base", "new")])
            self.assertIn(said, text)
            self.assertEqual(said == nothing, nothing in text)

    def test_copies_that_never_end_are_never_called_no_difference(self):
        done, slow = result(10), result(20)
        for before, after, verdict, words in (
                ([STOPPED], [STOPPED], "unfinished", "stopped at the time limit both before and after"),
                ([done] * 3, [done, done, STOPPED], "worse", "stopped at the time limit"),
                ([STOPPED, done], [STOPPED, STOPPED], "worse", "stopped at the time limit"),
                ([done, done, STOPPED], [done] * 3, "better", "no longer stopped at the time limit"),
                ([STOPPED, STOPPED], [STOPPED, done], "better", "less often stopped at the time limit"),
                # What did end still counts beside a draw that never does.
                ([STOPPED, done, done], [STOPPED, slow, slow], "worse",
                 "2.0× as long, over 10% slower in 2 of 3 draws"),
                ([STOPPED, slow, slow], [STOPPED, done, done], "better", "2.0× as fast"),
                ([STOPPED, done, done], [STOPPED, done, done], "same", "no real difference"),
                # That one ends now does not make up for the others.
                ([result(100), result(100), STOPPED], [result(108), result(108), result(100)],
                 "worse", "1.08× as long, but no longer stopped at the time limit")):
            change = judge.compare(before, after)
            self.assertEqual((change["verdict"], report.in_words(change)), (verdict, words))
        situation = situations.Situation("steady", "Steady", {"files": 1000})
        runs = self.runs(steady_copy([(0, 32)])) | {"other": [STOPPED]}
        runs = {name: found * 2 for name, found in runs.items()}
        runs["third"] = [runs["build"][0], STOPPED]
        for after, cell in (("other", "over 3000 s"), ("third", "over 3000 s in 1 of 2")):
            judged = [judge.judge(situation, runs, "build", after)]
            self.assertIn(cell + "  stopped at the time limit",
                          report.changes(judged, "build", after))
            self.assertIn(cell, report.details(judged, ["build", after]))
            # However slow the best fixed count is, it did finish.
            judged[0]["builds"][after]["behind"] = 1.01
            self.assertEqual(judge.standing(judged, after)["within"][0.1], 0)
            self.assertEqual(judge.standing(judged, "build")["within"][0.1], 1)
        judged = [judge.judge(situation, runs | {"same": runs["other"]}, "other", "same")]
        self.assertIn("Stopped at the time limit both before and after in 1\n  Steady",
                      report.changes(judged, "other", "same"))
        self.assertIn("stopped at the time limit in 1", report.headline(judged))
        # A draw that ends now does not make up for one that no longer does.
        runs |= {"one": [STOPPED, result(9)], "two": [result(4), STOPPED]}
        judged = [judge.judge(situation, runs, "one", "two")]
        self.assertIn("Slower in 1", report.changes(judged, "one", "two"))
        self.assertEqual(report.in_words(judged[0]["change"]), "stopped at the time limit")

    def test_judging_and_reporting_cover_a_whole_comparison(self):
        situation = situations.Situation("steady", "Steady", {"files": 1000})
        runs = self.runs(steady_copy([(0, 8)])) | {"other": [steady_copy([(0, 32)])]}
        judged = [judge.judge(situation, runs, "build", "other")]
        self.assertEqual(judged[0]["change"]["verdict"], "better")
        self.assertAlmostEqual(judged[0]["builds"]["build"]["behind"], 4)
        page = report.page(judged, ["build", "other"], "About.")
        data = json.loads(page.split('id="data">')[1].split("</script>")[0])
        self.assertEqual(data["situations"][0]["words"], situation.sentence())
        text = report.changes(judged, "build", "other") + report.standings(judged, ["build"])
        self.assertIn("Faster in 1", text)
        self.assertIn("4.0× as fast", text)
        self.assertNotIn("First file later", text)
        self.assertIn("First file later in 1", report.changes([judge.judge(
            situation, runs | {"late": [result(3, curve=[2.0] * 100 + [3.0])]}, "other", "late")],
            "other", "late"))

    def test_the_draw_shown_is_the_one_the_verdict_is_about(self):
        situation = situations.Situation("one", "One", {"files": 10})
        runs = {count: [result(5)] * 3 for count in judge.FIXED} | {"base": [result(10)] * 3}
        for after, shown in (([9, 14, 9.5], 1), ([20, 22, 21], 2), ([5, 7, 6], 2)):
            runs["new"] = [result(time) for time in after]
            self.assertEqual(judge.judge(situation, runs, "base", "new")["shown"], shown)
        self.assertEqual(judge.judge(situation, runs, "new")["shown"], 2)
        runs |= {"base": [STOPPED, result(9), result(9)], "new": [STOPPED, result(9), result(9)]}
        self.assertEqual(judge.judge(situation, runs, "base", "new")["shown"], 0)
        self.assertEqual(judge.judge(situation, runs, "new")["shown"], 0)

    def test_real_times_are_set_beside_virtual_ones_where_there_are_any(self):
        chosen = [situations.Situation("steady", "Steady", {"files": 10, "slow": "destination"}),
                  situations.Situation("memory", "Memory", {"files": 10, "place": "memory"})]
        costs = {"coordinator": {"cpu_s": 2, "peak_kb": 2048},
                 "receiver": {"cpu_s": 1, "peak_kb": 1024}}
        real = {name: {"build": [result(11) | {"costs": costs}],
                       8: [result(9) | {"costs": costs}]} for name in ("steady", "memory")}
        virtual = {"steady": {"build": [result(10)], 8: [result(9)]}}
        text = report.reality(chosen, virtual, real, ["build"], {"steady": 8}, ("6.18.70", "6.18.2"))
        self.assertIn("1.05 times as long as virtual ones in the middle, from 1.00 to 1.10", text)
        self.assertIn("2.0+1.0 s, 2+1 MB", text)
        self.assertNotIn("Versions differ", text)
        real["steady"]["build"] = [STOPPED, STOPPED, result(11) | {"costs": costs}]
        text = report.reality(chosen, virtual, real, ["build"], {"steady": 8}, ("6.18.70", "6.18.2"))
        self.assertRegex(text, r"Steady +2\.0\+1\.0 s, 2\+1 MB")
        real["steady"]["build"] = [STOPPED]
        text = report.reality(chosen, virtual, real, ["build"], {"steady": 8}, ("6.18.70", "7.2.7"))
        self.assertIn("10.0 s, over 3000 s", text)
        self.assertRegex(text, r"Steady +– ")
        self.assertIn("1.00 times as long as virtual ones", text)
        self.assertIn("Versions differ", text)

    def test_real_copies_say_how_busy_the_machine_was(self):
        self.assertEqual(report.load_words(3.2, 96),
                         "Load of the machine before this began: 3.2 on 96 CPUs.")
        self.assertIn("149.6 on 96 CPUs. That is too much", report.load_words(149.6, 96))

    def test_real_copies_say_whether_the_verdict_on_a_change_was_right(self):
        chosen = [situations.Situation(name, name.capitalize(), {"files": 10})
                  for name in ("right", "partly", "wrong", "memory")]

        def runs(**after):
            return {name: {"old": [result(10)] * 3, "new": [result(time) for time in times]}
                    for name, times in after.items()}
        text = report.reality(
            chosen, runs(right=[20] * 3, partly=[13] * 3, wrong=[10] * 3),
            runs(right=[16] * 3, partly=[10, 10, 13], wrong=[13] * 3, memory=[5] * 3),
            ["old", "new"], {}, ("6.18.70", "6.18.2"))
        self.assertRegex(text, r"Right +2\.0× as long +1\.60× as long")
        self.assertRegex(text, r"Partly +1\.30× as long +1\.30× as long at worst, over 10% "
                               r"slower in 1 of 3 draws")
        self.assertRegex(text, r"Wrong +no real difference +1\.30× as long")
        self.assertRegex(text, r"Memory +– +2\.0× as fast")
        self.assertIn("or neither, they agree in 2 of 3.", text)
        text = report.reality(chosen[3:], {}, runs(memory=[5] * 3), ["old", "new"], {}, ("6", "6"))
        self.assertNotIn("agree", text)


class Situations(unittest.TestCase):
    def test_every_known_situation_can_be_run_and_described(self):
        names = [situation.name for situation in situations.KNOWN]
        self.assertEqual(len(names), len(set(names)))
        for situation in situations.KNOWN:
            self.assertTrue(situations.words(situation.dials).endswith("."))
            for workers in (None, 8):
                cases = situations.cases(situation.dials, 1, workers)
                json.dumps(cases)
                self.assertEqual("workers=8" in cases[-1]["arguments"], workers == 8)

    def test_data_goes_the_way_the_place_says(self):
        for place, refused in (("ssh", {"--no-tcp"}), ("tcp", {"--no-udp"}), ("disk", set())):
            arguments = situations.cases({"files": 10, "place": place}, 1, None)[-1]["arguments"]
            self.assertEqual({"--no-tcp", "--no-udp"} & set(arguments), refused, msg=place)

    def test_dials_that_would_not_do_what_they_say_are_refused(self):
        for dials in ({"flies": 3},
                      {"place": "nfs", "stragglers": 0.1},
                      {"place": "ssh", "at_once": 4},
                      {"place": "ssh", "slow": "both"},
                      {"place": "memory", "link_mb_s": 10},
                      {"place": "memory", "slow": "destination"},
                      {"place": "nowhere"},
                      {"slow": "neither"},
                      {"files": 0},
                      {"change": {"at_s": 1}},
                      {"crowd": [8, 0.5], "change": {"at_s": 1, "by": 0.5, "of": "capacity"}},
                      {"change": {"at_s": 1, "by": 0}},
                      {"change": {"at_s": 1, "by": 0.5, "of": "capacity"}},
                      {"change": {"at_s": 1, "by": 1}},
                      {"at_once": 1, "change": {"at_s": 1, "by": 0.42, "of": "capacity"}},
                      {"at_once": 8.5},
                      {"at_once": 8, "change": {"at_s": 1, "by": 2, "of": "capcity"}},
                      {"earlier": {"copies": 2.0}},
                      {"earlier": {"copies": 1, "cpus": 2}},
                      {"earlier": {"copies": 1, "crowd": [8, 0.5]}}):
            with self.assertRaises(ValueError, msg=dials):
                situations.full(dials)

    def test_drawn_situations_stay_affordable_and_repairing_settles(self):
        rng, repeated = random.Random(7), 0
        for _ in range(400):
            dials = situations.nudge(situations.draw(rng), rng)
            steps = [dials]
            if dials.get("earlier"):
                repeated += 1
                steps.append(dials | situations.before(dials))
            for step in map(situations.full, steps):
                self.assertLessEqual(situations.rough_seconds(step), situations.MOST_SECONDS * 1.01)
                self.assertLess(step["files"] * step["file_kb"] / 1024
                                + step["large_files"] * situations.LARGE_MB,
                                1.1 * situations.MOST_MB)
            self.assertEqual(situations.repair(dials), dials)
            self.assertTrue(situations.words(dials).endswith("."))
            for _, option in situations.simpler(dials):
                self.assertNotEqual(option, dials)
        self.assertGreater(repeated, 10)

    def test_places_are_judged_only_where_they_can_be(self):
        def place(name):
            situation = situations.Situation(name, name, {"files": 10, "place": name})
            return situation.possible(real=False), situation.possible(real=True)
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
                 "serves 8 at once. After 4 s it serves 2 at once."),
                ({"files": 1500, "at_once": 8, "link_mb_s": 40, "jitter": 0.7,
                  "change": {"at_s": 0, "by": 0.5, "for_s": 3, "of": "capacity"}},
                 "Update 1,500 files of 4 KB from a network mount. It takes 10 ms a request, "
                 "serves 8 at once and sends 40 MB/s. Request times vary by about 70%. At first it "
                 "serves 4 at once and sends 20 MB/s for 3 s."),
                ({"files": 100, "place": "nfs", "slow": "both", "link_mb_s": 100},
                 "Update 100 files of 4 KB from one NFS directory to another. The server is 10 ms "
                 "away and sends 100 MB/s."),
                ({"files": 100, "place": "memory", "cpus": 2},
                 "Update 100 files of 4 KB from memory to memory. The machine has 2 CPUs."),
                ({"files": 100, "crowd": [16, 0.5], "place": "disk", "slow": "destination",
                  "new": True, "change": {"at_s": 0, "by": 0, "for_s": 2}},
                 "Copy 100 files of 4 KB to a local disk. It takes 10 ms a request and is fastest "
                 "with 16 at once, losing 50% of its speed with every doubling. At first it stops "
                 "responding for 2 s."),
                ({"files": 0, "large_files": 2, "place": "ssh", "slow": "destination",
                  "request_ms": 50, "link_mb_s": 12, "memory_gb": 4, "earlier": {"copies": 2}},
                 "Update 2 files of 64 MB to a server over SSH. It is 50 ms away and sends "
                 "12 MB/s. The machine has 4 GB of free memory. 2 copies just like it ran "
                 "before."),
                ({"files": 300, "place": "disk", "crowd": [24, 0.5],
                  "earlier": {"copies": 2, "files": 8000, "request_ms": 5, "at_once": 16,
                              "crowd": None}},
                 "Update 300 files of 4 KB from a local disk. It takes 10 ms a request and is "
                 "fastest with 24 at once, losing 50% of its speed with every doubling. 2 copies "
                 "of 8,000 files of 4 KB ran before it had these limits, at 5 ms a request and 16 "
                 "at once.")):
            self.assertEqual(situations.words(dials), sentence)

    def test_draws_meet_a_change_at_slightly_different_times(self):
        change = {"at_s": 4, "by": 0, "for_s": 2}
        situation = situations.Situation("one", "One", {"files": 10, "change": change})
        self.assertEqual(situation.moments(1), [4, 6])
        starts = [situation.moments(draw)[0] for draw in range(2, 10)]
        self.assertTrue(all(3.5 <= at <= 4.5 for at in starts))
        # They spread: no two are within 30 ms, and some are on either side.
        self.assertTrue(all(b - a > 0.03 for a, b in zip(sorted(starts), sorted(starts)[1:])))
        self.assertTrue(min(starts) < 3.7 and max(starts) > 4.3)
        for draw in range(1, 10):
            start, end = situation.moments(draw)
            self.assertAlmostEqual(end - start, 2)
            schedule = situation.cases(draw, None)[0]["source"]["schedule"]
            self.assertAlmostEqual(schedule[0]["at_s"], start)
            self.assertAlmostEqual(schedule[1]["at_s"], end)
        # A change from the start stays there, and an early one stays after it.
        self.assertEqual(situations.moved([0, 3], 5)[0], 0)
        self.assertGreater(min(situations.moved([0.2], draw)[0] for draw in range(1, 10)), 0.09)
        self.assertEqual(evaluate.draws_of(situation, 3), 9)
        self.assertEqual(evaluate.draws_of(situations.Situation("", "", {"files": 10}), 3), 3)

    def test_earlier_copies_can_differ(self):
        steps = situations.cases({"files": 300, "place": "disk", "at_once": 8, "earlier": {
            "copies": 2, "files": 8000, "request_ms": 5, "at_once": None}}, 1, None)
        self.assertEqual([step["files"]["groups"][0][0] for step in steps], [8000, 8000, 300])
        self.assertEqual([step["source"]["latency_ms"] for step in steps], [5, 5, 10])
        self.assertEqual([step["source"].get("channels") for step in steps], [None, None, 8])

    def test_timing_given_to_the_guest_matches_the_dials(self):
        dials = situations.full({"request_ms": 20, "crowd": [16, 0.5]})
        place = situations.volume(dials, 1, 1)
        # The guest reads counts as integers. A pause stops everything.
        pause = {"at_s": 1, "by": 0, "for_s": 2, "of": "capacity"}
        paused = situations.volume(situations.full({"at_once": 8.0, "change": pause}), 1, 1)
        self.assertEqual(json.dumps(paused["channels"]), "8")
        self.assertEqual(paused["schedule"][0], {"at_s": 1, "speed": 0, "shared_speed": 0})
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
            took = took if isinstance(took, list) else [took] * draws
            runs += [result(time) for time in took[len(runs):draws]]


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
        self.assertEqual({count: len(found) for count, found in runs.results["one"].items()},
                         {count: 3 if count == 16 else 1
                          for count in (*judge.FIXED, 11, 13, 19, 23)})

    def test_a_copy_that_fell_back_from_tcp_is_not_passed_off_as_one_over_tcp(self):
        class Tunnel:
            automatic = fixed = over = ["Local", "EncryptedTcp"]
            hangs = ()

            def run(self, copies, _label):
                def one(copy, automatic):
                    if copy.build.name in self.hangs and automatic:
                        return STOPPED
                    transports = self.automatic if automatic else self.fixed
                    return result(9 if automatic else 3) | {"trace": {
                        "start": None, "transports": transports, "workers": [], "decisions": []}}
                return [one(copy, "workers=" not in copy.cases[-1]["arguments"][-1])
                        for copy in copies]
        base, new = machine.Build("base", "", None), machine.Build("new", "", None)
        dials = {"files": 10, "place": "tcp", "link_mb_s": 10}
        situation = situations.Situation("one", "One", dials)
        self.assertEqual(len(evaluate.compare(Tunnel(), [situation], 1, base, None)), 1)
        self.assertAlmostEqual(
            Hunt(evaluate.Runs(Tunnel(), base), None).measure([dials])[0], 3)
        self.assertTrue(evaluate.strayed(situation, [result(3)]))
        for Tunnel.automatic, Tunnel.fixed in ((["Ssh", "Local"], Tunnel.over),
                                               (Tunnel.over, ["Ssh", "Local"])):
            with self.assertRaisesRegex(ToolError, "nothing shows that the data went over TCP"):
                evaluate.compare(Tunnel(), [situation], 1, base, None)
            self.assertEqual(Hunt(evaluate.Runs(Tunnel(), base), None).measure([dials]), [0])
        # A change that hangs is a result, though it cannot say how it went.
        Tunnel.automatic = Tunnel.fixed = Tunnel.over
        Tunnel.hangs = ("new",)
        judged, = evaluate.compare(Tunnel(), [situation], 1, base, new)
        self.assertEqual(report.in_words(judged["change"]), "stopped at the time limit")
        self.assertGreater(Hunt(evaluate.Runs(Tunnel(), base, new), None).measure([dials])[0], 300)

    def test_a_situation_no_fixed_count_can_finish_is_refused(self):
        class Tunnel:
            def run(self, copies, _label):
                return [STOPPED if copy.cases[-1]["files"]["seed"] in self.stops else result(9)
                        for copy in copies]
        situation = situations.Situation("one", "One", {"files": 10})
        # In the first draw, or in a later one that only the best count gets.
        for Tunnel.stops in ([1], [2]):
            with self.assertRaisesRegex(ToolError, "too slow to judge"):
                evaluate.compare(Tunnel(), [situation], 2, machine.Build("base", "", None), None)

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

    def test_simplifying_ends_when_a_copy_kept_affordable_gets_no_simpler(self):
        # Each of these went back and forth between two numbers of files.
        def rule(dials, build):
            hit = (dials["slow"] == "both" and dials["request_ms"] > 50
                   or dials["slow"] == "destination" and dials["requests_per_s"])
            return 20 if build == "new" and hit else 10
        for dials in ({"files": 1700, "request_ms": 74, "slow": "both"},
                      {"files": 1300, "request_ms": 10, "slow": "destination",
                       "requests_per_s": 270}):
            hunt = Hunt(FakeRuns(rule), random.Random(3))
            hunt.seen["one"] = (2.0, dials)
            self.assertEqual(len(hunt.finds(1)), 1)

    def test_a_build_alone_is_held_against_one_count_for_all_draws(self):
        # Another count is best in every draw, but none is over all of them.
        times = {8: [8, 16, 16], 32: [16, 8, 16], 128: [16, 16, 8]}
        runs = FakeRuns(lambda dials, arm: times.get(arm, [12, 12, 12]))
        runs.new = None
        self.assertEqual(Hunt(runs, None).measure([{"files": 10}], draws=3), [0])

    def test_a_find_that_was_stopped_is_at_least_that_much_slower(self):
        class Runs(FakeRuns):
            def add(self, wanted, label):
                super().add(wanted, label)
                for found in self.results.values():
                    found["new"] = [STOPPED] * len(found.get("new", []))
        hunt = Hunt(Runs(lambda dials, build: 10), random.Random(3))
        hunt.explore(rounds=1, width=8)
        finds = hunt.finds(1)
        self.assertTrue(finds[0].stopped)
        self.assertIn("1. Over 300.0× as long as before the change", report.finds(finds, True))

    def test_nothing_is_held_against_a_copy_that_was_stopped(self):
        dials = {"files": 10}
        ran = {"base": [result(10)] * 2 + [STOPPED], "new": [result(20)] * 2 + [STOPPED],
               8: [result(0.1)] * 2 + [STOPPED], 32: [result(10)] * 3, 128: [STOPPED] * 3}
        for new, ratio in ((None, 300 ** (1 / 3)), (machine.Build("new", "", None), 0)):
            runs = evaluate.Runs(None, machine.Build("base", "", None), new)
            runs.add = lambda _wanted, _label: None
            runs.results = {json.dumps(dials): ran}
            self.assertAlmostEqual(Hunt(runs, None).measure([dials], draws=3)[0], ratio)

    def test_finds_of_different_kinds_are_kept_apart(self):
        kinds = [{"place": "nfs"}, {"place": "ssh"}, {"slow": "both"}, {"slow": "destination"},
                 *({"change": {"at_s": 1, "by": by, "for_s": 1}} for by in (0, 0.5, 2))]
        hunt = Hunt(None, None)
        hunt.seen = {number: (2.0, {"files": number} | kind)
                     for number, kind in enumerate(kinds * 2)}
        self.assertEqual(len(hunt.worst(100, each=1)), len(kinds))
        self.assertEqual(hunt.worst(0), [])

    def test_reports_nothing_when_builds_do_not_differ(self):
        hunt = Hunt(FakeRuns(lambda dials, build: 10), random.Random(3))
        hunt.explore(rounds=2, width=20)
        self.assertEqual(hunt.finds(3), [])


class Simulator(unittest.TestCase):
    def test_its_cases_reach_the_guest_as_they_are(self):
        steps = simulator.find("stale-low").cases(1, None)
        self.assertEqual([step["source"]["rules"].get("slots") for step in steps], [24, None, None])
        self.assertEqual(steps[0]["source"]["rules"], {
            "each_us": 150_000, "jitter_pct": 15, "slots": 24, "contention_pct": 60, "draw": 0})
        # A fixed count learns nothing from earlier copies.
        self.assertEqual(len(simulator.find("stale-low").cases(1, 8)), 1)
        step, = simulator.find("both-slow").cases(3, 8)
        self.assertEqual(step["destination"], {
            "rules": {"each_us": 120_000, "jitter_pct": 15, "slots": 32, "draw": 1}, "seed": 3,
            "disk": 2})
        self.assertEqual(step["arguments"][-1], "workers=8")
        # Memory, where only syq itself takes time.
        self.assertEqual(simulator.storage({"files": 4, "sizes": [1], "write_us": 100,
                                            "write_slots": 64, "read_us": 200}, 1), (None, None))
        self.assertEqual([simulator.find("warm").possible(real) for real in (False, True)],
                         [False, True])

    def test_any_copy_of_a_case_can_count(self):
        whole = simulator.find("stale-high")
        self.assertEqual(simulator.find("stale-high/3").copies, whole.copies)
        second = simulator.find("stale-high/2")
        self.assertEqual((second.name, second.title),
                         ("sim:stale-high/2", "Stale high, copy 2 (simulator's)"))
        self.assertEqual(second.copies, whole.copies[:2])
        self.assertTrue(second.sentence().startswith("2 copies, the last of which counts. Copy 1: "))
        # Back on the storage that the history was first learned from.
        back = simulator.find("stale-high/2,independent")
        self.assertEqual(back.copies, whole.copies[:2] + whole.copies[:1])
        self.assertEqual(back.title, "Stale high, copy 2, then independent (simulator's)")
        for name in ("stale-high/4", "stale-high/0", "stale-high/x", "stale-high/", "random-1/2"):
            for whole in (name, "independent," + name):
                with self.assertRaisesRegex(ToolError, "no case " + name):
                    simulator.find(whole)

    def test_sizes_come_in_turn(self):
        files = simulator.find("mixed").cases(1, 8)[0]["files"]
        self.assertEqual(files["in_turn"], [1024, 4096, 32768, 65536])
        self.assertEqual(files["groups"], [[512, size] for size in files["in_turn"]])

    def test_its_sentences_say_what_is_run(self):
        self.assertEqual(simulator.find("reopened").sentence(),
                         "Update 8,192 files of 4 KB. Reading one takes 125 ms, give or take 10%, "
                         "with 32 at once. After 4.5 s it reads 128 at once. When as many again "
                         "wait, each takes 50% longer.")
        # Also when nothing has to wait until a change.
        self.assertIn(". After 1.4 s it reads 12 at once. When as many again wait, each takes 25% "
                      "longer.", simulator.find("loss").sentence())
        self.assertEqual(simulator.find("both-slow").sentence(),
                         "Update 8,192 files of 4 KB. Reading one takes 85 ms, give or take 15%. "
                         "Writing one takes 120 ms, give or take 15%, with 32 at once.")
        self.assertIn(". Writing one takes 35 ms.", simulator.find("balanced-short").sentence())
        self.assertIn("Copy 3: the same again.", simulator.find("stale-high").sentence())
        self.assertIn("Reading stops 7 times, first for 0.4 s after 0.9 s.",
                      simulator.find("intermittent").sentence())
        for number in range(1, 200):
            simulator.find(f"random-{number}").sentence()

    def test_a_case_of_new_files_starts_without_a_destination(self):
        both = simulator.find("first-then-update")
        self.assertEqual([copy["update"] for copy in both.cases(1, None)], [False, True])
        self.assertIn("Copy 1: Copy 4,096 files of 4 KB. ", both.sentence())
        self.assertIn("Copy 2: Update 4,096 files of 4 KB. ", both.sentence())

    def test_what_only_the_simulator_can_do_is_refused(self):
        for name, part in (("ssh-setup", "ssh"), ("scan-gap", "scan_us"),
                           ("slow-setup", "setup_us"), ("nowhere", "no case"),
                           ("random-x", "no case")):
            with self.assertRaisesRegex(ToolError, part):
                simulator.find(name)

    def test_draws_move_its_pauses_and_changes_together(self):
        case = simulator.find("random-4617")
        self.assertEqual(case.moments(1), [4.212375, 5.55259, 7.03021])
        for draw in (2, 3):
            rules = case.cases(draw, None)[0]["source"]["rules"]
            by = rules["change"][0] - 4_212_375
            self.assertTrue(20_000 < abs(by) <= 500_000)
            self.assertEqual(rules["stalls"], [[5_552_590 + by, 7_030_210 + by]])
            self.assertEqual(rules["change"][1], 191)
        # What holds from the start still does.
        held = simulator.shifted({"stalls": [[0, 2_000_000], [3_000_000, 4_000_000]]}, 2)["stalls"]
        self.assertEqual(held[0][0], 0)
        self.assertEqual(held[1][1] - held[1][0], 1_000_000)
        self.assertNotEqual(held[1][0], 3_000_000)

    def test_the_scout_judges_every_case(self):
        kept = {"base": {f"random-{number}": {"1": 10, "2": 10, "3": 10} for number in range(1, 5)},
                "new": {"random-1": {"1": 12, "2": 12, "3": 12}, "random-2": {"1": 5, "2": 5, "3": 5},
                        # Faster in most rounds, and much slower in one.
                        "random-3": {"3": 15, "1": 8, "2": 8},
                        "random-4": {"1": 10.2, "2": 10.2, "3": 10.2}}}
        base, new, program = (machine.Build(name, name[:9], Path(name), commit)
                              for name, commit in (("base", "b"), ("new", "n"), ("file", None)))
        with mock.patch.object(simulator, "simulate", lambda build, *_: kept[build.name]), \
                mock.patch.object(machine, "git", return_value=""):
            tried = simulator.scout((base, new), 3)
            self.assertEqual([change["verdict"] for change in tried.values()],
                             ["worse", "better", "mixed", "same"])
            self.assertEqual(tried["sim:random-3"]["ratios"], [0.8, 0.8, 1.5])
            with self.assertRaisesRegex(ToolError, "no difference at all"):
                simulator.scout((base, base), 3)
            with self.assertRaisesRegex(ToolError, "file is a program"):
                simulator.scout((base, program), 3)

    def test_one_weakness_does_not_hide_the_others(self):
        def case(name, **costs):
            return simulator.Simulated(name, name, [{"files": 9, "sizes": [1], "read_us": 9000} | costs])
        cases = [case("reading"), case("again", read_us=8000, jitter_pct=9), case("few", read_slots=8),
                 case("crowded", read_slots=9, contention_pct=50), case("fewer", change=[1, 9]),
                 case("fewer still", read_slots=8, change=[1, 4]),
                 case("more", read_slots=8, change=[1, 9]), case("writing", write_us=9000),
                 case("fast writing", write_us=100, write_slots=9)]
        self.assertEqual([one.name for one in simulator.different(cases)],
                         ["reading", "few", "fewer", "fewer still", "more", "writing"])

    def test_a_simulator_that_changed_does_not_scout(self):
        """Its times would differ for more reasons than the tuner."""
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(machine, "ROOT", Path(directory)), \
                mock.patch.object(simulator, "simulate", lambda build, *_: {
                    "random-1": {"1": len(build.name)}}):
            def git(*arguments):
                output("git", "-C", directory, "-c", "user.name=x", "-c", "user.email=x", *arguments)

            def commit(name, **files):
                for file, text in files.items():
                    path = Path(directory, {"cases": simulator.MODEL[1], "rules": simulator.MODEL[-1],
                                            "tuner": "crates/syq-tune/src/lib.rs"}[file])
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
                git("add", ".")
                git("commit", "-qm", name)
                return machine.Build(name, "", Path(name), machine.git("rev-parse", "HEAD"))
            git("init", "-q")
            before = commit("before", cases="1", rules="1", tuner="1")
            tuned = commit("tuned", tuner="2")
            self.assertEqual(list(simulator.scout((before, tuned), 1)), ["sim:random-1"])
            for file in ("rules", "cases"):
                changed = commit("changed", **{file: "2"})
                # The guest and the names follow this checkout, so two builds
                # that agree with each other are not enough.
                for builds in ((tuned, changed), (before, tuned)):
                    with self.assertRaisesRegex(ToolError, "not this checkout's"):
                        simulator.scout(builds, 1)
                commit("back", **{file: "1"})

    def test_real_copies_check_what_the_scout_found(self):
        class Runs(FakeRuns):
            def add(self, wanted, _label):
                for situation, build, draws in wanted:
                    slow = build.name == "new" and situation.name == "sim:random-5015"
                    self.of(situation, build).extend([result(20 if slow else 10)] * draws)
        runs = Runs(None)
        slow, fine, quiet = map(simulator.find, ("random-5015", "random-42", "random-43"))
        changes = evaluate.changes(runs, [slow, fine, quiet], 3)
        self.assertEqual(len(runs.of(slow, runs.new)), 9)
        tried = {situation.name: judge.compare([result(10)] * 3, [result(time) for time in after])
                 for situation, after in ((slow, [17] * 3), (fine, [10, 10, 13]), (quiet, [5] * 3))}
        text = report.scouted(tried, True, [slow, fine], [quiet], changes, runs)
        self.assertIn("The simulator tried 3 of the simulator's situations. Faster in 1 situations, "
                      "slower in 1, slower in some draws of 1, no real difference in 0.", text)
        self.assertRegex(text, r"sim:random-5015 +10\.0 s +→ +20\.0 s +2\.0× as long +"
                               r"simulator: 1\.70× as long")
        self.assertRegex(text, r"sim:random-42 +10\.0 s +→ +10\.0 s +no real difference +"
                               r"simulator: 1\.30× as long at worst, over 10% slower in 1 of 3 draws")
        self.assertIn("of 1 others, one of each kind, in which it saw no loss: slower in none.", text)
        # Only the one that is really slower is described.
        self.assertEqual(text.count("Update "), 1)
        # What the simulator missed is shown beside what it said.
        text = report.scouted(tried, True, [], [slow], changes, runs)
        self.assertRegex(text, r"(?s)saw no loss: slower in 1\.\n +sim:random-5015 .*simulator: ")

    def scouting(self, slow, **scout):
        """What a scout says, and which situations it ran real copies of. The
        new build takes the times in `slow`, and 10 s wherever that ends."""
        class Runs(FakeRuns):
            def add(self, wanted, _label):
                for situation, build, draws in wanted:
                    times = slow.get(situation.name, []) if build.name == "new" else []
                    runs = self.of(situation, build)
                    runs += [result(time) for time in (times + [10] * draws)[len(runs):draws]]
        runs = Runs(None)
        with (mock.patch.object(simulator, "scout", **scout),
              contextlib.redirect_stdout(io.StringIO()) as said):
            command_line().scout(runs, argparse.Namespace(scout=1000, width=4, finds=2))
        return said.getvalue(), list(runs.results)

    def test_the_wind_tunnel_scouts_when_the_simulator_cannot(self):
        # One draw of one case is much slower, and another case a little.
        text, _ = self.scouting({"sim:random-4": [10, 10, 25], "sim:random-2": [13] * 9},
                                side_effect=ToolError("no such thing"))
        self.assertIn("The simulator cannot scout this change: no such thing", text)
        self.assertIn("The wind tunnel tried 4 of the simulator's situations. Faster in 0", text)
        found = [line.split()[0] for line in text.splitlines() if "→" in line]
        self.assertEqual(found, ["sim:random-4", "sim:random-2"])
        self.assertNotIn("simulator:", text)

    def test_what_the_simulator_does_not_flag_is_checked_too(self):
        def took(number):
            # Case 2 is faster on the whole, and still slower in one round.
            return {1: [20] * 3, 2: [8, 8, 12]}.get(number, [10] * 3)
        tried = {f"sim:random-{number}": judge.compare(
            [result(10)] * 3, [result(time) for time in took(number)]) for number in range(1, 40)}
        self.assertEqual(tried["sim:random-2"]["verdict"], "better")
        flagged = simulator.different(map(simulator.find, ("random-1", "random-2")))
        others = simulator.different(simulator.find(f"random-{number}") for number in range(3, 40))
        text, ran = self.scouting({others[1].name: [15] * 9}, return_value=tried)
        # The first of each kind by number, whatever comes of them.
        self.assertEqual(ran, [one.name for one in [*flagged, *others[:4]]])
        self.assertIn("Real copies of 4 others, one of each kind, in which it saw no loss: slower in "
                      "1.", text)
        self.assertRegex(text, others[1].name + r" .*1\.50× as long  simulator: no real difference")


class Machines(unittest.TestCase):
    @unittest.skipUnless(shutil.which("setpriv"), "the wind tunnel needs Linux")
    def test_none_outlives_a_run_that_was_killed(self):
        """Neither one that runs already nor one that is only just starting."""
        code = """
import sys, threading
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from wind_tunnel import machine, situations
machine.WORK = Path(sys.argv[2])
tunnel = object.__new__(machine.Tunnel)
tunnel.__dict__.update(real=True, preload="", processes=set(), stopping=False, lock=threading.Lock())
tunnel._command = lambda *_: ["sh", "-c", 'echo $$ > "$0.new"; mv "$0.new" "$0"; exec sleep 300',
                              sys.argv[2] + "/running"]
tunnel._run(machine.Copy(machine.Build("x", "", Path("x")), situations.cases({"files": 10}, 1, 8)))
"""
        def until(condition):
            limit = time.monotonic() + 30
            while not condition():
                self.assertLess(time.monotonic(), limit)
                time.sleep(0.01)

        def ended(pid):
            try:
                stat = Path("/proc", pid, "stat").read_text(encoding="ascii")
            except (FileNotFoundError, ProcessLookupError):
                return True
            return stat.rpartition(")")[2].split()[0] == "Z"
        for when in ("running", "starting"):
            with self.subTest(when), tempfile.TemporaryDirectory() as directory:
                pid, go_on = Path(directory, when), Path(directory, "go-on")
                # Holds the start back before the system is told to end it.
                slow = Path(directory, "bin", "setpriv")
                slow.parent.mkdir()
                slow.write_text(f"""#!/bin/sh
echo $$ > '{directory}/starting.new'; mv '{directory}/starting.new' '{directory}/starting'
while [ ! -e '{go_on}' ]; do sleep 0.01; [ -d '{directory}' ] || exit 1; done
exec '{shutil.which("setpriv")}' "$@"
""", encoding="utf-8")
                slow.chmod(0o755)
                if when == "running":
                    go_on.touch()
                path = f"{slow.parent}{os.pathsep}{os.environ['PATH']}"
                with subprocess.Popen([sys.executable, "-c", code, str(support.SCRIPTS), directory],
                                      env=os.environ | {"PATH": path}) as run:
                    try:
                        until(lambda: pid.exists() or run.poll() is not None)
                    finally:
                        run.kill()
                go_on.touch()
                machine_pid = pid.read_text(encoding="ascii").strip()
                try:
                    until(lambda: ended(machine_pid))
                finally:
                    if not ended(machine_pid):
                        os.kill(int(machine_pid), signal.SIGKILL)


class Builds(unittest.TestCase):
    def test_a_copy_that_went_wrong_is_tried_again(self):
        """A server that did not start once must not fail every later run."""
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(machine, "WORK", Path(directory)):
            tunnel = object.__new__(machine.Tunnel)
            tunnel.__dict__.update(real=False, jobs=1, digest=[], processes=set(), stopping=False,
                                   lock=threading.Lock())
            copies = [machine.Copy(machine.Build("x", "", Path("x")),
                                   situations.cases({"files": 10}, 1, 8))]
            for outcome, kept in (({"error": "no machine"}, False),
                                  ({"correct": False, "failure": {"timed_out": False}}, False),
                                  (STOPPED, True), (result(3), True)):
                with (mock.patch.object(tunnel, "_run", return_value=outcome) as ran,
                      mock.patch.object(machine, "progress")):
                    for _ in range(2):
                        self.assertEqual(tunnel.run(copies), [outcome])
                self.assertEqual(ran.call_count, 1 if kept else 2, msg=outcome)
                machine.keep(outcome, Path(directory) / "results" / f"{tunnel._key(copies[0])}.json")
                with (mock.patch.object(tunnel, "_run", return_value=result(3)) as ran,
                      mock.patch.object(machine, "progress")):
                    self.assertEqual(tunnel.run(copies), [outcome if kept else result(3)])
                for path in Path(directory).rglob("*.json"):
                    path.unlink()

    def test_an_executable_is_kept_as_it_was(self):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory, "syq")
            program.write_text("one", encoding="utf-8")
            program.chmod(0o755)
            with mock.patch.object(machine, "WORK", Path(directory, "work")):
                source = machine.source_of(str(program))
                program.write_text("two", encoding="utf-8")
                for release in (False, True):
                    build = machine.build(str(program), source, release)
                    self.assertEqual(build.program.read_text(encoding="utf-8"), "one")
                self.assertNotEqual(machine.source_of(str(program)), source)

    def test_unchanged_edits_stand_for_one_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                return output("git", "-C", directory, "-c", "user.name=a", "-c", "user.email=b",
                              *args).strip()
            git("init", "-q")
            file = Path(directory, "file")
            file.write_text("one", encoding="utf-8")
            git("add", "file")
            git("commit", "-q", "-m", "first")
            with mock.patch.object(machine, "ROOT", Path(directory)):
                self.assertEqual(machine.source_of("worktree"), git("rev-parse", "HEAD"))
                file.write_text("two", encoding="utf-8")
                commit = machine.source_of("worktree")
                self.assertEqual(git("show", f"{commit}:file"), "two")
                git("stash", "create")
                os.utime(file, (1, 1))
                self.assertEqual(machine.source_of("worktree"), commit)
                with self.assertRaisesRegex(ToolError, "neither a Git revision"):
                    machine.source_of("no-such-branch")

    def test_tree_digest_ignores_commits_outside_binary_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                return output("git", "-C", directory, "-c", "user.name=a", "-c", "user.email=b",
                              *args).strip()
            git("init", "-q")
            Path(directory, "src").mkdir()
            Path(directory, "src/main.rs").write_text("fn main() {}\n", encoding="utf-8")
            Path(directory, "README.md").write_text("one\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "first")
            first = git("rev-parse", "HEAD")
            Path(directory, "README.md").write_text("two\n", encoding="utf-8")
            git("commit", "-qam", "docs only")
            docs = git("rev-parse", "HEAD")
            Path(directory, "src/main.rs").write_text("fn main() { let _ = 1; }\n", encoding="utf-8")
            git("commit", "-qam", "code change")
            code = git("rev-parse", "HEAD")
            with mock.patch.object(machine, "ROOT", Path(directory)):
                d_first = machine.tree_digest(first, machine.BINARY_INPUTS)
                d_docs = machine.tree_digest(docs, machine.BINARY_INPUTS)
                d_code = machine.tree_digest(code, machine.BINARY_INPUTS)
            self.assertEqual(len(d_first), 40)
            self.assertEqual(d_first, d_docs)
            self.assertNotEqual(d_first, d_code)

    def test_cache_directory_uses_shared_env_or_xdg_cache(self):
        with mock.patch.dict(os.environ, {"SYQ_WIND_TUNNEL_CACHE": "/custom/wt"}, clear=False):
            self.assertEqual(machine.cache_directory(), Path("/custom/wt"))
        with mock.patch.dict(os.environ, {"SYQ_WIND_TUNNEL_CACHE": "relative/wt"}, clear=False):
            self.assertTrue(machine.cache_directory().is_absolute())
            self.assertEqual(machine.cache_directory(), Path("relative/wt").resolve())
        env = {k: v for k, v in os.environ.items() if k != "SYQ_WIND_TUNNEL_CACHE"}
        env["XDG_CACHE_HOME"] = "/xdg/cache"
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(machine.cache_directory(), Path("/xdg/cache/syq/wind-tunnel"))

    def test_compare_no_sweep_skips_fixed_counts_and_reports_changes(self):
        ran = []

        class Tunnel:
            def __init__(self, jobs=None, real=False):
                self.jobs, self.real = jobs, real

            def run(self, copies, _label):
                for copy in copies:
                    ran.append((copy.build.name, copy.cases[-1]["arguments"]))
                return [result(10 if copy.build.name == "old" else 20) for copy in copies]

        def build(name, _source, release=False):
            return machine.Build(name, name, Path(f"{name}-{release}"))

        cli = command_line()
        options = argparse.Namespace(only=["far"], build="new", base="old", draws=1, jobs=2,
                                     html=None, no_sweep=True)
        with (mock.patch.multiple(machine, Tunnel=Tunnel, build=build, source_of=str,
                                  WORK=Path("/var/tmp/wt")),
              contextlib.redirect_stdout(io.StringIO()) as said):
            cli.compare(options)
        self.assertEqual(len(ran), 2)
        self.assertTrue(all("workers=" not in args[-1] for _, args in ran))
        self.assertIn("Slower in 1", said.getvalue())
        self.assertNotIn("best fixed count", said.getvalue())
        with mock.patch.multiple(machine, Tunnel=Tunnel, build=build, source_of=str,
                                 WORK=Path("/var/tmp/wt")):
            with self.assertRaisesRegex(ToolError, "omit --no-sweep"):
                cli.compare(argparse.Namespace(**(vars(options) | {"html": "out.html"})))
            with self.assertRaisesRegex(ToolError, "two different builds"):
                cli.compare(argparse.Namespace(**(vars(options) | {"base": "new"})))
        with (mock.patch.object(machine, "build", side_effect=AssertionError("should not build")),
              mock.patch.object(machine, "source_of", str)):
            with self.assertRaisesRegex(ToolError, "omit --no-sweep"):
                cli.compare(argparse.Namespace(**(vars(options) | {"html": "out.html"})))
            with mock.patch.object(machine, "WORK", Path("/tmp/wt")):
                with self.assertRaisesRegex(ToolError, "SYQ_WIND_TUNNEL_CACHE"):
                    cli.compare(options)
        with tempfile.TemporaryDirectory() as directory:
            html = Path(directory) / "missing-parent/report.html"
            with (mock.patch.multiple(machine, Tunnel=Tunnel, build=build, source_of=str,
                                      WORK=Path("/var/tmp/wt")),
                  contextlib.redirect_stdout(io.StringIO())):
                cli.compare(argparse.Namespace(only=["far"], build="new", base="old", draws=1,
                                               jobs=2, html=str(html), no_sweep=False))
            self.assertTrue(html.is_file())

    def test_guest_visible_rejects_masked_directories(self):
        for bad in ("/tmp/wt", "/root/.cache/syq", "/run/wt", "/proc/self", "/sys/fs"):
            with self.assertRaisesRegex(ToolError, "SYQ_WIND_TUNNEL_CACHE"):
                machine.require_guest_visible(bad, "wind-tunnel cache")
        machine.require_guest_visible("/var/tmp/wt", "wind-tunnel cache")
        with tempfile.TemporaryDirectory() as directory:
            real_tmp = Path(directory) / "private-tmp"
            real_tmp.mkdir()
            link_tmp = Path(directory) / "tmp-link"
            link_tmp.symlink_to(real_tmp)
            with mock.patch.object(machine, "GUEST_MASKED", (link_tmp,)):
                with self.assertRaisesRegex(ToolError, "SYQ_WIND_TUNNEL_CACHE"):
                    machine.require_guest_visible(link_tmp / "wt", "wind-tunnel cache")

    def test_build_recipe_includes_toolchain_and_build_script_env(self):
        seen = []

        def fake_rustc(compiler, tc, _path):
            seen.append((compiler, tc))
            return f"{compiler} {tc}"

        with mock.patch.object(machine, "_rustc_version", side_effect=fake_rustc):
            with mock.patch.dict(os.environ, {}, clear=True):
                plain = machine.build_recipe(release=False)
            with mock.patch.dict(os.environ, {"RUSTUP_TOOLCHAIN": "nightly"}, clear=True):
                nightly = machine.build_recipe(release=False)
            with mock.patch.dict(os.environ, {"CARGO_BUILD_RUSTC": "/alt/rustc"}, clear=True):
                alt_compiler = machine.build_recipe(release=False)
            with mock.patch.dict(os.environ, {"LIBSQLITE3_FLAGS": "-DFOO"}, clear=True):
                sqlite_flags = machine.build_recipe(release=False)
            with mock.patch.dict(os.environ, {"SYQ_RELEASE_BUILD": "1"}, clear=True):
                release_flag = machine.build_recipe(release=False)
        self.assertEqual(len({plain, nightly, alt_compiler, sqlite_flags, release_flag}), 5)
        self.assertIn(("/alt/rustc", None), seen)

    def test_binary_inputs_match_build_rs(self):
        text = (machine.ROOT / "build.rs").read_text(encoding="utf-8")
        block = text.split("const BINARY_INPUTS: &[&str] = &[", 1)[1].split("];", 1)[0]
        from_rust = tuple(line.strip().strip('",') for line in block.splitlines()
                          if line.strip().startswith('"'))
        self.assertEqual(machine.BINARY_INPUTS, from_rust)

    def test_guest_reuses_cached_binaries_and_isolates_cargo_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "checkout"
            work = Path(directory) / "cache"
            (root / "tests/wind-tunnel/src").mkdir(parents=True)
            (root / "tests/wind-tunnel/Cargo.toml").write_text("[package]\nname='g'\n", encoding="utf-8")
            (root / "tests/wind-tunnel/Cargo.lock").write_text("", encoding="utf-8")
            (root / "tests/wind-tunnel/src/main.rs").write_text("fn main() {}\n", encoding="utf-8")
            built_targets = []

            def fake_cargo(*args, cwd=None, env=None, **_kwargs):
                target = Path(env["CARGO_TARGET_DIR"])
                built_targets.append((target, cwd))
                (target / "release").mkdir(parents=True, exist_ok=True)
                (target / "release/wind-tunnel").write_bytes(b"guest-bin")
                (target / "release/libwind_tunnel_preload.so").write_bytes(b"preload-so")
                return ""

            with (mock.patch.multiple(machine, ROOT=root, GUEST=root / "tests/wind-tunnel", WORK=work),
                  mock.patch.object(machine, "_rustc_version", return_value="rustc 1.94.1"),
                  mock.patch.object(machine, "output", side_effect=fake_cargo)):
                first = machine.guest()
                second = machine.guest()
            self.assertEqual(first, second)
            self.assertEqual(built_targets, [(root / "target/wind-tunnel/guest", root)])
            self.assertTrue((root / "target/wind-tunnel/guest.lock").exists())
            self.assertTrue(all(path.is_relative_to(work / "guest") for path in first))


class CommandLine(unittest.TestCase):
    def test_situations_that_cannot_be_run_are_refused_by_name(self):
        choose = command_line().choose
        self.assertEqual([one.name for one in choose(["far", "again", "far"])], ["far", "again"])
        self.assertEqual(choose(["{'files': 5}"])[0].dials, {"files": 5})
        for names, real, complaint in ((["fast-small"], False, "only `real`"),
                                       (["nfs-far"], True, "second machine"),
                                       (["nowhere"], False, "no situation named"),
                                       (["{'flies': 3}"], False, "no such dial"),
                                       (["{'files'"], False, "cannot run"),
                                       (["{1, 2}"], False, "cannot run")):
            with self.assertRaisesRegex(ToolError, complaint):
                choose(names, real)
        names = {one.name for real in (False, True) for one in choose([], real)}
        self.assertEqual(names, {one.name for one in (*situations.KNOWN, *simulator.known())})
        self.assertEqual(choose(["sim:random-42"])[0].name, "sim:random-42")
        with self.assertRaisesRegex(ToolError, "no case nowhere"):
            choose(["sim:nowhere"])


    def test_copies_that_only_compute_run_alone(self):
        ran = []

        class Tunnel:
            def __init__(self, jobs=None, real=False):
                self.jobs, self.real = jobs, real

            def run(self, copies, _label):
                ran.extend((self.real, self.jobs, copy.cases[-1]["source"] is None)
                           for copy in copies)
                return [result(3)] * len(copies)

        def build(name, _source, release=False):
            return machine.Build(name, "", Path(f"{name}-{release}"))
        options = argparse.Namespace(only=["far", "fast-small"], build="new", base="old", draws=1,
                                     jobs=8)
        with (mock.patch.multiple(machine, Tunnel=Tunnel, build=build, source_of=str,
                                  WORK=Path("/var/tmp/wt"), say=lambda _text: None),
              contextlib.redirect_stdout(io.StringIO()) as said):
            command_line().real(options)
        # Real copies: two builds and the best fixed count, then two builds.
        self.assertEqual([one for one in ran if one[0]],
                         [(True, 2, False)] * 3 + [(True, 1, True)] * 2)
        self.assertIn("Fast storage, small files", said.getvalue())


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
