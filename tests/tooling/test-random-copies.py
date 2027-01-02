#!/usr/bin/env python3
"""Check the random copy tester's own model and judgement, without running syq or namespaces."""
from support import SCRIPTS

import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest

from random_copies.commands import Op, random_op
from random_copies.faults import Fault
from random_copies.judge import Judge
from random_copies.model import expect
from random_copies.trees import T0, Node, look, random_tree, write_tree


def described(tree):
    return {path: (node.kind, node.data, node.mode, node.mtime, node.group) for path, node in tree.items()}


class RandomCopiesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="syq-random-copies-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def seen(self, name, **files):
        """What is found of a tree with these files; a value is contents, or (contents, age)."""
        tree = {}
        for path, value in files.items():
            data, age = value if isinstance(value, tuple) else (value, 0)
            tree[path.replace("__", "/").encode()] = Node("file", data, mtime=T0 - age * 10**9)
        for path in list(tree):
            if b"/" in path:
                tree[path.rpartition(b"/")[0]] = Node("dir", mode=0o755)
        root = self.root / name
        write_tree(str(root).encode(), dict(sorted(tree.items())))
        return look(str(root).encode())

    def judge(self, op, src, dst, outside=None):
        judge = Judge()
        judge.op, judge.before, judge.fat = op, (src, dst, outside or {}), False
        return judge

    def judged(self, op, src, dst, after, after_src=None):
        return self.judge(op, src, dst).judge_success(expect(op, src, dst), after_src or src, after)

    def assert_found(self, message, wrong):
        self.assertTrue(any(message in line for line in wrong), wrong)

    def copy(self, **changes):
        op = Op()
        op.sources = [("in", b"")]
        for name, value in changes.items():
            setattr(op, name, value)
        return op

    def test_a_seed_always_gives_the_same_case(self):
        def case(seed):
            rng = random.Random(seed)
            tree = random_tree(rng, 1 << 20, 30)
            op = random_op(rng, tree, ["local", "push-tcp"])
            return described(tree), vars(op) | {"canon": None}
        for seed in range(20):
            self.assertEqual(case(seed), case(seed))
        self.assertNotEqual(case(1), case(2))

    def test_the_model_accepts_a_right_copy_and_names_what_is_wrong(self):
        src = self.seen("src", a=b"new", d__b=b"b", keep=(b"same", 5))
        dst = self.seen("dst", a=(b"old", 9), extra=b"extra", keep=(b"same", 5))
        right = self.seen("right", a=b"new", d__b=b"b", keep=(b"same", 5), extra=b"extra")
        self.assertEqual(self.judged(self.copy(), src, dst, right), [])
        for name, files, message in [
            ("stale", {"a": (b"old", 9), "d__b": b"b", "keep": (b"same", 5), "extra": b"extra"}, "b'a' is"),
            ("lost", {"a": b"new", "keep": (b"same", 5), "extra": b"extra"}, "b'd/b' is missing"),
            ("pruned", {"a": b"new", "d__b": b"b", "keep": (b"same", 5)}, "b'extra' is missing"),
            ("untimed", {"a": (b"new", 9), "d__b": b"b", "keep": (b"same", 5), "extra": b"extra"}, "b'a': time"),
        ]:
            with self.subTest(name):
                wrong = self.judged(self.copy(), src, dst, self.seen(name, **files))
                self.assert_found(message, wrong)

    def test_pruning_removes_what_is_neither_copied_nor_ignored(self):
        src = self.seen("src", a=b"a")
        dst = self.seen("dst", a=b"a", old=b"old", kept__x=b"x", b__y=b"y")
        model = expect(self.copy(prune=True, ignore=[b"kept/"]), src, dst)
        self.assertEqual(model.prune, {b"old", b"b", b"b/y"})

    def test_nothing_is_expected_below_a_file_that_is_kept_in_a_mapping(self):
        src, dst = self.seen("src", d__sub__f=b"new"), self.seen("dst", d=b"kept")
        mapping = [(b"d", b"d"), (b"d/sub/f", b"d/sub/f")]
        for policy, fails in (("keep", False), ("update", True)):
            with self.subTest(policy):
                model = expect(self.copy(mapping=mapping, exists=policy), src, dst)
                self.assertEqual(sorted(model.final), [b"d"])
                self.assertEqual(bool(model.fails), fails)

    def test_a_file_of_a_snapshot_may_take_the_place_of_an_older_link(self):
        def one(name, node):
            write_tree(str(self.root / name).encode(), {b"a": node})
            return look(str(self.root / name).encode())
        src = self.seen("src", a=b"new")
        donor, late = Node("file", b"old"), T0 + 9 * 10**9
        link = one("link", Node("link", b"missing", mtime=T0 - 9 * 10**9))
        newer_link = one("newer-link", Node("link", b"missing", mtime=late))
        newer_file = one("newer-file", Node("file", b"kept", mtime=late))
        second_newer = one("second-newer", Node("file", b"kept", mtime=T0 + 10**9))
        snapshot = one("snapshot", donor)
        other_time = one("other-time", donor.copy(mtime=T0 - 1000))
        other_mode = one("other-mode", donor.copy(mode=0o600))
        for policy in ("update", "update-if-older"):
            replaces_newer = policy == "update"
            for what, dst, old, after, options, allowed in [
                ("linked by size", link, snapshot, snapshot, {"compare": "size"}, True),
                ("linked by time", link, snapshot, snapshot, {}, True),
                ("copied", link, snapshot, src, {}, True),
                ("kept", link, snapshot, link, {}, False),
                ("other contents", link, snapshot, snapshot, {"compare": "hash"}, False),
                ("other time", link, other_time, other_time, {}, False),
                ("other time, coarse", link, other_time, other_time, {"coarse": True}, False),
                ("other time by size", link, other_time, other_time, {"compare": "size"}, False),
                ("other mode", link, other_mode, other_mode, {"permissions": True}, False),
                ("other mode than a new file's", link, other_mode, other_mode, {}, False),
                ("newer link", newer_link, snapshot, snapshot, {}, replaces_newer),
                ("newer link copied", newer_link, snapshot, src, {}, replaces_newer),
                ("newer link kept", newer_link, snapshot, newer_link, {}, not replaces_newer),
                ("newer file", newer_file, snapshot, snapshot, {}, replaces_newer),
                ("newer file by size", newer_file, snapshot, snapshot, {"compare": "size"}, replaces_newer),
                ("newer by a second, coarse", second_newer, snapshot, snapshot, {"coarse": True},
                 replaces_newer),
            ]:
                with self.subTest(what, policy=policy):
                    op = self.copy(exists=policy, snapshots=[old], **options)
                    wrong = self.judged(op, src, dst, after)
                    if allowed:
                        self.assertEqual(wrong, [])
                    else:
                        self.assert_found("b'a' is", wrong)

    def test_a_newer_file_is_kept_whatever_its_hard_links_become(self):
        def tree(name, a, b):
            write_tree(str(self.root / name).encode(), {b"a": a, b"b": b})
            return look(str(self.root / name).encode())
        new, old = Node("file", b"new", group="g"), Node("file", b"old", group="g")
        newer = Node("file", b"kept", mtime=T0 + 9 * 10**9)
        src, snapshot = tree("src", new, new), tree("snapshot", old, old)
        dst = tree("dst", Node("link", b"missing", mtime=T0 - 9 * 10**9), newer)
        op = self.copy(exists="update-if-older", hardlinks=True, snapshots=[snapshot])
        for name, a, right in [("new", new, True), ("old", old, True), ("taken", newer, False)]:
            with self.subTest(name):
                wrong = self.judged(op, src, dst, tree("after-" + name, a, newer))
                self.assertEqual(wrong == [], right, wrong)
        self.assert_found("b'b' is", self.judged(op, src, dst, snapshot))

    def test_a_move_may_not_lose_or_change_a_file(self):
        src = self.seen("src", a=b"a", b=b"b")
        op = self.copy(verb="mv")
        judge, model = self.judge(op, src, {}), expect(op, src, {})
        left = {b"b": src[b"b"]}
        self.assertEqual(judge.judge_failure(model, src, {}, left, self.seen("half", a=b"a")), [])
        self.assert_found("b'a' is gone", judge.judge_failure(model, src, {}, left, {}))
        # One file moved, and another one that was not named.
        op = self.copy(verb="mv", sources=[("name", b"a")])
        moved, spoiled = self.seen("moved", a=b"a"), self.seen("spoiled", b=b"")
        self.assertEqual(self.judged(op, src, {}, moved, left), [])
        self.assert_found("b'b' changed", self.judged(op, src, {}, moved, spoiled))

    def test_a_failure_may_leave_a_mix_only_where_that_was_asked_for(self):
        src, dst = self.seen("src", a=b"new", b=b"b"), self.seen("dst", a=(b"old", 9))
        for changes, allowed in [({"in_place": "update"}, True), ({"in_place": "new"}, False), ({}, False)]:
            op = self.copy(**changes)
            for name, files in (("mixed", {"a": b"nld"}), ("begun", {"a": (b"old", 9), "b": b""})):
                with self.subTest(changes=changes, name=name):
                    wrong = self.judge(op, src, dst).judge_failure(
                        expect(op, src, dst), src, dst, src, self.seen(f"{name}{changes}", **files))
                    self.assertEqual(wrong == [], allowed or (name == "begun" and bool(changes)), wrong)

    def test_kept_files_may_not_change_even_if_the_command_fails(self):
        src, dst = self.seen("src", a=b"new"), self.seen("dst", a=(b"old", 9))
        for policy in ("keep", "error", "error-if-different"):
            with self.subTest(policy):
                op = self.copy(exists=policy)
                wrong = self.judge(op, src, dst).judge_failure(expect(op, src, dst), src, dst, src, src)
                self.assert_found("b'a' is", wrong)

    def test_hard_links_do_not_excuse_a_replaced_file_that_was_to_be_kept(self):
        root = self.root / "linked"
        write_tree(str(root).encode(), {name: Node("file", b"new", group="g") for name in (b"a", b"b")})
        src, dst = look(str(root).encode()), self.seen("dst", a=(b"old", 9))
        for policy in ("keep", "error"):
            op = self.copy(exists=policy, hardlinks=True)
            wrong = self.judge(op, src, dst).judge_failure(expect(op, src, dst), src, dst, src, src)
            self.assert_found("b'a' is", wrong)

    def test_a_repeat_that_fails_may_not_delete_anything(self):
        src, dst = self.seen("src", a=b"new"), self.seen("dst", a=(b"old", 9), extra=b"x")
        op = self.copy()
        judge = self.judge(op, src, dst)
        judge.execute, judge.say = lambda: (23, "some error"), lambda text: None
        fault = Fault(SimpleNamespace(rng=None))
        fault.touched, fault.versions = set(), {}
        states = [(src, dst, {}), (src, self.seen("left", a=(b"old", 9)), {})]
        judge.look = lambda: states.pop(0)
        self.assert_found("b'extra' is gone", judge.judge_changes(expect(op, src, dst), fault, 23)[1])
        # Without a source that it names, the command is not repeated at all.
        op.sources, judge.execute = [("name", b"a")], lambda: self.fail("repeated")
        judge.look = lambda: ({}, dst, {})
        self.assertEqual(judge.judge_changes(expect(op, src, dst), fault, 23), ("source gone", []))

    def test_files_that_did_not_change_have_to_arrive_while_others_do(self):
        src, outside = self.seen("src", a=b"a", b=b"b"), self.seen("outside", canary=b"c")
        for hardlinks in (False, True):
            op = self.copy(hardlinks=hardlinks)
            judge, model = self.judge(op, src, {}, outside), expect(op, src, {})
            judge.execute, judge.say = lambda: (0, ""), lambda text: None
            fault = Fault(SimpleNamespace(rng=None))
            fault.touched, fault.versions = set(), {}
            judge.look = lambda: (src, src, outside)
            self.assertEqual(judge.judge_changes(model, fault, 0), ("ok", []))
            judge.look = lambda: (src, {}, {})
            _, wrong = judge.judge_changes(model, fault, 0)
            for message in ("b'a' is missing", "again: b'b' is missing", "outside"):
                self.assert_found(message, wrong)

    def left_of_two(self, src, gone, after, **changes):
        """What is wrong with this after somebody removed one of two sources of the name `x`."""
        op = self.copy(sources=[("name", b"a/x"), ("in", b"b")], **changes)
        judge, fault = self.judge(op, src, {}), Fault(SimpleNamespace(rng=None))
        fault.touched, fault.versions, fault.landed, fault.removed = set(), {}, {}, {gone}
        moved = {b"a/x", b"b/x"} if op.verb == "mv" else {gone}
        left = {path: seen for path, seen in src.items() if path not in moved}
        judge.execute, judge.say, judge.look = lambda: (0, ""), lambda text: None, lambda: (left, after, {})
        return judge.judge_changes(expect(op, src, {}), fault, 0)[1]

    def test_either_of_two_sources_of_a_name_may_arrive_once_the_other_is_gone(self):
        src = self.seen("src", a__x=b"first", b__x=b"second")
        first, second, third = (self.seen(name.decode(), x=name) for name in (b"first", b"second", b"third"))
        for verb in ("cp", "mv"):
            with self.subTest(verb):
                self.assertEqual(self.left_of_two(src, b"b/x", first, verb=verb), [])
                self.assertEqual(self.left_of_two(src, b"a/x", second, verb=verb), [])
                self.assert_found("b'x' is no version of b'a/x' or b'b/x'",
                                  self.left_of_two(src, b"b/x", third, verb=verb))
        self.assert_found("the last version of b'a/x' is lost", self.left_of_two(src, b"b/x", second, verb="mv"))

    def test_the_target_of_a_link_is_no_version_of_a_file(self):
        root = str(self.root / "src").encode()
        write_tree(root, {b"a": Node("dir", mode=0o755), b"a/x": Node("link", b"missing"),
                          b"b": Node("dir", mode=0o755), b"b/x": Node("file", b"second")})
        wrong = self.left_of_two(look(root), b"b/x", self.seen("after", x=b"missing"))
        self.assert_found("b'x' is no version of b'b/x'", wrong)

    def test_what_has_not_struck_when_the_command_ends_never_does(self):
        struck = []
        fault = Fault(SimpleNamespace(rng=None))
        fault.after(30, lambda: struck.append(1))
        fault.stop()
        self.assertFalse(fault.timers[0].is_alive() or struck)

    def test_a_signal_ends_a_run_and_what_belongs_to_it(self):
        """Without namespaces the sandboxes fail at once, which has to clean up as well."""
        fake = self.root / "syq"
        fake.write_text("#!/bin/sh\nsleep 60\n")
        fake.chmod(0o755)
        place = self.root / "place"
        place.mkdir()
        run = subprocess.Popen([sys.executable, SCRIPTS / "random-copies.py", "--binary", fake, "--jobs", "1",
                                "--routes", "local", "--faults", "none", "--place", place],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        while run.poll() is None and not list(place.iterdir()):
            time.sleep(.01)
        time.sleep(.2)
        run.terminate()
        run.wait(30)
        self.assertEqual(list(place.iterdir()), [])
        # The processes of a killed sandbox take a moment to end.
        for _ in range(1000):
            try:
                os.killpg(run.pid, 0)
            except ProcessLookupError:
                return
            time.sleep(.01)
        self.fail("a sandbox goes on")

    def test_a_worker_refuses_to_run_outside_a_sandbox(self):
        run = subprocess.run([sys.executable, SCRIPTS / "random-copies.py", "--worker", "0"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, run)
        self.assertIn("only in the sandbox", run.stderr)


if __name__ == "__main__":
    unittest.main()
