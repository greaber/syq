#!/usr/bin/env python3
"""Check the random copy tester's own model and judgement, without running syq or namespaces."""
from support import SCRIPTS

import random
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

from random_copies.commands import Op, random_op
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

    def judged(self, op, src, dst, after):
        judge = Judge()
        judge.op, judge.before, judge.fat = op, (src, dst, {}), False
        return judge.judge_success(expect(op, src, dst), src, after)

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
                self.assertTrue(any(line.startswith(message) for line in wrong), wrong)

    def test_pruning_removes_what_is_neither_copied_nor_ignored(self):
        src = self.seen("src", a=b"a")
        dst = self.seen("dst", a=b"a", old=b"old", kept__x=b"x", b__y=b"y")
        model = expect(self.copy(prune=True, ignore=[b"kept/"]), src, dst)
        self.assertEqual(model.prune, {b"old", b"b", b"b/y"})

    def test_a_move_may_not_lose_a_file(self):
        src = self.seen("src", a=b"a", b=b"b")
        judge = Judge()
        judge.op, judge.before, judge.fat = self.copy(verb="mv"), (src, {}, {}), False
        model = expect(judge.op, src, {})
        left = {path: seen for path, seen in src.items() if path == b"b"}
        self.assertEqual(judge.judge_failure(model, src, {}, left, self.seen("half", a=b"a")), [])
        wrong = judge.judge_failure(model, src, {}, left, {})
        self.assertTrue(any("b'a' is gone" in line for line in wrong), wrong)

    def test_a_worker_refuses_to_run_outside_a_sandbox(self):
        run = subprocess.run([sys.executable, SCRIPTS / "random-copies.py", "--worker", "0"],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 1, run)
        self.assertIn("only in the sandbox", run.stderr)


if __name__ == "__main__":
    unittest.main()
