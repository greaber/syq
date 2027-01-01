"""The link for a report that syq prints when something happens that never should."""

from __future__ import annotations

import asyncio
import io
import json
import pickle
import tempfile
import textwrap
import unittest
from pathlib import Path

import syq
from syq._report import StderrTail, find_report_url

LINK = "https://report.syq.christmas/#event=crash&at=src/lib.rs:7&said=a%20b&env="
NOTE = f"syq: unexpected: syq crashed.\nPlease tell us by opening this link:\n  {LINK}\n"


def records(exit_code: int) -> str:
    """What a copy of nothing reports."""

    shared = {"schema": "syq.automation", "schema_version": 4, "dry_run": False}
    run = {
        **shared, "seq": 0, "type": "run", "mode": "cp", "syq_version": "1.0.0",
        "run_id": "0" * 32, "started_at": 0, "prune": False, "mapping": False,
        "endpoints": [{"kind": "local", "role": role} for role in ("source", "destination")],
    }
    counts = (
        "files_transferred", "files_unchanged", "files_excluded", "directories_created",
        "symlinks_created", "specials_created", "bytes_transferred", "bytes_unchanged",
    )
    result = {
        **shared, **dict.fromkeys(counts, 0), "seq": 1, "type": "result",
        "status": "success" if exit_code == 0 else "failed", "exit_code": exit_code,
        "errors": exit_code, "timings": {"total_ms": 2},
    }
    return "".join(json.dumps(record) + "\n" for record in (run, result))


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def syq(self, *, exit_code: int, stderr: str, results: str | None) -> Path:
        """A stand-in that prints this, and ends like this."""

        path = self.directory / "syq"
        path.write_text(textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import os, sys
            sys.stderr.write({stderr!r})
            sys.stderr.flush()
            for argument in sys.argv:
                if argument.startswith("--results-fd=") and {results!r} is not None:
                    os.write(int(argument.partition("=")[2]), {results!r}.encode())
            sys.exit({exit_code})
            """))
        path.chmod(0o755)
        return path

    def test_every_error_has_the_link_and_shows_it(self) -> None:
        # More follows than the SDK keeps of what syq prints.
        stderr = NOTE + "syq: another error\n" * 1000
        for results, kind in [(records(1), syq.SyqOperationError), ("", syq.SyqProtocolError)]:
            executable = self.syq(exit_code=1, stderr=stderr, results=results)

            async def copy() -> None:
                await syq.AsyncClient(executable=executable).cp("a", into="b")

            for call in (
                lambda: syq.Client(executable=executable).cp("a", into="b"),
                lambda: asyncio.run(copy()),
            ):
                with self.subTest(kind=kind), self.assertRaises(syq.SyqError) as raised:
                    call()
                error = raised.exception
                self.assertIs(type(error), kind)
                self.assertEqual(error.report_url, LINK)
                self.assertTrue(str(error).endswith(f"Please report it: {LINK}"), str(error))
                self.assertNotIn(LINK.encode(), error.stderr)
        with self.assertRaises(syq.SyqProcessError) as raised:
            syq.run(["doctor"], executable=executable)
        self.assertEqual(raised.exception.report_url, LINK)
        self.assertEqual(raised.exception.result.report_url, LINK)
        self.assertIn(LINK, str(raised.exception))

    def test_an_ordinary_error_has_none(self) -> None:
        executable = self.syq(exit_code=1, stderr="syq: no such file\n", results=records(1))
        with self.assertRaises(syq.SyqOperationError) as raised:
            syq.Client(executable=executable).cp("a", into="b")
        self.assertIsNone(raised.exception.report_url)
        self.assertEqual(str(raised.exception), "syq failed with status 1")
        self.assertIsNone(syq.SyqInvocationError("wrong").report_url)
        self.assertEqual(str(syq.SyqInvocationError("wrong")), "wrong")

    def test_a_result_has_the_link_though_the_copy_succeeded(self) -> None:
        for stderr, link in [(NOTE, LINK), ("", None)]:
            executable = self.syq(exit_code=0, stderr=stderr, results=records(0))
            result = syq.Client(executable=executable).cp("a", into="b")
            self.assertEqual(result.report_url, link)

            async def copy() -> syq.CpResult:
                return await syq.AsyncClient(executable=executable).cp("a", into="b")

            self.assertEqual(asyncio.run(copy()).report_url, link)
            self.assertEqual(pickle.loads(pickle.dumps(result)), result)

    def test_a_link_is_found_however_it_arrives(self) -> None:
        text = (b"x" * 5000 + b"\n" + NOTE.encode() + b"y" * 9000)
        for size in [1, 7, 100, 4096, len(text)]:
            tail = StderrTail(8192)
            stream = io.BytesIO(text)
            while chunk := stream.read(size):
                tail.extend(chunk)
            self.assertEqual(tail.report_url, LINK, size)
            self.assertEqual(bytes(tail), text[-8192:], size)
        # At the very end, and the first of two.
        tail = StderrTail(8192)
        tail.extend(NOTE.encode().rstrip())
        self.assertEqual(tail.report_url, LINK)
        tail.extend(b"\nhttps://report.syq.christmas/#event=other\n")
        self.assertEqual(tail.report_url, LINK)
        self.assertIsNone(find_report_url(b"https://report.syq.christmas/ and nothing else"))

    def test_the_form_is_where_syq_says(self) -> None:
        source = Path(__file__).parents[3] / "src" / "unexpected.rs"
        if not source.exists():
            self.skipTest("only in the repository")
        self.assertIn('const FORM: &str = "https://report.syq.christmas/";', source.read_text())


if __name__ == "__main__":
    unittest.main()
