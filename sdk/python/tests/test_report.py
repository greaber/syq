"""The link for a report that syq prints when something happens that never should."""

from __future__ import annotations

import asyncio
import io
import json
import pickle
import tempfile
import textwrap
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import syq
from syq._report import StderrTail, find_report_url
from syq.managed import _query_binary

LINK = "https://report.syq.christmas/#event=crash&at=src/lib.rs:7&said=a%20b&env="
NOTE = f"syq: unexpected: syq crashed.\nPlease tell us by opening this link:\n  {LINK}\n"
NOISY = NOTE + "syq: another error\n" * 1000


class Full(io.RawIOBase):
    """A file that takes no more once it has the first record."""

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        return 0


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

    def syq(
        self, *, exit_code: int = 1, stderr: str = NOISY, results: str = "", stdout: str = "",
    ) -> Path:
        """A stand-in that prints this, and ends like this."""

        path = self.directory / f"syq-{len(list(self.directory.iterdir()))}"
        path.write_text(textwrap.dedent(f"""\
            #!/usr/bin/env python3
            import os, sys
            sys.stderr.write({stderr!r})
            sys.stderr.flush()
            sys.stdout.write({stdout!r})
            arguments = sys.argv[1:]
            for argument, value in zip(arguments, [*arguments[1:], ""]):
                name, _, given = argument.partition("=")
                if name == "--results-fd":
                    os.write(int(given or value), {results!r}.encode())
            sys.exit({exit_code})
            """))
        path.chmod(0o755)
        return path

    def both(self, executable: Path, call: Callable[[Any], Any]) -> Iterator[Callable[[], Any]]:
        """Make the same call with either client."""

        async def asynchronous() -> Any:
            made = call(syq.AsyncClient(executable=executable))
            if hasattr(made, "__aiter__"):
                return [entry async for entry in made]
            if isinstance(made, syq.AsyncStreamWriter):
                async with made:
                    return None
            return await made

        def synchronous() -> Any:
            made = call(syq.Client(executable=executable))
            return list(made) if hasattr(made, "__next__") else made

        yield synchronous
        yield lambda: asyncio.run(asynchronous())

    def fails(
        self, kind: type[syq.SyqError], call: Callable[[], Any], link: str | None = LINK,
    ) -> syq.SyqError:
        with self.assertRaises(syq.SyqError) as raised:
            call()
        error = raised.exception
        self.assertIs(type(error), kind, str(error))
        self.assertEqual(error.report_url, link)
        self.assertEqual(str(error).endswith(f"Please report it: {link}"), link is not None)
        return error

    def test_every_error_has_the_link_and_shows_it(self) -> None:
        copy = lambda client: client.cp("a", into="b")
        writer = lambda client: client.open_writer(as_="b")
        ready = records(0).splitlines(keepends=True)[0]
        for name, kind, call, answer in [
            ("failed", syq.SyqOperationError, copy, {"results": records(1)}),
            ("crashed", syq.SyqProtocolError, copy, {}),
            ("wrong", syq.SyqProtocolError, copy, {"results": "{}\n", "exit_code": 0}),
            ("raw", syq.SyqProcessError, lambda client: client.run(["doctor"]), {}),
            ("version", syq.SyqOutputError, lambda client: client.version(),
             {"exit_code": 0, "stdout": "what?"}),
            ("find", syq.SyqProtocolError, lambda client: client.find("a"), {}),
            ("ls", syq.SyqProtocolError, lambda client: client.ls("a"), {}),
            ("map", syq.SyqProtocolError, lambda client: client.map("a"), {}),
            ("stream", syq.SyqProcessError, writer, {}),
            ("wrong stream", syq.SyqProtocolError, writer,
             {"results": '{"type": "run"}\n', "exit_code": 0}),
            ("no result", syq.SyqProtocolError, writer, {"results": ready, "exit_code": 0}),
            ("no stream", syq.SyqProtocolError, writer, {"results": records(0), "exit_code": 0}),
            ("sink", syq.SyqOutputError, lambda client: client.cp("a", into="b", results=Full()),
             {"results": records(0), "exit_code": 0}),
        ]:
            for run in self.both(self.syq(**answer), call):
                with self.subTest(name):
                    error = self.fails(kind, run)
                    # More follows than the SDK keeps of what syq prints.
                    if hasattr(error, "stderr"):
                        self.assertNotIn(LINK.encode(), error.stderr)
                    if hasattr(error, "result"):
                        self.assertEqual(error.result.report_url, LINK)

    def test_the_result_of_a_failed_stream_has_it_too(self) -> None:
        run, result = map(json.loads, records(1).splitlines())
        ready = {key: run[key] for key in ("schema", "schema_version")}
        ready.update(seq=1, type="stream_ready")
        result.update(seq=2)
        executable = self.syq(results="".join(json.dumps(x) + "\n" for x in (run, ready, result)))
        writer = syq.Client(executable=executable).open_writer(as_="b")

        def write() -> None:
            while True:  # until syq has ended
                writer.write(b"x" * 65536)

        error = self.fails(syq.SyqProcessError, write)
        self.assertEqual(error.result.report_url, LINK)
        self.assertEqual(writer.result.report_url, LINK)

    def test_a_downloaded_syq_that_crashes_says_where_to_report_it(self) -> None:
        self.fails(syq.SyqInstallError, lambda: _query_binary(self.syq(), "--version"))

    def test_an_ordinary_error_has_none(self) -> None:
        # Not even if it is about a file with such a name.
        for stderr in ["syq: no such file\n", f"syq: ./{LINK}: no such file\n", f"syq: {LINK}\n"]:
            executable = self.syq(stderr=stderr, results=records(1))
            for run in self.both(executable, lambda client: client.cp("a", into="b")):
                error = self.fails(syq.SyqOperationError, run, None)
                self.assertEqual(str(error), "syq failed with status 1")
        self.assertEqual(str(syq.SyqInvocationError("wrong")), "wrong")

    def test_an_error_keeps_the_link_of_its_own_run(self) -> None:
        other = LINK.replace("crash", "other")
        for outer, inner in [(None, LINK), (LINK, None), (LINK, other)]:
            note = lambda link: "" if link is None else NOTE.replace(LINK, link)
            inside = self.syq(stderr=note(inner))
            executable = self.syq(stderr=note(outer), results=records(0), exit_code=0)

            def look(event: object) -> None:
                list(syq.Client(executable=inside).ls("a"))

            for run in self.both(executable, lambda client: client.cp("a", into="b", on_event=look)):
                with self.subTest(outer=outer, inner=inner):
                    error = self.fails(syq.SyqProtocolError, run, inner)
                    self.assertEqual(error.returncode, 1)

    def test_an_error_that_a_program_raises_itself_stays_as_it_is(self) -> None:
        executable = self.syq(results=records(0), exit_code=0)
        for kind in [syq.SyqOutputError, syq.SyqProtocolError]:
            raised: list[syq.SyqError] = []

            def look(event: object) -> None:
                raised.append(kind("mine"))
                raise raised[-1]

            async def later(event: object) -> None:
                look(event)

            copy = lambda client: client.cp("a", into="b", on_event=look)
            slow = lambda client: client.cp("a", into="b", on_event=later)
            for run in [*self.both(executable, copy), [*self.both(executable, slow)][1]]:
                error = self.fails(kind, run, None)
                self.assertIs(error, raised[-1])
                self.assertIsNone(getattr(error, "returncode", None))
            self.assertEqual(len(raised), 3)

    def test_a_result_has_the_link_though_the_copy_succeeded(self) -> None:
        for stderr, link in [(NOISY, LINK), ("", None)]:
            executable = self.syq(exit_code=0, stderr=stderr, results=records(0))
            events: list[object] = []
            copy = lambda client: client.cp("a", into="b", on_event=events.append)
            for run in self.both(executable, copy):
                result = run()
                self.assertEqual(result.report_url, link)
                self.assertEqual(pickle.loads(pickle.dumps(result)).report_url, link)
                # The event comes before it can be known.
                self.assertEqual(events[-1], result)
                self.assertIsNone(events[-1].report_url)
            for run in self.both(executable, lambda client: client.run(["doctor"])):
                self.assertEqual(run().report_url, link)

    def test_a_link_is_found_however_it_arrives(self) -> None:
        text = (b"x" * 5000 + b"\n" + NOTE.encode() + b"y" * 9000)
        for size in [1, 7, 100, 4096, len(text)]:
            tail = StderrTail(8192)
            stream = io.BytesIO(text)
            while chunk := stream.read(size):
                tail.extend(chunk)
            self.assertEqual(tail.report_url, LINK, size)
            self.assertEqual(bytes(tail), text[-8192:], size)
        # `syq job` says which server it is from, and a terminal ends lines in its own way.
        for line in [f"syq job: {LINK}", f"syq job: me@host: {LINK}", f"  {LINK}\r"]:
            self.assertEqual(find_report_url(f"{line}\n".encode()), LINK)
        # Nothing that follows in a very long line is at the start of one.
        tail = StderrTail(8192)
        for chunk in [b"x" * 5000, b"  " + LINK.encode() + b"\n"]:
            tail.extend(chunk)
        self.assertIsNone(tail.report_url)
        # At the very end, and the first of two.
        tail = StderrTail(8192)
        tail.extend(NOTE.encode().rstrip())
        self.assertEqual(tail.report_url, LINK)
        tail.extend(b"\n  https://report.syq.christmas/#event=other\n")
        self.assertEqual(tail.report_url, LINK)
        self.assertIsNone(find_report_url(b"  https://report.syq.christmas/ and nothing else\n"))

    def test_the_form_is_where_syq_says(self) -> None:
        source = Path(__file__).parents[3] / "src" / "unexpected.rs"
        if not source.exists():
            self.skipTest("only in the repository")
        self.assertIn('const FORM: &str = "https://report.syq.christmas/";', source.read_text())


if __name__ == "__main__":
    unittest.main()
