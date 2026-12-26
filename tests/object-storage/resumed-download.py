"""Loopback HTTP downloads that stop, and what a rerun does with what they left."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from threading import Event, Lock, Thread
import time

MIB = 1 << 20
SIZE = 24 * MIB + 12345
CONTENT = b''.join(number.to_bytes(4, 'big') * 256 for number in range(SIZE // 1024 + 1))[:SIZE]
OTHER = CONTENT[::-1]
# Bytes a second of each connection, so that a download can be stopped.
PACE = MIB
OLD = 'Sun, 13 Sep 2020 12:26:40 GMT'
# What the test itself asks a server for.
LAST = 'last'


class Case:
    """What a server has under one name, and what it has sent."""
    def __init__(self):
        self.content, self.version, self.pace, self.ranges, self.down = CONTENT, '"one"', PACE, True, False
        # The query of the place that it redirects to, if it does.
        self.leads_to = None
        # Ranges are announced, but refused.
        self.refuses = False
        # All of it, and what was asked for in ranges.
        self.sent, self.ranged, self.requests = 0, 0, []
        # Which of these to stop at, and when, so that a download cannot end
        # before something is done to it.
        self.hold, self.go_on = None, Event()

    def held(self):
        return self.hold and getattr(self, self.hold[0]) >= self.hold[1]


class Source(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_GET(self):
        name, _, query = self.path[1:].partition('?')
        if name != self.server.name:
            self.send_error(204 if name == LAST else 404)
            return
        case, asked = self.server.case, self.headers['Range']
        if case.leads_to and not query:
            self.send_response(302)
            self.send_header('Location', f'/{name}?{case.leads_to}')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        with self.server.lock:
            case.requests.append(asked)
        if case.down:
            self.close_connection = True
            return
        data, status = case.content, 200
        headers = {'Last-Modified': OLD, **({'ETag': case.version} if case.version else {})}
        if case.ranges:
            headers['Accept-Ranges'] = 'bytes'
            if asked and case.refuses:
                data, status = b'', 403
            elif asked and self.headers['If-Range'] == (case.version or OLD):
                first, last = map(int, asked.removeprefix('bytes=').split('-'))
                data, status = data[first:last + 1], 206
                headers['Content-Range'] = f'bytes {first}-{last}/{len(case.content)}'
        try:
            self.send_response(status)
            for name, value in {**headers, 'Content-Length': str(len(data))}.items():
                self.send_header(name, value)
            self.end_headers()
            began = time.monotonic()
            for start in range(0, len(data), 1 << 16):
                if case.held():
                    case.go_on.wait()
                if case.down:
                    self.close_connection = True
                    return
                time.sleep(max(0, began + start / case.pace - time.monotonic()))
                piece = data[start:start + (1 << 16)]
                self.wfile.write(piece)
                with self.server.lock:
                    case.sent += len(piece)
                    case.ranged += len(piece) if status == 206 else 0
        except OSError:
            self.close_connection = True


class Server(ThreadingHTTPServer):
    """One for each case. It can tell when nothing of a process that ended is left."""
    # All the connections of a busy machine have to get in at once: one that is
    # turned away tries again only after seconds.
    request_queue_size, daemon_threads = 512, True

    def __init__(self, name, case):
        self.name, self.case, self.lock, self.open = name, case, Lock(), 0
        super().__init__(('127.0.0.1', 0), Source)
        Thread(target=self.serve_forever, daemon=True).start()

    def process_request(self, request, address):
        with self.lock:
            self.open += 1
        super().process_request(request, address)

    def shutdown_request(self, request):
        super().shutdown_request(request)
        with self.lock:
            self.open -= 1

    def handle_error(self, request, address):
        # Clients that are stopped break their connections.
        if not isinstance(sys.exception(), OSError):
            super().handle_error(request, address)

    def finish(self):
        """Wait until it is through with all that a process has asked for before it ended."""
        # Connections are taken in order, so once this one has an answer, all
        # those before it are counted.
        last = HTTPConnection(*self.server_address, timeout=60)
        last.request('GET', f'/{LAST}')
        assert last.getresponse().status == 204
        last.close()
        wait(lambda: self.open == 0, 'the server to be through')


class Download:
    """One file that is downloaded again and again, in a directory of its own."""
    def __init__(self, binary, directory, name):
        self.binary, self.directory, self.name = binary, directory / name, name
        self.directory.mkdir()
        self.target = self.directory / 'to' / 'file'
        self.target.parent.mkdir()
        self.case = Case()
        self.server = Server(name, self.case)

    def start(self, *options, keep=10**6, beside=False, hold=None, **extra):
        if not beside:
            self.server.finish()
        env = {**os.environ, 'SYQ_NO_UPDATE_CHECK': '1', 'XDG_CACHE_HOME': str(self.directory / 'cache'),
               'NO_PROXY': '*', 'no_proxy': '*', 'SYQ_TEST_HTTP_KEEP_AFTER_MS': str(keep), **extra}
        self.case.sent, self.case.ranged, self.case.requests = 0, 0, []
        self.case.hold, self.case.go_on = hold, Event()
        url = f'http://127.0.0.1:{self.server.server_port}/{self.name}'
        return subprocess.Popen([self.binary, 'cp', url, '--as', self.target, *options],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def stop(self, how=signal.SIGINT, after=6 * MIB, count='sent', **options):
        """Stop a download once the server has sent so much."""
        process = self.start(hold=(count, after), **options)
        wait(lambda: self.case.held() or process.poll() is not None, self.name)
        assert process.poll() is None, (self.name, process.communicate())
        if how == 'down':
            self.case.down = True
            self.case.go_on.set()
        else:
            process.send_signal(how)
        output = process.communicate(timeout=60)[1]
        assert process.returncode != 0, (self.name, output)
        self.case.down = False
        self.case.go_on.set()
        return output

    def finish(self, content=CONTENT):
        """Run it to the end, and return what the server sent for that."""
        self.case.pace = 64 * MIB
        process = self.start('--results-fd=1')
        records, output = process.communicate(timeout=60)
        assert process.returncode == 0, (self.name, output)
        assert self.target.read_bytes() == content, f'{self.name}: wrong content'
        events = [json.loads(line) for line in records.splitlines()]
        result = events[-1]
        assert result['type'] == 'result' and result['status'] == 'success'
        assert result['bytes_transferred'] + result['bytes_unchanged'] == len(content), result
        progress = [event for event in events if event['type'] == 'progress'][-1]
        assert progress['bytes_total'] == progress['bytes_done'] == result['bytes_transferred'], progress
        assert progress['bytes_unchanged'] == result['bytes_unchanged'], progress
        [operation] = [event for event in events if event['type'] == 'operation_result']
        assert operation['bytes'] == len(content), operation
        if self.name == 'interrupted':
            assert 0 < result['bytes_unchanged'] < SIZE, result
            assert result['bytes_transferred'] == asked(self), result
        if self.name == 'refused':
            assert result['bytes_unchanged'] == 0, result
        assert self.partials() == [], (self.name, self.partials())
        assert self.records() == [], (self.name, self.records())
        self.server.finish()
        return self.case.sent, output

    def partials(self):
        return [path for path in self.target.parent.iterdir() if path != self.target]

    def records(self):
        return list((self.directory / 'cache').glob('syq/http/*.json'))


def kept(output):
    """The bytes that a download says it has kept."""
    return float(re.search(r'kept ([\d.]+) MiB of', output)[1]) * MIB


def asked(download):
    """How many bytes were asked for in ranges, each counted once: a slow part can be asked for again."""
    download.server.finish()
    total = end = 0
    for first, last in sorted(tuple(map(int, r.removeprefix('bytes=').split('-'))) for r in download.case.requests if r):
        total += max(0, last + 1 - max(first, end))
        end = max(end, last + 1)
    return total


def only_the_rest(download, before):
    """Beside the first response, which is closed soon."""
    # What is kept is told in three digits, and in whole blocks of 128 KiB.
    rest = asked(download)
    assert before > MIB and abs(rest - (SIZE - before)) < MIB / 16, (rest / MIB, before / MIB)
    assert download.case.requests.count(None) == 1, download.case.requests


def wait(condition, what):
    end = time.monotonic() + 60
    while not condition():
        assert time.monotonic() < end, what
        time.sleep(0.01)


def interrupted(download):
    download.target.write_bytes(b'keep this file')
    output = download.stop()
    assert 'run the same command again' in output and 'cancelled' in output, output
    assert download.target.read_bytes() == b'keep this file'
    [partial] = download.partials()
    assert partial.stat().st_mode & 0o777 == 0o600 and len(download.records()) == 1
    before = kept(output)
    # The room for the rest is free again.
    assert partial.stat().st_blocks * 512 < before + 4 * MIB, (partial.stat(), before)
    _, output = download.finish()
    assert 'Resuming' in output, output
    only_the_rest(download, before)


def on_zfs(download):
    """There nothing is cut out of the partial file: OpenZFS can lose data if it is cloned then."""
    process = download.start(hold=('sent', 6 * MIB), SYQ_TEST_DESTINATION_ZFS='1')
    wait(lambda: download.case.held() or process.poll() is not None, 'some of it')
    [partial] = download.partials()
    # Where syq reserves room, all of it is still there afterwards.
    reserved = partial.stat().st_blocks * 512 >= SIZE
    process.send_signal(signal.SIGINT)
    before = kept(process.communicate(timeout=60)[1])
    download.case.go_on.set()
    assert not reserved or partial.stat().st_blocks * 512 >= SIZE, partial.stat()
    download.case.pace = 64 * MIB
    process = download.start(SYQ_TEST_DESTINATION_ZFS='1')
    output = process.communicate(timeout=60)[1]
    assert process.returncode == 0 and 'Resuming' in output, output
    assert download.target.read_bytes() == CONTENT and download.partials() == download.records() == []
    only_the_rest(download, before)


def twice(download):
    """What the first run left goes on to the second and the third."""
    first = kept(download.stop(after=5 * MIB))
    # On a busy machine what was sent need not have arrived.
    for _ in range(5):
        output = download.stop(after=5 * MIB, count='ranged')
        assert 'Resuming' in output and kept(output) >= first, (first, output)
        if kept(output) > first:
            break
    assert kept(output) > first, (first, output)
    [partial] = download.partials()
    download.finish()
    only_the_rest(download, kept(output))


def killed(download):
    # Nothing can be done at the end, so there has to be a record before.
    process = download.start(keep=50, hold=('sent', 8 * MIB))
    wait(lambda: download.records() and download.case.held(), 'a record')
    process.kill()
    process.communicate()
    download.case.go_on.set()
    _, output = download.finish()
    assert 'Resuming' in output and 0 < asked(download) < SIZE, (asked(download), output)
    assert download.case.requests.count(None) == 1, download.case.requests


def disconnected(download):
    output = download.stop('down')
    assert 'run the same command again' in output, output
    download.finish()
    only_the_rest(download, kept(output))


def changed(download):
    download.stop()
    download.case.content, download.case.version = OTHER, '"two"'
    sent, output = download.finish(OTHER)
    assert 'over: the server has another version' in output and sent >= SIZE, (sent, output)


def moved(download):
    """The URL leads to another file now, whose server calls its version the same."""
    download.case.leads_to = 'file=a+b&sv=1&se=1&sig=a'
    download.stop()
    download.case.content, download.case.leads_to = OTHER, 'file=a%20b&sv=1&se=2&sig=b'
    sent, output = download.finish(OTHER)
    assert 'or sends it from another place' in output and sent >= SIZE, (sent, output)


def signed(download):
    """It leads to the same file, with a link that is signed anew."""
    download.case.leads_to = 'file=1.0&sv=1&se=10%3A00&sig=a'
    before = kept(download.stop())
    download.case.leads_to = 'file=1.0&sv=1&se=11%3A00&sig=b'
    _, output = download.finish()
    assert 'Resuming' in output, output
    only_the_rest(download, before)


def damaged(download):
    """Someone wrote into the partial file, so that a part of it is wrong."""
    download.stop()
    [partial] = download.partials()
    with partial.open('r+b') as file:
        for block in range(0, SIZE, 2 * MIB):
            file.seek(block + 1000)
            file.write(b'damage')
    download.finish()


def zeros(download):
    """They count too where they are not copied but left out."""
    content = download.case.content = CONTENT[:4 * MIB] + bytes(SIZE - 4 * MIB)
    before = kept(download.stop(after=12 * MIB))
    download.finish(content)
    only_the_rest(download, before)


def truncated(download):
    """As after a crash of the machine: the file ends sooner than its record says."""
    download.stop()
    [partial] = download.partials()
    assert partial.stat().st_size > 2 * MIB
    os.truncate(partial, 2 * MIB)
    _, output = download.finish()
    assert 'Resuming' in output and 'cannot reuse' not in output, output


def emptied(download):
    """Nothing in it can be used, which the next run says."""
    download.stop()
    [partial] = download.partials()
    os.truncate(partial, 0)
    _, output = download.finish()
    assert 'cannot reuse' in output and 'Resuming' not in output, output


def locked(download):
    """The partial file cannot be read, and does not stay for ever."""
    download.stop()
    download.partials()[0].chmod(0)
    download.finish()


def homeless(download):
    """Without a place for records it works as before, and says nothing about that."""
    download.case.pace = 64 * MIB
    process = download.start(HOME='', XDG_CACHE_HOME='')
    output = process.communicate(timeout=60)[1]
    assert process.returncode == 0 and 'warning' not in output, output
    assert download.target.read_bytes() == CONTENT


def removed(download):
    download.stop()
    [partial] = download.partials()
    partial.unlink()
    sent, output = download.finish()
    assert 'over: its partial file is gone' in output and sent >= SIZE, (sent, output)


def replaced(download):
    """Another file has the name now, which stays."""
    download.stop()
    [partial] = download.partials()
    # Made while the first one is there, so that it has another inode number.
    other = download.directory / 'other'
    other.write_bytes(CONTENT)
    other.replace(partial)
    download.case.pace = 64 * MIB
    process = download.start()
    assert process.wait(60) == 0, process.communicate()
    assert download.target.read_bytes() == CONTENT and download.partials() == [partial]


def whole(download):
    """The server does not send ranges any more, but still the same file."""
    download.stop()
    download.case.ranges = False
    _, output = download.finish()
    assert 'over: the server does not offer the rest' in output, output


def dated(download):
    """Only the date tells versions apart."""
    download.case.version = None
    before = kept(download.stop())
    download.finish()
    only_the_rest(download, before)


def refused(download):
    """What is missing cannot be had in parts, so all of it comes once more."""
    download.stop()
    download.case.refuses = True
    _, output = download.finish()
    assert 'Resuming' in output and download.case.requests.count(None) == 2, output


def held(download, process, ready):
    """Interrupt `process` where it waits, and then let it go on."""
    wait(lambda: ready.exists() or process.poll() is not None, 'the process to get there')
    assert process.poll() is None, process.communicate()
    process.send_signal(signal.SIGINT)
    ready.with_name('continue').touch()
    output = process.communicate(timeout=60)[1]
    assert process.returncode != 0 and 'cancelled' in output, output
    return output


def flushed(download):
    """A signal comes when all is there, but not on the disk yet."""
    ready = download.directory / 'ready'
    download.case.pace = 8 * MIB
    process = download.start(keep=50, SYQ_TEST_HTTP_FLUSHED_READY_FILE=str(ready),
                             SYQ_TEST_HTTP_FLUSHED_CONTINUE_FILE=str(ready.with_name('continue')))
    assert kept(held(download, process, ready)) > SIZE - MIB
    download.finish()
    assert download.case.requests == [None], download.case.requests


def resuming(download):
    """A signal comes while what is there goes into the new partial file."""
    before = kept(download.stop())
    partials, records = download.partials(), download.records()
    ready = download.directory / 'ready'
    process = download.start(SYQ_TEST_DOWNLOAD_SEED_READY_FILE=str(ready),
                             SYQ_TEST_DOWNLOAD_SEED_CONTINUE_FILE=str(ready.with_name('continue')))
    assert kept(held(download, process, ready)) == before
    assert (download.partials(), download.records()) == (partials, records)
    download.finish()
    only_the_rest(download, before)


def full(download):
    """There is no room for a second copy. What is there stays for later."""
    before = kept(download.stop())
    partials, records = download.partials(), download.records()
    process = download.start(SYQ_TEST_FAIL_DOWNLOAD_SEED='enospc')
    output = process.communicate(timeout=60)[1]
    assert process.returncode != 0 and 'needs room' in output, output
    assert (download.partials(), download.records()) == (partials, records)
    download.finish()
    only_the_rest(download, before)


def unreadable(download):
    """It cannot be used for another reason, and is downloaded again."""
    download.stop()
    download.case.pace = 64 * MIB
    process = download.start(SYQ_TEST_FAIL_DOWNLOAD_SEED='once')
    output = process.communicate(timeout=60)[1]
    assert process.returncode == 0 and 'cannot reuse' in output, output
    assert download.target.read_bytes() == CONTENT and download.partials() == download.records() == []


def broken(download):
    """A record that says nothing is replaced, so that the next run resumes."""
    download.stop()
    [record] = download.records()
    record.write_bytes(b'nothing')
    [old] = download.partials()
    output = download.stop()
    assert 'Resuming' not in output, output
    before = kept(output)
    assert len(download.partials()) == 2 and len(download.records()) == 1
    old.unlink()
    _, output = download.finish()
    assert 'Resuming' in output, output
    only_the_rest(download, before)


def unrecorded(download):
    """The record of what is there cannot be changed. It stays as it is."""
    before = kept(download.stop())
    [partial] = download.partials()
    directory = download.records()[0].parent
    directory.chmod(0o500)
    try:
        if os.geteuid() != 0:
            download.stop()
            assert download.partials() == [partial]
    finally:
        directory.chmod(0o700)
    download.finish()
    only_the_rest(download, before)


def cleaned(download):
    download.stop()
    subprocess.run([download.binary, 'clean-partials', '-q', download.target.parent], check=True)
    assert download.partials() == []
    sent, _ = download.finish()
    assert sent >= SIZE


def protected(download):
    """The conditions for a destination hold for a rerun too."""
    before = kept(download.stop())
    download.target.write_bytes(b'keep this file')
    process = download.start('--if-exists=error')
    output = process.communicate(timeout=60)[1]
    assert process.returncode != 0 and 'exists' in output, output
    assert download.target.read_bytes() == b'keep this file' and len(download.partials()) == 1
    download.finish()
    only_the_rest(download, before)


def small(download):
    """Without a whole block there is nothing to keep."""
    content = download.case.content = CONTENT[:MIB // 8 - 1]
    download.case.pace = MIB // 64
    output = download.stop(after=1)
    assert 'run the same command again' not in output, output
    assert download.partials() == [] and download.records() == []
    download.finish(content)


def quick(download):
    """A download that is done soon leaves no trace."""
    download.finish()
    assert not (download.directory / 'cache' / 'syq' / 'http').exists()


def together(download):
    """Two of the same file do not disturb each other."""
    first = download.start(keep=50)
    wait(lambda: download.records(), 'a record')
    download.case.pace = 64 * MIB
    second = download.start(keep=50, beside=True)
    for process in (second, first):
        assert process.wait(60) == 0, process.communicate()
        assert download.target.read_bytes() == CONTENT
    assert download.partials() == [] and download.records() == []


def check(binary, directory):
    cases = [interrupted, on_zfs, twice, killed, disconnected, changed, moved, signed, damaged, zeros, truncated, emptied,
             locked, homeless, removed, replaced, whole,
             dated, refused, flushed, resuming, full, unreadable, broken, unrecorded, cleaned, protected, small, quick, together]
    if 'release' in binary.parts:
        # Only a debug build records sooner than after ten seconds, or fails on demand.
        cases = [case for case in cases if case not in (killed, together, flushed, resuming, full, unreadable, on_zfs)]
    elif sys.platform != 'linux':
        cases.remove(on_zfs)
    # Each has a server with many connections, and macOS allows 256 open files.
    with ThreadPoolExecutor(8) as pool:
        running = {case.__name__: pool.submit(case, Download(binary, directory, case.__name__)) for case in cases}
        failed = {name: run.exception() for name, run in running.items() if run.exception()}
    for name, error in failed.items():
        print(f'{name}: {type(error).__name__}: {error}', file=sys.stderr)
    assert not failed, sorted(failed)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp:
        check(Path(sys.argv[1]), Path(temp).resolve())
