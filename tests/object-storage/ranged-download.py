"""Loopback HTTP downloads over several connections, from servers with quirks."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from threading import Condition, Event, Thread
import time

MIB = 1 << 20
# Enough for several connections from the start.
SIZE = 24 * MIB
CONTENT = b''.join(number.to_bytes(4, 'big') * 256 for number in range(SIZE // 1024))
# Each connection gets this many bytes a second, so that others get a chance.
PACE = 16 * MIB
OLD = 'Sun, 13 Sep 2020 12:26:40 GMT'


# So many requests come before the first response goes on, however slow the
# machine is. Of those not named here, one more than the first.
REQUESTS = {'plain': 3, 'dated': 3, 'interrupted': 3, 'expiring': 4,
            'weak': 1, 'unversioned': 1, 'fresh': 1, 'unannounced': 1}

# There it goes on once a range was answered here, which takes an expired link.
RENEWALS = {'renewed': '/renewed', 'misled': '/misled/other', 'unrenewed': '/unrenewed'}

# The query names the resource, or signs the link.
QUERIES = {'queried': '?id=a', 'resigned': '?sv=1&se=1&sig=a'}


class Source(BaseHTTPRequestHandler):
    """The first part of the path names the quirk."""
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def name(self):
        return self.path.split('/')[1].partition('?')[0]

    def waited(self, name):
        """Whether the first response can go on."""
        if name in RENEWALS:
            return RENEWALS[name] in self.server.answered
        return len(self.server.seen[name]) >= REQUESTS.get(name, 2)

    def do_HEAD(self):
        assert self.name() == 'regrown', self.path
        self.send_response(200)
        self.send_header('ETag', '"one"')
        self.send_header('Content-Length', str(SIZE + 100))
        self.end_headers()

    def do_GET(self):
        name = self.name()
        server, asked = self.server, self.headers['Range']
        with server.lock:
            seen = server.seen.setdefault(name, [])
            seen.append((self.path, self.client_address, asked))
            number = len(seen)
            server.lock.notify_all()
            server.active[name] = active = server.active.get(name, 0) + 1
        try:
            self.answer(name, asked, number, active)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        finally:
            with server.lock:
                server.active[name] -= 1
                if asked:
                    server.answered.add(self.path.partition('?')[0])
                    server.lock.notify_all()

    def answer(self, name, asked, number, active):
        headers = {'Accept-Ranges': 'bytes', 'ETag': '"one"', 'Last-Modified': OLD}
        if name == 'expiring':
            if self.path.count('/') == 1:
                return self.send(302, {'Location': f'/expiring/{number}'})
            # Each signed address serves two requests.
            with self.server.lock:
                uses = sum(path == self.path for path, _, _ in self.server.seen[name])
            if uses > 2:
                return self.send(403)
        if name in RENEWALS:
            # A signed link holds for ten more ranges. What has begun goes on.
            with self.server.lock:
                count = sum(range is not None for _, _, range in self.server.seen[name])
            if '?' not in self.path:
                again = asked and number > 2
                if name == 'unrenewed' and again:
                    return self.send(403)
                if name == 'renewed' and again:
                    # When it is asked for a new link, it first has an error, and is
                    # then busy for a second.
                    with self.server.lock:
                        self.server.refused += 1
                        turn = self.server.refused
                        until = self.server.began.setdefault(name, time.monotonic() + 1)
                        busy = time.monotonic() < until
                    if turn == 1:
                        return self.send(502)
                    if busy:
                        return self.send(503, {'Retry-After': '1'})
                path = '/misled/other' if name == 'misled' and again else f'/{name}/file'
                return self.send(302, {'Location': f'{path}?sv=1&sp=r&se={count}&sig={number}'})
            if count > int(self.path.partition('se=')[2].partition('&')[0]) + 10:
                return self.send(403)
        if name == 'limited' and active > 2:
            return self.send(503)
        if name == 'dated':
            del headers['ETag']
        if name == 'weak':
            headers['ETag'] = f'W/"{number}"'
        if name == 'unversioned':
            headers = {'Accept-Ranges': 'bytes', 'ETag': 'W/"one"'}
        if name == 'fresh':
            headers = {'Accept-Ranges': 'bytes', 'Last-Modified': self.date_time_string()}
        if self.path == '/queried?id=a' and asked:
            return self.send(302, {'Location': '/queried?id=b'})
        if name == 'resigned' and self.path.endswith('=a') and asked:
            return self.send(302, {'Location': '/resigned?sv=1&se=1&sig=b'})
        if name == 'conflicting':
            # Two answers to how long it is.
            self.send_response(200)
            for key, value in {**headers, 'Content-Length': '3', 'Transfer-Encoding': 'chunked'}.items():
                self.send_header(key, value)
            self.end_headers()
            return self.wfile.write(b'6\r\nabcdef\r\n0\r\n\r\n')
        if name == 'unannounced':
            del headers['Accept-Ranges']
        if name == 'replaced' and number > 1:
            # Whoever put the new file there kept the time.
            return self.send(200, {**headers, 'ETag': '"two"'}, CONTENT[::-1])
        if name == 'regrown' and number > 1:
            if asked:
                return self.send(403)
            # It breaks where the file ended before, which does not show.
            self.close_connection = True
            self.send_response(200)
            for key, value in {**headers, 'Connection': 'close'}.items():
                self.send_header(key, value)
            self.end_headers()
            return self.wfile.write(CONTENT)
        if asked is None or name == 'ignores':
            # The first response breaks. A later one does so only where ranges work.
            breaks = name in ('broken', 'renewed') or (name in ('replaced', 'regrown', 'turned', 'dropped', 'busy') and number == 1)
            length = 5 * MIB if breaks and asked is None else None
            return self.send(200, headers, CONTENT, length)
        condition = self.headers['If-Range']
        assert condition == headers.get('ETag', OLD), condition
        first, last = map(int, asked.removeprefix('bytes=').split('-'))
        if name == 'moved' and self.path == '/moved':
            return self.send(302, {'Location': '/moved/elsewhere'})
        if name == 'delayed':
            with self.server.lock:
                began = self.server.began.setdefault(name, time.monotonic())
            if asked and time.monotonic() > began + 0.5:
                # It was quick at first.
                time.sleep(3)
        if name == 'turned' and asked and number > 2:
            return self.send(403)
        if name == 'busy' and number > 6:
            # So many requests are allowed, and then none for a while.
            with self.server.lock:
                until = self.server.began.setdefault(name, time.monotonic() + 6)
            if time.monotonic() < until:
                return self.send(429, {'Retry-After': '1'})
        if name == 'dropped' and asked and number > 2:
            self.close_connection = True
            return None
        if name == 'overlong':
            headers['Content-Range'] = f'bytes {first}-{last}/{SIZE}'
            return self.send(206, headers, CONTENT)
        if name == 'shifted':
            first += 1
        if name == 'mixed' and number % 2:
            # Another machine behind the same name.
            return self.send(200, {**headers, 'ETag': '"other"'}, CONTENT)
        if name == 'unlabelled':
            del headers['ETag']
        if name in RENEWALS and '&se=0&' in self.path:
            # All of the file takes more of these than the first link serves.
            last = min(last, first + MIB - 1)
        headers['Content-Range'] = f'bytes {first}-{last}/{SIZE}'
        length = MIB // 4 if name == 'broken' else None
        if name == 'stalled' and number == 2:
            length = -1
        if name in ('turned', 'dropped'):
            length = (last + 1 - first) // 2
        elsewhere = (self.path in ('/moved/elsewhere', '/queried?id=b', '/resigned?sv=1&se=1&sig=b')
                     or self.path.startswith('/misled/other'))
        content = CONTENT[::-1] if elsewhere else CONTENT
        return self.send(206, headers, content[first:last + 1], length)

    def send(self, status, headers=None, data=b'', length=None):
        """Close the connection after `length` bytes, or stall soon if that is negative."""
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        name = self.name()
        slow = {'delayed': 8, 'renewed': 8}
        pace = PACE / slow.get(name, 1)
        if length is not None or name == 'hangup':
            # Without saying so.
            self.close_connection = True
        if length is not None:
            data = data[:length if length >= 0 else len(data) // 2]
        if self.headers['Range'] is None and len(data) > MIB:
            self.wfile.write(data[:MIB])
            data = data[MIB:]
            with self.server.lock:
                self.server.lock.wait_for(lambda: self.waited(name), 30)
        began = time.monotonic()
        for start in range(0, len(data), MIB // 4):
            self.wfile.write(data[start:start + MIB // 4])
            time.sleep(max(0, began + start / pace - time.monotonic()))
        if length == -1:
            self.server.release.wait(50)


def command(binary, directory, server, name, target, *options):
    env = {**os.environ, 'SYQ_NO_UPDATE_CHECK': '1', 'XDG_CACHE_HOME': str(directory / 'cache'),
           'NO_PROXY': '*', 'no_proxy': '*'}
    if name in RENEWALS:
        env['SYQ_TEST_HTTP_LINK_LASTS_MS'] = '0'
    process = subprocess.Popen([binary, 'cp', f'http://127.0.0.1:{server.server_port}/{name}', '--as', target, *options],
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return process


def download(binary, directory, server, name, error=None):
    target = directory / name
    target.write_bytes(b'keep this file')
    began = time.monotonic()
    options = ['--results-fd=1']
    if name == 'capped':
        options.append('--resource-limits=bandwidth=12M')
    process = command(binary, directory, server, name + QUERIES.get(name, ''), target, *options)
    try:
        output = process.communicate(timeout=60)
    finally:
        process.kill()
    events = [json.loads(line) for line in output[0].splitlines()]
    [operation] = [r for r in events if r['type'] == 'operation_result']
    assert events[-1]['type'] == 'result' and events[-1]['exit_code'] == process.returncode
    assert 'sig=' not in output[0] + output[1]
    if error is None:
        assert process.returncode == 0, (name, output)
        assert target.read_bytes() == CONTENT, f'{name}: wrong content'
        assert operation['disposition'] == 'succeeded' and operation['bytes'] == SIZE
        assert events[-1]['bytes_transferred'] == SIZE and events[-1]['files_transferred'] == 1
    else:
        assert process.returncode != 0 and error in output[1], (name, output)
        assert target.read_bytes() == b'keep this file', name
        assert operation['disposition'] == 'failed' and events[-1]['files_transferred'] == 0
    ranged = [seen for seen in server.seen[name] if seen[2]]
    whole = [seen for seen in server.seen[name] if not seen[2]]
    return whole, ranged, time.monotonic() - began


def check(binary, directory, server):
    names = ['plain', 'dated', 'capped', 'limited', 'ignores', 'shifted', 'unlabelled', 'moved', 'queried', 'resigned',
             'overlong', 'mixed', 'busy', 'hangup', 'broken', 'turned', 'dropped', 'delayed', 'expiring', 'stalled',
             'weak', 'unversioned', 'fresh', 'unannounced']
    # Only a debug build asks for a new link again within ten seconds.
    renewals = list(RENEWALS) if 'debug' in Path(binary).parts else []
    names += renewals
    with ThreadPoolExecutor(len(names) + 3) as pool:
        regrown = pool.submit(download, binary, directory, server, 'regrown', 'length differs')
        conflicting = pool.submit(download, binary, directory, server, 'conflicting', 'length differs')
        replaced = pool.submit(download, binary, directory, server, 'replaced', 'changed during the download')
        results = dict(zip(names, pool.map(lambda name: download(binary, directory, server, name), names)))
        replaced.result()
        conflicting.result()
        regrown.result()
    for name in ('plain', 'dated'):
        whole, ranged, _ = results[name]
        assert len(whole) == 1 and len(ranged) >= 2, (name, whole, ranged)
    whole, ranged, took = results['capped']
    assert len(whole) == 1 and ranged and took >= SIZE / (12 * MIB) - 0.15, results['capped']
    # Connections serve several requests, though a busy machine can end one of
    # these downloads before any has to.
    reused = [len({client for _, client, _ in results[name][1]}) < len(results[name][1])
              for name in ('plain', 'dated', 'limited', 'broken')]
    assert any(reused), results
    # A server that refuses more is not asked again and again.
    assert len(results['limited'][1]) < 40, len(results['limited'][1])
    for name in ('ignores', 'shifted', 'unlabelled', 'moved', 'queried', 'resigned', 'overlong'):
        whole, ranged, _ = results[name]
        # Each of up to 15 further connections is refused once. A redirect takes two requests.
        most = 15 * (2 if name in ('moved', 'queried', 'resigned') else 1)
        assert len(whole) == 1 and 1 <= len(ranged) <= most, (name, len(whole), len(ranged))
    assert len(results['broken'][1]) >= (SIZE - 5 * MIB) // (MIB // 4)
    # The first response goes on after its address has expired.
    assert sum(path == '/expiring' for path, _, _ in results['expiring'][0]) == 1, results['expiring']
    for name in ('expiring', *renewals):
        whole, ranged, took = results[name]
        # Never all of it anew, but for the redirect.
        assert len(whole) == 2, (name, whole)
        asked = [path for path, _, _ in ranged if path == f'/{name}']
        links = {path for path, _, _ in ranged if path != f'/{name}'}
        if name == 'expiring':
            # Its links are never to the same place. So it is not asked again soon.
            assert len(asked) <= 1 or took > 9, (took, asked)
            continue
        assert asked, (name, links)
        if name == 'renewed':
            # The first response broke, too. One connection asks for a new link for all.
            assert len(links) >= 2 and len(asked) <= len(ranged) / 10 + 4, (len(links), len(asked), len(ranged))
        elif name == 'misled':
            # There is another file, though with the same ETag and size.
            assert any(path.startswith('/misled/other') for path in links), links
    # Slow answers are not asked for again and again.
    asked = Counter(range for _, _, range in results['delayed'][1])
    assert max(asked.values()) <= 3 and len(asked) < 200, asked
    # The server sent part of a range and then nothing but whole files.
    for name in ('turned', 'dropped'):
        assert len(results[name][0]) == 2, (name, results[name])
    # A busy server is asked again later, and not for the whole file.
    assert len(results['busy'][0]) == 1, results['busy']
    # Others took over long before the connection would have timed out.
    assert results['stalled'][2] < 30, results['stalled'][2]
    # Nothing would show that the ranges belong to the same version.
    for name in ('weak', 'unversioned', 'fresh', 'unannounced'):
        assert not results[name][1], (name, results[name][1])
    interrupt(binary, directory, server)
    # What a rerun can complete stays. The replaced file is gone from the server.
    left = {path.name.removeprefix('.').partition('.')[0] for path in directory.glob('.*syq-tmp*')}
    assert left == {'interrupted', 'regrown'}, left


def interrupt(binary, directory, server):
    """A signal while several connections read ends the download soon."""
    target = directory / 'interrupted'
    process = command(binary, directory, server, 'interrupted', target)
    try:
        deadline = time.monotonic() + 30
        while len(server.seen.get('interrupted', [])) < 3:
            assert process.poll() is None and time.monotonic() < deadline, 'no further connection'
            time.sleep(0.01)
        process.send_signal(signal.SIGTERM)
        _, stderr = process.communicate(timeout=10)
    finally:
        process.kill()
    assert process.returncode != 0 and 'cancelled' in stderr, stderr
    assert not target.exists()


if __name__ == '__main__':
    # A connection that is turned away tries again only after seconds.
    ThreadingHTTPServer.request_queue_size = 512
    with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer(('127.0.0.1', 0), Source) as server:
        server.seen, server.active, server.began, server.answered, server.refused = {}, {}, {}, set(), 0
        server.lock, server.release = Condition(), Event()
        server.daemon_threads = True
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            check(sys.argv[1], Path(temp).resolve(), server)
        finally:
            server.release.set()
            server.shutdown()
            thread.join()
