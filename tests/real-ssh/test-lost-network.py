#!/usr/bin/env python3
"""Copies whose network goes away, for a while and for good.

First the destination drops all packets from the runner for a while. Every copy
goes on afterwards, over the same connections.

Then it drops the packets of all connections that are open, and lets new ones in,
as if the runner had joined another network. Nobody tells either end. syq finds
out by itself: downloads finish over new connections, and uploads bring everything
over and then say how to finish the copy.
"""
import os
import subprocess
import tempfile
import time

import syq_real_ssh_lab as lab

ROOT = "/tmp/syq-real-ssh/lost-network"
SIZE_MB = 24
# The copies take about 100 seconds, without the time in which nothing arrives.
LIMITS = ["--resource-limits", "bandwidth=256"]
AWAY_SECONDS = 25
ADVICE = ("syq: the connection to destination was lost before the copy was finished. "
          "Run the same command again: it goes on where this one stopped.")
# syq makes the connections for OpenSSH itself, for which the lab's script stands in.
ENVIRONMENT = {**os.environ, "SYQ_TEST_SSH_SCRIPT": "1"}
ROUTES = {"udp": [], "tcp": ["--no-udp"], "ssh": ["--no-tcp"]}

# Both run as root on the destination.
AWAY = f'''
rule="-p tcp -s ${{SSH_CONNECTION%% *}} -j DROP"
iptables -w -I INPUT $rule && iptables -w -I INPUT -p udp -j DROP
nohup sh -c "sleep {AWAY_SECONDS}; iptables -w -D INPUT $rule; iptables -w -D INPUT -p udp -j DROP" \\
    >/dev/null 2>&1 </dev/null &
'''
LOSE = '''
import os, subprocess
own = int(os.environ["SSH_CONNECTION"].split()[1])
def rule(*arguments):
    subprocess.run(["iptables", "-w", "-I", *arguments, "-j", "DROP"], check=True)
lost = 0
for table in ("/proc/net/tcp", "/proc/net/tcp6"):
    for line in open(table).readlines()[1:]:
        fields = line.split()
        here, there = (int(address.rsplit(":", 1)[1], 16) for address in fields[1:3])
        if fields[3] == "01" and there != own:
            rule("INPUT", "-p", "tcp", "--dport", str(here), "--sport", str(there))
            rule("OUTPUT", "-p", "tcp", "--sport", str(here), "--dport", str(there))
            lost += 1
rule("INPUT", "-p", "udp")
print(lost)
'''


def as_root(*command, stdin=None):
    return lab.run("ssh", "root@destination", *command, stdin=stdin)


class Copy:
    def __init__(self, way, route):
        self.name = f"{way}-{route}"
        self.is_upload = way == "upload"
        self.here, self.there = (f"{ROOT}/{side}-{self.name}" for side in ("here", "there"))
        where = (["--srcs-in", f"{ROOT}/source", "--to", "destination", "--into", self.there]
                 if self.is_upload else
                 ["--from", "destination", "--srcs-in", f"{ROOT}/source", "--into", self.here])
        self.command = ["syq", "cp", "--no-progress", *LIMITS, *ROUTES[route], *where]
        self.output = tempfile.TemporaryFile()
        self.process = subprocess.Popen(self.command, stdin=subprocess.DEVNULL,
                                        stdout=self.output, stderr=self.output,
                                        env=ENVIRONMENT, start_new_session=True)

    def text(self):
        self.output.seek(0)
        return self.output.read().decode(errors="replace")

    def runs(self):
        assert self.process.poll() is None, (self.name, self.process.returncode, self.text())

    def digest(self):
        command = f"cd {self.there if self.is_upload else self.here} && sha256sum file small/*"
        return (lab.remote("destination", command) if self.is_upload
                else lab.run("sh", "-c", command))

    def finish(self, expected):
        status = self.process.wait(timeout=240)
        text = self.text()
        print(f"--- {self.name}: status {status}\n{text}", flush=True)
        if self.is_upload:
            assert status == 1, (self.name, status)
            assert text.rstrip().endswith(ADVICE), self.name
            # Everything is there. What is missing is the end.
            assert self.digest() == expected, self.name
            started = time.monotonic()
            print(lab.run(*self.command, timeout=60, env=ENVIRONMENT), flush=True)
            print(f"The second run took {time.monotonic() - started:.1f} s", flush=True)
        else:
            assert status == 0, (self.name, status)
        assert self.digest() == expected, self.name


def main():
    source = f"{ROOT}/source"
    make = (f"rm -rf {ROOT} && mkdir -p {source}/small && cd {source}"
            f" && head -c {SIZE_MB}M /dev/urandom > file"
            " && for n in 1 2 3 4 5; do head -c 9000 /dev/urandom > small/$n; done")
    lab.run("sh", "-c", make)
    lab.run("sh", "-c", f"ssh destination 'mkdir -p {ROOT}' && scp -rpq {source} destination:{ROOT}/")
    expected = lab.run("sh", "-c", f"cd {source} && sha256sum file small/*")
    rules = as_root("iptables-save")
    copies = [Copy(way, route) for route in ROUTES for way in ("download", "upload")]
    try:
        time.sleep(15)
        for copy in copies:
            copy.runs()
        print(f"The network is away for {AWAY_SECONDS} seconds", flush=True)
        as_root(AWAY)
        time.sleep(AWAY_SECONDS + 15)
        for copy in copies:
            copy.runs()
            assert "the network has lost" not in copy.text(), (copy.name, copy.text())
        print("The network loses every connection", flush=True)
        lost = int(as_root("python3", "-", stdin=LOSE))
        assert lost >= len(copies), lost
        lab.wait_for("each copy to notice", lambda: [
            copy.name for copy in copies if "the network has lost" not in copy.text()],
            timeout=100, done=lambda missing: not missing)
        for copy in copies:
            copy.finish(expected)
    finally:
        for copy in copies:
            lab.stop(copy.process)
        as_root("iptables-restore", stdin=rules)
        # Nobody told the destination either, so what it ran for the lost connections
        # can still be there.
        as_root("pkill -x syq || true")


main()
