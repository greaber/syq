"""The processes of a sandbox, which is a process namespace of its own."""
import os
import signal
import time

KEEP = set()  # processes that outlive a case, such as the sandbox's SSH server


def processes():
    """Everything a command left running."""
    me = os.getpid()
    return [int(p) for p in os.listdir("/proc")
            if p.isdigit() and int(p) not in (1, me) and int(p) not in KEEP and runs(p)]


def runs(pid):
    try:
        with open(f"/proc/{pid}/stat") as file:
            name, _, rest = file.read().partition("(")[2].rpartition(")")
        return rest.split()[0] != "Z" and name not in ("sshfs", "sftp-server")
    except OSError:
        return False


def clear_processes(grace):
    """Wait up to `grace` seconds for what a command left running, then end it."""
    until = time.monotonic() + grace
    while (left := processes()) and time.monotonic() < until:
        time.sleep(.002)
    for pid in left:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    while processes():
        time.sleep(.002)
    try:
        while os.waitpid(-1, os.WNOHANG)[0]:
            pass
    except ChildProcessError:
        pass
