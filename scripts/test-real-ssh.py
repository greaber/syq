#!/usr/bin/env python3
"""Local-only real OpenSSH integration tests in an isolated Docker Compose project.

Usage: scripts/test-real-ssh.py [--profile max-sessions-1]
       [--suite core|benchmark|storage|metadata] [--image NAME]
       [--case TEXT]... [--cases-from FILE]
       [--skip-case TEXT]... [--skip-cases-from FILE] [--jobs N]
       scripts/test-real-ssh.py --list-cases

--image uses an already loaded lab image built from this checkout instead of
building one, and leaves it in place afterwards. CI builds the image once and
runs the suites in parallel jobs.

--case runs the core suite's shared setup and final checks with only the cases
whose names contain TEXT (ignoring case); repeat it to add cases. --skip-case
runs every selected case except those whose names contain TEXT. --cases-from
and --skip-cases-from read one TEXT per line, ignoring blank lines and lines
starting with #. Each TEXT must match at least one case. --list-cases prints
the core suite's case names. Subsets are for iteration: run the whole suite
when it is relevant to a change.

The core suite's cases form groups that need nothing from each other. Each group
gets a lab of its own, and --jobs sets how many run at once (default: 6, or
fewer on a small machine). A failed case ends only its own group.
"""
import re
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time

from tooling import ForwardSignals

USAGE = ("usage: scripts/test-real-ssh.py [--profile max-sessions-1] "
         "[--suite core|benchmark|storage|metadata] [--image NAME] "
         "[--case TEXT]... [--cases-from FILE] [--skip-case TEXT]... "
         "[--skip-cases-from FILE] [--jobs N] | --list-cases")
SCENARIOS = "tests/real-ssh/scenarios.sh"
CASE_HEADER = re.compile(r"^printf 'case: (.*)\\n'$")
# Ends a group: the cases after it need nothing from those before it.
NEW_GROUP = "# The cases from here on run in another lab."
FINAL_CHECKS = "# Final checks after every selected case."
# The entrypoint runs these checks as root before the scenarios.
ROOT_SECURITY = "privileged copies keep root security checks"
# Measured relative weights (seconds) for longest-first parallel scheduling so
# slow labs start immediately instead of trailing alone at the end. Keyed by
# case name so --case/--skip-case subsets still weight remaining work accurately.
HEAVY_CASE_WEIGHTS = {
    "forward copies authorized through the return connection": 210,
    "copies between two other servers run on the enrolled source": 170,
    "remote commands run through the return connection": 150,
    "servers copy files from the laptop it approves": 125,
    "login keys sign restricted copies": 120,
    "copies between a server and a bucket signed by the invoking machine": 120,
    "storage authorization through the return connection": 110,
    "privileged copies keep root security checks": 100,
    "restricted copies refuse an SSH control-plane destination": 95,
    "native tools reuse laptop-approved account connections": 80,
    "return heartbeat timeout reconnects without toggling persistence": 70,
    "restricted SSH worker handshake, revocation, and resume": 70,
    "a copy refused by a receiver of another build updates it on the next copy": 70,
    "destination coordinator with the reversed constrained-agent edge": 70,
    "hardlinks survive SSH and TCP copies, updates, reruns, and pulls": 45,
}


def default_jobs(cpu_count=None):
    """Default parallel lab count: at most one lab per available CPU (clamped to
    2..=6) so 4-CPU CI runners do not oversubscribe heavy SSH labs."""
    if cpu_count is None:
        cpus = getattr(os, "process_cpu_count", os.cpu_count)()
    else:
        cpus = cpu_count
    return min(6, max(2, cpus or 2))


def schedule_groups(groups):
    """Order groups longest-first (preserving file order on ties) for parallel runs."""
    def weight(group):
        known = [HEAVY_CASE_WEIGHTS[name] for name in group if name in HEAVY_CASE_WEIGHTS]
        return max(known) if known else 5 * len(group)
    return sorted(groups, key=weight, reverse=True)


class Die(Exception):
    pass


def scenario_parts(text):
    """Split the core scenarios into setup, named cases and final checks."""
    lines = text.splitlines(keepends=True)
    setup, cases, final = [], [], None
    for line in lines:
        header = CASE_HEADER.match(line.rstrip("\n"))
        if final is not None:
            final.append(line)
        elif line.rstrip("\n") == FINAL_CHECKS:
            final = [line]
        elif header:
            cases.append((header.group(1), [line]))
        elif cases:
            cases[-1][1].append(line)
        else:
            setup.append(line)
    if not cases or final is None:
        raise Die(f"cannot find the cases and final checks in {SCENARIOS}")
    return setup, cases, final


def case_groups(text):
    """The names of the core cases, by the lab they share."""
    groups = [[ROOT_SECURITY]]
    for line in text.splitlines():
        header = CASE_HEADER.match(line)
        if header:
            groups[-1].append(header.group(1))
        elif line == NEW_GROUP:
            groups.append([])
    return groups


def matching_cases(names, patterns):
    matched = set()
    for pattern in patterns:
        matches = [name for name in names if pattern.casefold() in name.casefold()]
        if not matches:
            raise Die(f"no real-SSH case name contains: {pattern}")
        matched.update(matches)
    return matched


def select_cases(names, includes, skips):
    selected = matching_cases(names, includes) if includes else set(names)
    selected -= matching_cases(names, skips)
    if not selected:
        raise Die("no real-SSH cases remain selected")
    return selected


def latest_case(path, first):
    """What a running group's output says it is at."""
    with open(path, errors="replace") as log:
        cases = [line for line in log if line.startswith("case: ")]
    return cases[-1].strip() if cases else f"starting: {first}"


def run_groups(groups, jobs, profile, image, state, earlier):
    """Run each group of cases with this script in a lab of its own, `jobs` at a
    time. Each group's output goes to a file in `state` and is printed when it
    ends. `earlier` handled signals until now."""
    waiting = schedule_groups(groups)
    running = []
    failed = []
    received = []
    told = set()

    def tell_children():
        """Pass the first signal on, once, to each child that is known."""
        for child, *_ in running:
            if child not in told and child.poll() is None:
                told.add(child)
                child.send_signal(received[0])

    def receive(signum, frame):
        received.append(signum)
        tell_children()

    for signum in ForwardSignals.SIGNALS:
        signal.signal(signum, receive)
    if earlier.received is not None:
        received.append(earlier.received)
    started = time.monotonic()
    next_report = started + 30
    try:
        while running or (waiting and not received):
            while waiting and len(running) < jobs and not received:
                cases = waiting.pop(0)
                path = f"{state}/group-{len(groups) - len(waiting)}"
                with open(f"{path}.cases", "w") as listed:
                    listed.write("\n".join(cases))
                with open(f"{path}.log", "w") as log:
                    # Its own session: a terminal's Ctrl-C reaches it once, from here.
                    child = subprocess.Popen(
                        [sys.executable, os.path.abspath(__file__), "--profile", profile,
                         "--image", image, "--jobs", "1", "--cases-from", f"{path}.cases"],
                        stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                running.append((child, cases, path, time.monotonic()))
                if received:  # while the child was starting
                    tell_children()
            for entry in running[:]:
                child, cases, path, began = entry
                if child.poll() is None:
                    continue
                running.remove(entry)
                with open(f"{path}.log", errors="replace") as log:
                    shutil.copyfileobj(log, sys.stdout)
                if child.returncode:
                    failed.append(cases)
                print(f"real-SSH group {'failed' if child.returncode else 'passed'} in "
                      f"{time.monotonic() - began:.0f}s; {len(running)} running, "
                      f"{len(waiting)} waiting: {cases[0]}", flush=True)
            if running and time.monotonic() >= next_report:
                next_report = time.monotonic() + 30
                print(f"{time.monotonic() - started:.0f}s: {len(waiting)} groups waiting, running:",
                      *(latest_case(f"{path}.log", cases[0]) for _, cases, path, _ in running),
                      sep="\n  ", flush=True)
            time.sleep(0.2)
    finally:
        # Only an unexpected error leaves any running.
        for child, *_ in running:
            child.terminate()
        for child, *_ in running:
            child.wait()
    if received:
        raise SystemExit(128 + received[0])
    if failed:
        print("failed real-SSH groups, by their first case (a failed case ends its group):",
              *(cases[0] for cases in failed), sep="\n  ")
        return 1
    print(f"real-SSH suite passed in {time.monotonic() - started:.0f}s: {len(groups)} groups, "
          f"{jobs} at a time (profile {profile})")
    return 0


def read_patterns(path):
    try:
        with open(path) as listed:
            return [line.strip() for line in listed
                    if line.strip() and not line.lstrip().startswith("#")]
    except OSError as error:
        raise Die(f"cannot read {path}: {error}")


def main():
    try:
        return lab()
    except Die as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


def lab():
    for command in ("docker", "git", "ssh-keygen"):
        if not shutil.which(command):
            raise Die(f"real-SSH tests need {command}")
    if subprocess.run(["docker", "compose", "version"], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        raise Die("real-SSH tests need Docker Compose")

    profile = "default"
    suite = "core"
    image = None
    includes = []
    skips = []
    jobs = default_jobs()
    arguments = sys.argv[1:]
    if arguments == ["--list-cases"]:
        return list_cases()
    while arguments:
        if arguments[0] not in ("--profile", "--suite", "--image", "--case", "--cases-from",
                                "--skip-case", "--skip-cases-from", "--jobs"):
            raise Die(USAGE)
        if len(arguments) < 2:
            raise Die(f"missing value for {arguments[0]}")
        if arguments[0] == "--profile":
            profile = arguments[1]
        elif arguments[0] == "--suite":
            suite = arguments[1]
        elif arguments[0] == "--image":
            image = arguments[1]
        elif arguments[0] == "--case":
            includes.append(arguments[1])
        elif arguments[0] == "--cases-from":
            includes += read_patterns(arguments[1])
        elif arguments[0] == "--skip-case":
            skips.append(arguments[1])
        elif arguments[0] == "--jobs":
            if not arguments[1].isdecimal() or int(arguments[1]) < 1:
                raise Die(f"--jobs needs a positive number, not {arguments[1]}")
            jobs = int(arguments[1])
        else:
            skips += read_patterns(arguments[1])
        arguments = arguments[2:]
    subset = bool(includes or skips)
    if suite not in ("core", "benchmark", "storage", "metadata"):
        raise Die(f"unknown real-SSH test suite: {suite}")
    if suite == "benchmark" and profile != "default":
        raise Die("the benchmark suite requires the default SSH profile")
    if subset and suite != "core":
        raise Die("case selection options select cases of the core suite")
    if image is not None and subprocess.run(
            ["docker", "image", "inspect", image], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL).returncode:
        raise Die(f"no loaded Docker image named {image}")

    toplevel = subprocess.run(["git", "rev-parse", "--show-toplevel"], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True)
    if toplevel.returncode:
        raise Die("run this from a syq checkout")
    root = toplevel.stdout.rstrip("\n")
    os.chdir(root)

    compose_file = f"{root}/tests/real-ssh/compose.yaml"
    if not os.path.isfile(compose_file):
        raise Die(f"missing {compose_file}")
    compose_files = ["--file", compose_file]
    if profile == "max-sessions-1":
        compose_files += ["--file", f"{root}/tests/real-ssh/compose.max-sessions-1.yaml"]
    elif profile != "default":
        raise Die(f"unknown real-SSH test profile: {profile}")
    scenarios = open(f"{root}/{SCENARIOS}").read()
    setup, cases, final = scenario_parts(scenarios)
    selected = select_cases([ROOT_SECURITY, *(name for name, _ in cases)], includes, skips)
    groups = case_groups(scenarios)
    if sum(groups, []) != [ROOT_SECURITY, *(name for name, _ in cases)]:
        raise Die(f"the groups in {SCENARIOS} do not hold every case once, in order")
    groups = [[name for name in group if name in selected] for group in groups]
    groups = [group for group in groups if group]
    split = suite == "core" and jobs > 1 and len(groups) > 1
    os.makedirs(f"{root}/target", exist_ok=True)
    # Docker Compose project names allow only lowercase letters, digits,
    # hyphens, and underscores; a hexadecimal token keeps the name valid.
    token = secrets.token_hex(4)
    state = f"{root}/target/real-ssh.{token}"
    os.mkdir(state, 0o700)
    project = f"syq-real-ssh-{token}"
    os.environ["SYQ_REAL_SSH_IMAGE"] = image or f"{project}-node"
    os.environ["SYQ_REAL_SSH_STATE"] = state
    os.environ["SYQ_REAL_SSH_SUITE"] = suite
    compose = ["docker", "compose", "--project-name", project, *compose_files]
    mount = []
    if subset and not split:
        os.environ["SYQ_REAL_SSH_ROOT_SECURITY"] = "1" if ROOT_SECURITY in selected else "0"
        script = f"{state}/scenarios.sh"
        with open(script, "w") as filtered:
            filtered.writelines(setup)
            for name, lines in cases:
                if name in selected:
                    filtered.writelines(lines)
            # The full suite ends with persistence off; a subset may skip
            # the case that turns it off. Otherwise the final checks must
            # find what a case left running.
            filtered.write('if [ -n "${laptop_receives:-}" ]; then syq persist off >/dev/null; fi\n')
            filtered.writelines(final)
        os.chmod(script, 0o755)
        mount = ["--volume", f"{script}:/usr/local/libexec/syq-real-ssh-scenarios:ro"]
        print(f"selected {len(selected)} real-SSH cases:")
        for name in [ROOT_SECURITY, *(name for name, _ in cases)]:
            if name in selected:
                print(f"  {name}")

    children = ForwardSignals()

    def run(*args):
        status, _ = children.run(*args)
        if status:
            raise SystemExit(status)

    passed = False
    try:
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "syq real-SSH test", "-f",
            f"{state}/id_ed25519")
        revision = subprocess.run(["git", "rev-parse", "--short=12", "HEAD"],
                                  stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
        if subprocess.run(["git", "status", "--porcelain", "--untracked-files=normal"],
                          stdout=subprocess.PIPE, text=True, check=True).stdout.strip():
            revision += " (dirty)"
        print(f"real-SSH lab for syq {revision} (profile {profile}, suite {suite})")
        run(*compose, "config", "--quiet")
        if image is None:
            build_started = time.monotonic()
            run(*compose, "build", "runner")
            print(f"real-SSH build: {time.monotonic() - build_started:.0f}s", flush=True)
        else:
            print(f"real-SSH lab image: {image}")
        if split:
            status = run_groups(groups, jobs, profile, os.environ["SYQ_REAL_SSH_IMAGE"],
                                state, children)
            passed = status == 0
            return status
        execution_started = time.monotonic()
        run(*compose, "up", "--detach", "--wait", "--wait-timeout", "60", "source", "destination")
        run(*compose, "run", "--rm", "--no-deps", *mount, "runner")
        passed = True
        print(f"real-SSH integration tests passed for syq {revision} (profile {profile}, suite "
              f"{suite}) in {time.monotonic() - execution_started:.0f}s excluding build")
    finally:
        children.shield()
        sys.stdout.flush()
        cleanup(compose, state, root, passed, remove_image=image is None, ran_lab=not split)
    return 0


def list_cases():
    toplevel = subprocess.run(["git", "rev-parse", "--show-toplevel"], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True)
    if toplevel.returncode:
        raise Die("run this from a syq checkout")
    _, cases, _ = scenario_parts(open(f"{toplevel.stdout.rstrip()}/{SCENARIOS}").read())
    print(ROOT_SECURITY)
    for name, _ in cases:
        print(name)
    return 0


def cleanup(compose, state, root, passed, remove_image, ran_lab):
    if not passed and ran_lab:
        with open(f"{state}/compose.log", "w") as log:
            subprocess.run([*compose, "logs", "--no-color", "--timestamps"], stdout=log,
                           stderr=subprocess.STDOUT)
    subprocess.run([*compose, "down", "--volumes", "--remove-orphans"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if remove_image:
        subprocess.run(["docker", "image", "rm", os.environ["SYQ_REAL_SSH_IMAGE"]],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        os.remove(f"{state}/id_ed25519")
    except FileNotFoundError:
        pass
    if passed:
        if os.path.dirname(state) == f"{root}/target" and os.path.basename(state).startswith("real-ssh."):
            shutil.rmtree(state)
        else:
            print(f"refusing to remove unexpected state path {state}", file=sys.stderr)
    else:
        print(f"real-SSH diagnostics retained in {state}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
