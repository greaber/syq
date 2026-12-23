"""The machine copies run in, the builds that run there, and their results.

Copies run in User-Mode Linux with a clock that jumps to the next event when
nothing is left to do. Waiting for slow storage takes no real time, computing
takes no virtual time, and it does not matter how busy the host is. Copies
from slow storage repeat to within milliseconds. Others can differ by a few
percent from run to run. That is less than a difference that counts, so
results are kept instead of being measured again.
"""
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
import fcntl
import functools
import hashlib
import inspect
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import NamedTuple

from tooling import ToolError, output, sha256_file
from wind_tunnel import judge

ROOT = Path(__file__).resolve().parents[2]
GUEST = ROOT / "tests/wind-tunnel"


def cache_directory():
    override = os.environ.get("SYQ_WIND_TUNNEL_CACHE")
    if override:
        return Path(override).expanduser().resolve()
    cache = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return (Path(cache).expanduser() / "syq/wind-tunnel").resolve()


WORK = cache_directory()

# Matches BINARY_INPUTS in build.rs: changes outside these paths do not change
# the compiled syq executable.
BINARY_INPUTS = (
    "src", "crates", "schemas", "build.rs", "Cargo.toml", "Cargo.lock",
    ".cargo/config.toml", "rust-toolchain.toml",
)
BUILD_ENV_KEYS = (
    "RUSTC", "CARGO_BUILD_RUSTC", "RUSTUP_TOOLCHAIN", "LIBSQLITE3_FLAGS",
    "SYQ_RELEASE_BUILD", "SYQ_HELPER_RELEASE", "SYQ_NIX_REVISION",
)
# Mount points replaced by prepare_machine() inside the UML guest.
GUEST_MASKED = (Path("/proc"), Path("/sys"), Path("/tmp"), Path("/run"), Path("/root"))

KERNEL = "6.18.70"
KERNEL_SHA256 = "92226180b2aebb92a50e71842f84d94d032ac5bbca38adbb9fd975ddeba4c31c"
KERNEL_URL = f"https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{KERNEL}.tar.xz"
# Seconds one virtual machine may take before it is stopped, or real copies
# beyond the limits they have themselves.
PATIENCE = 600


class Build(NamedTuple):
    """A syq executable. `name` is what the user called it."""
    name: str
    revision: str
    program: Path
    # The whole commit, unless it was given as an executable.
    commit: str = None


class Locked:
    """Keep two runs of this tool from building the same thing at once."""

    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path

    def __enter__(self):
        self.file = open(self.path, "w", encoding="utf-8")
        fcntl.flock(self.file, fcntl.LOCK_EX)

    def __exit__(self, *_):
        self.file.close()


def say(text):
    print(text, file=sys.stderr, flush=True)


def tools_directory():
    cache = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(os.environ.get("SYQ_TOOLS_DIR") or Path(cache) / "syq/tools")


def require(*programs):
    missing = [program for program in programs if not shutil.which(program)]
    if missing:
        raise ToolError(f"this needs {', '.join(missing)}")


def generators():
    """Directories holding flex and bison, which configuring a kernel needs."""
    if shutil.which("flex") and shutil.which("bison"):
        return []
    if not shutil.which("nix"):
        raise ToolError("building the kernel needs flex and bison, or nix to fetch them")
    paths = output("nix", "--extra-experimental-features", "nix-command flakes", "build",
                   "--no-link", "--print-out-paths", "--inputs-from", str(ROOT),
                   "nixpkgs#flex", "nixpkgs#bison")
    return [f"{path}/bin" for path in paths.split()]


def kernel():
    """The virtual machine's kernel, built once for every checkout."""
    config = GUEST / "kernel.config"
    installed = tools_directory() / f"wind-tunnel-kernel-{KERNEL}-{sha256_file(config)[:12]}"
    program = installed / "linux"
    with Locked(tools_directory() / "wind-tunnel-kernel.lock"):
        if program.exists():
            return program
        require("curl", "tar", "xz", "make", "gcc", "bc")
        path = os.pathsep.join([*generators(), os.environ["PATH"]])
        say(f"Building the virtual machine's kernel, Linux {KERNEL} (once, about a minute)")
        with tempfile.TemporaryDirectory(dir=tools_directory()) as scratch:
            scratch = Path(scratch)
            archive = scratch / "linux.tar.xz"
            output("curl", "-fsSL", "--retry", "3", "-o", str(archive), KERNEL_URL)
            if sha256_file(archive) != KERNEL_SHA256:
                raise ToolError(f"{KERNEL_URL} does not have the expected SHA-256")
            output("tar", "-xJf", str(archive), "-C", str(scratch))
            source = scratch / f"linux-{KERNEL}"
            environment = dict(os.environ, ARCH="um", PATH=path)
            log = installed.with_name(f"{installed.name}.log")
            with open(log, "w", encoding="utf-8") as messages:
                for command in (["make", "x86_64_defconfig"],
                                ["scripts/kconfig/merge_config.sh", "-m", ".config", str(config)],
                                ["make", "olddefconfig"],
                                ["nice", "make", f"-j{os.cpu_count()}", "linux"]):
                    if subprocess.run(command, cwd=source, env=environment, stdout=messages,
                                      stderr=subprocess.STDOUT, check=False).returncode:
                        raise ToolError(f"the kernel did not build; see {log}")
            built = scratch / "installed"
            built.mkdir()
            shutil.copy2(source / "linux", built)
            built.rename(installed)
    return program


@functools.lru_cache(maxsize=8)
def _rustc_version(compiler, _toolchain, _path):
    return output(compiler, "-V", cwd=ROOT).strip()


def build_flags(release):
    flags = {name: value for name, value in os.environ.items()
             if "RUSTFLAGS" in name or name.startswith("CARGO_PROFILE_")}
    return flags | ({} if release else QUICK)


def build_recipe(release, flags=None):
    """Hash every compiler and build-script environment input that affects the
    built executable."""
    inputs = dict(build_flags(release) if flags is None else flags)
    for key in BUILD_ENV_KEYS:
        if key in os.environ:
            inputs[key] = os.environ[key]
    compiler = os.environ.get("RUSTC") or os.environ.get("CARGO_BUILD_RUSTC") or "rustc"
    inputs["rustc"] = _rustc_version(
        compiler, os.environ.get("RUSTUP_TOOLCHAIN"), os.environ.get("PATH"))
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()[:12]


def guest_digest():
    """Fingerprint of tests/wind-tunnel sources and compiler settings."""
    files = [GUEST / "Cargo.toml", GUEST / "Cargo.lock",
             *sorted(path for path in (GUEST / "src").rglob("*") if path.is_file())]
    parts = [(str(path.relative_to(GUEST)), sha256_file(path)) for path in files]
    parts.append(("recipe", build_recipe(release=True)))
    return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()[:16]


def require_guest_visible(path, label):
    """Reject paths shadowed by the UML guest's mounts before launching a VM."""
    resolved = Path(path).resolve()
    for masked in GUEST_MASKED:
        for candidate in (masked, masked.resolve()):
            if resolved == candidate or candidate in resolved.parents:
                raise ToolError(
                    f"{label} ({resolved}) cannot live under {masked}: the virtual machine "
                    f"mounts over {masked}; set SYQ_WIND_TUNNEL_CACHE elsewhere")


def guest():
    """The guest program and the library it preloads, from this checkout. Built
    in this checkout's own Cargo target directory so worktrees never share
    mutable build intermediates, then installed immutably by source digest in
    the shared cache."""
    key = guest_digest()
    slot = WORK / "guest" / key
    installed = [slot / name for name in ("wind-tunnel", "libwind_tunnel_preload.so")]
    if all(place.exists() for place in installed):
        return installed
    target = ROOT / "target/wind-tunnel/guest"
    with Locked(WORK / f"guest-{key}.lock"), Locked(target.with_suffix(".lock")):
        if all(place.exists() for place in installed):
            return installed
        output("cargo", "build", "--release", "--locked", "--quiet",
               "--manifest-path", str(GUEST / "Cargo.toml"), cwd=ROOT,
               env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
        for name, place in zip(("wind-tunnel", "libwind_tunnel_preload.so"), installed):
            install(target / "release" / name, place)
    return installed


def host_versions():
    """The versions of what the guest borrows from the host."""
    programs = [subprocess.run([name, "-V"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, check=False).stdout
                for name in ("ssh", "tc") if shutil.which(name)]
    return [*programs, *platform.libc_ver()]


def git(*args, **more):
    return output("git", "-C", str(ROOT), *args, **more).strip()


def tree_digest(revision, paths):
    """A 40-hex fingerprint of `paths` at `revision`, or `revision` if none
    exist there."""
    listed = git("ls-tree", revision, "--", *paths)
    if not listed:
        return revision
    return hashlib.sha256(listed.encode("utf-8")).hexdigest()[:40]


def source_of(name):
    """What a name stands for now, whatever it comes to stand for later: a
    commit, or a copy of an executable. `worktree` is this checkout as it is,
    including uncommitted changes to tracked files."""
    if os.sep in name and os.access(name, os.X_OK) and Path(name).is_file():
        copied = WORK / "builds" / f"copied-{os.getpid()}"
        install(name, copied)
        return copied.rename(copied.with_name(sha256_file(copied)))
    if name != "worktree":
        try:
            return git("rev-parse", "--verify", "--quiet", f"{name}^{{commit}}")
        except ToolError:
            raise ToolError(f"{name} is neither a Git revision nor an executable") from None
    untracked = git("ls-files", "--others", "--exclude-standard", "--", "src", "crates")
    if untracked:
        raise ToolError(f"add these new files to Git first, so the build has them:\n{untracked}")
    changes = git("stash", "create")
    if not changes:
        return git("rev-parse", "HEAD")
    # A commit that no branch refers to, and the same one for as long as the
    # files are, so that its build and results can be found again.
    someone = {f"GIT_{who}_{what}": value for who in ("AUTHOR", "COMMITTER")
               for what, value in (("NAME", "wind tunnel"), ("EMAIL", "none"), ("DATE", "@0 +0000"))}
    return git("commit-tree", f"{changes}^{{tree}}", "-p", "HEAD", "-m", "worktree",
               env=os.environ | someone)


def install(source, program):
    """Put a file in place whole, or not at all."""
    program.parent.mkdir(parents=True, exist_ok=True)
    partial = program.with_suffix(f".{os.getpid()}")
    shutil.copy2(source, partial)
    partial.rename(program)


def keep(result, path):
    """The same for a result."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(f".{os.getpid()}")
    partial.write_text(json.dumps(result), encoding="utf-8")
    partial.rename(path)


def build(name, source, release=False):
    """The executable for what `source_of` found. `release` builds a revision
    the way users run it. Compiling one runs its build scripts."""
    if isinstance(source, Path):
        return Build(name, source.name[:12], source)
    revision = source
    kind = "release" if release else "quick"
    flags = build_flags(release)
    recipe = build_recipe(release, flags)
    key = tree_digest(revision, BINARY_INPUTS)
    program = WORK / "builds" / f"{key}-{kind}-{recipe}"
    if not program.exists():
        with checkout(revision, kind, key) as tree:
            started = time.monotonic()
            if not program.exists():
                target = WORK / f"cargo-{kind}"
                output("nice", "cargo", "build", "--release", "--locked", "--quiet", "--bin", "syq",
                       cwd=tree, env=os.environ | flags | {"CARGO_TARGET_DIR": str(target)})
                install(target / "release/syq", program)
                say(f"Built {name} ({revision[:9]}, {kind}) in "
                    f"{time.monotonic() - started:.0f} s")
    return Build(name, revision[:9], program, revision)


# Compiling for speed would change nothing in virtual time.
QUICK = {"CARGO_INCREMENTAL": "1", "SCCACHE_ALLOW_INCREMENTAL": "1",
         "CARGO_PROFILE_RELEASE_LTO": "off", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "256",
         "CARGO_PROFILE_RELEASE_OPT_LEVEL": "1"}


@contextmanager
def checkout(revision, kind, identity=None):
    """The files of a revision, for one user at a time. Every revision goes in
    the same place, through an index of its own. Git then touches only the
    files that differ from the one before, and Cargo rebuilds only what they
    affect."""
    tree = WORK / f"tree-{kind}"
    with Locked(WORK / f"build-{kind}.lock"):
        tree.mkdir(parents=True, exist_ok=True)
        git(f"--work-tree={tree}", "read-tree", "--reset", "-u", revision,
            env=os.environ | {"GIT_INDEX_FILE": str(WORK / f"index-{kind}")})
        # Without this a build would take the identity of the checkout around it.
        (tree / ".cargo_vcs_info.json").write_text(
            json.dumps({"git": {"sha1": identity or revision}, "path_in_vcs": ""}),
            encoding="utf-8")
        yield tree


class Copy(NamedTuple):
    """Copies to run one after another, the last of which is measured."""
    build: Build
    cases: list

    def megabytes(self):
        """The size of the files in the largest of them."""
        return max(sum(count * size for count, size in case["files"]["groups"])
                   for case in self.cases) >> 20

    def work(self):
        """Roughly what they cost the host: files, and a file's worth of
        work for every quarter of a megabyte."""
        return sum(count * (1 + size / (1 << 18))
                   for case in self.cases for count, size in case["files"]["groups"])


def tied_to_this_process(command):
    """`command`, ended by the system once this process is gone, however it went.
    That holds from when `setpriv` has asked for it, so what runs next checks
    that this process is still the parent. It is not part of `Tunnel._command`
    because it changes no result, and what that says decides which cached
    results still count."""
    return ["setpriv", "--pdeathsig", "KILL", "sh", "-c", '[ "$PPID" = "$0" ] && exec "$@"',
            str(os.getpid()), *command]


class Tunnel:
    """Runs copies in virtual time, or in real time on this machine."""

    def __init__(self, jobs=None, real=False):
        self.real = real
        # Leave most of a shared machine alone. Virtual machines only take time
        # nothing else wants, but still thrash caches and context switches when
        # many run at once.
        self.jobs = jobs or (max(2, os.cpu_count() // 8) if real
                             else min(8, max(2, os.cpu_count() // 6)))
        require("cargo", "setpriv", "unshare" if real else "chrt")
        if not real:
            require_guest_visible(WORK, "wind-tunnel cache")
        self.program, self.preload = guest()
        self.kernel = None if real else kernel()
        parts = [self.program, self.preload, *([] if real else [self.kernel])]
        # Everything a result depends on besides the build and the copy: the
        # guest, the host's programs it runs, how it is started and how traces
        # are read.
        self.digest = [*(sha256_file(part) for part in parts), *host_versions(),
                       inspect.getsource(self._command), inspect.getsource(condense)]
        self.processes = set()
        self.lock = threading.Lock()
        self.stopping = False

    def _key(self, copy):
        # A build's file name is made from everything that went into it.
        identity = json.dumps([self.digest, copy.build.program.name, copy.cases], sort_keys=True)
        return hashlib.sha256(identity.encode()).hexdigest()

    def _command(self, directory, copy):
        plan, program = str(directory / "plan.json"), str(self.program)
        if self.real:
            # Everything in the process namespace ends when its first process
            # does, wherever syq has put its own.
            return ["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private",
                    "--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--",
                    program, "native", plan, str(directory)]
        # The files at the destination, their replacements, and as much again.
        memory = 2048 + 4 * copy.megabytes()
        # Nothing is left to chance: the clock starts at the same moment and
        # memory lies at the same addresses each time. See also `getrandom` in
        # `preload.rs`.
        return ["chrt", "--idle", "0", str(self.kernel), f"mem={memory}M", "seccomp=on",
                "time-travel=inf-cpu", f"time-travel-start={1_800_000_000 * 10**9}", "norandmaps",
                f"uml_dir={directory}", "root=/dev/root",
                "rootfstype=hostfs", "rootflags=/", "ro", f"init={program}", "con=null",
                "con0=fd:0,fd:1", "quiet", "--", "guest", plan, str(directory)]

    def _run(self, copy):
        if not self.real:
            require_guest_visible(WORK, "wind-tunnel cache")
            require_guest_visible(copy.build.program, f"build {copy.build.name}")
        (WORK / "vm").mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK / "vm") as directory:
            directory = Path(directory)
            cases = [dict(case, program=str(copy.build.program), preload=str(self.preload),
                          virtual=not self.real) for case in copy.cases]
            cases[-1]["trace"] = "trace"
            (directory / "plan.json").write_text(json.dumps({"runs": cases}), encoding="utf-8")
            with open(directory / "console", "wb") as console, self.lock:
                if self.stopping:
                    raise ToolError("stopped")
                process = subprocess.Popen(tied_to_this_process(self._command(directory, copy)),
                                           stdout=console,
                                           stderr=console, stdin=subprocess.DEVNULL,
                                           start_new_session=True)
                self.processes.add(process)
            patience = PATIENCE + self.real * sum(case["limit_s"] for case in cases)
            try:
                process.wait(patience)
            except subprocess.TimeoutExpired:
                return {"error": f"no result within {patience} s"}
            finally:
                self._stop(process)
            lines = []
            if (directory / "results.ndjson").exists():
                lines = (directory / "results.ndjson").read_text(encoding="utf-8").splitlines()
            if len(lines) < len(cases):
                tail = (directory / "console").read_text(errors="replace")[-1500:]
                return {"error": f"the machine stopped before the copy ended:\n{tail}"}
            earlier = [json.loads(line) for line in lines[:-1]]
            if not all(result.get("correct") for result in earlier):
                return {"error": f"a copy before the measured one failed: {earlier}"[:3000]}
            result = json.loads(lines[-1])
            # A copy that was stopped recorded nothing, but earlier ones did.
            result["trace"] = condense((directory / "trace").read_text(encoding="utf-8")) \
                if result.get("correct") else None
            return result

    def _stop(self, process):
        # A virtual machine's helpers share its process group.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        with self.lock:
            self.processes.discard(process)

    def run(self, copies, label="copies"):
        """Results in the order of `copies`, from the cache where it has them."""
        results = [None] * len(copies)
        missing = {}
        for index, copy in enumerate(copies):
            path = WORK / "results" / f"{self._key(copy)}.json"
            if not self.real and path.exists():
                results[index] = json.loads(path.read_text(encoding="utf-8"))
            if not final(results[index]):
                missing.setdefault(path, []).append(index)
        if not missing:
            return results
        # Files are held in memory: the source, the destination and what
        # replaces it. Use no more than half of what is free, or one copy.
        needed = 300 + 3 * max(copies[indexes[0]].megabytes() for indexes in missing.values())
        free = free_megabytes()
        if needed > free:
            raise ToolError(f"one of these copies needs {needed} MB of memory, and {free} are free")
        jobs = max(1, min(self.jobs, free // 2 // needed))
        # Start the longest first, so that none is left running alone.
        order = sorted(missing.items(), key=lambda item: -copies[item[1][0]].work())
        started = time.monotonic()
        pool = ThreadPoolExecutor(jobs)
        try:
            running = {pool.submit(self._run, copies[indexes[0]]): (path, indexes)
                       for path, indexes in order}
            for done, future in enumerate(as_completed(running), 1):
                path, indexes = running[future]
                result = future.result()
                for index in indexes:
                    results[index] = result
                if not self.real and final(result):
                    keep(result, path)
                progress(done, len(missing), started, label)
        finally:
            with self.lock:
                self.stopping = True
                processes = list(self.processes)
            for process in processes:
                self._stop(process)
            pool.shutdown(cancel_futures=True)
            self.stopping = False
        return results


def final(result):
    """Whether a copy would only do the same again. One that went wrong may
    not."""
    return bool(result) and (result.get("correct") or judge.stopped(result))


def free_megabytes():
    with open("/proc/meminfo", encoding="ascii") as facts:
        return next(int(line.split()[1]) >> 10 for line in facts
                    if line.startswith("MemAvailable:"))


def progress(done, total, started, label):
    if sys.stderr.isatty():
        left = (time.monotonic() - started) * (total - done) / done
        end = "\n" if done == total else ""
        print(f"\r{done} of {total} {label}, {left:.0f} s left \033[K", end=end,
              file=sys.stderr, flush=True)
    elif done == total or done * 4 // total != (done - 1) * 4 // total:
        say(f"{done} of {total} {label} after {time.monotonic() - started:.0f} s")


def condense(export):
    """What a build recorded about its last copy: how it reached the other
    machine, if any, and its worker count over time."""
    rows = [json.loads(line) for line in export.splitlines()]
    events = [(row["run"], row["event"]) for row in rows if row.get("type") == "event"]
    if not events:
        return None
    last = max(run for run, _ in events)
    workers, decisions, start, transports = [], [], None, []
    for run, event in events:
        if run != last:
            continue
        kind, data, at = event["kind"], event["data"], round(event["elapsed_us"] / 1e6, 4)
        if kind == "starting_count":
            start = data.get("reason")
        elif kind == "context":
            transports = [data["key"]["source_transport"], data["key"]["destination_transport"]]
        elif kind in ("workers_start", "transition"):
            if not workers or workers[-1][1] != data["active"]:
                workers.append([at, data["active"]])
            if kind == "transition":
                decisions.append([at, data["reason"], data["active"]])
        elif kind == "decision":
            decisions.append([at, data["reason"], data["requested"]])
    return {"start": start, "transports": transports, "workers": workers, "decisions": decisions}
