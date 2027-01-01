#!/usr/bin/env python3
"""Build on the host and run syq's Rust tests offline on Linux."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

from test_network import ROOT, container, isolated
from tooling import ForwardSignals, ToolError, report_errors

# Docker blocks nested bind mounts and limits deep pathnames on some kernels.
# Keep sparse file and sandbox checks native too, so Docker's policies
# cannot mask kernel behavior. Mapping a single uid/gid in a user namespace would
# invalidate the ownership and ACL tests in the rest of the suite.
NATIVE = (r"^data_safety::|^mv::|^sparse::|^sandbox::tests::live_linux::"
          r"|^rm::a_remote_removal_reports_each_entry_of_a_tree_nested_beyond_any_path$"
          r"|^rm::removing_a_deep_tree_takes_no_more_stack_than_a_flat_one$"
          r"|^fsops::tests::a_connection_that_was_given_up_ends_its_long_requests$")


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("--workspace", "--lib", "--bins", "--tests", "--all-targets", "--release",
                   "--all-features", "--no-default-features"):
        parser.add_argument(option, action="store_true")
    parser.add_argument("-p", "--package", action="append")
    parser.add_argument("--bin", action="append")
    parser.add_argument("--test", action="append")
    parser.add_argument("-F", "--features", action="append")
    parser.add_argument("--cargo-profile")
    parser.add_argument("-P", "--profile")
    parser.add_argument("-E", "--filterset", action="append")
    parser.add_argument("--run-ignored", choices=["default", "only", "all"])
    parser.add_argument("-j", "--test-threads")
    parser.add_argument("--no-capture", action="store_true")
    parser.add_argument("--no-tests", choices=["fail"], help="fail if nothing matches (the default)")
    parser.add_argument("filters", nargs="*", help="test names (use -- --exact NAME for one test)")
    end = argv.index("--") if "--" in argv else len(argv)
    options = vars(parser.parse_intermixed_args(argv[:end]))
    options.pop("no_tests")
    names = options.pop("filters") + argv[end:]
    expressions = options.pop("filterset") or []
    select = []
    run = []
    for key in ("profile", "run_ignored", "test_threads", "no_capture"):
        value = options.pop(key)
        if value:
            flags = select if key in ("profile", "run_ignored") else run
            flags.append("--" + key.replace("_", "-"))
            if value is not True:
                flags.append(value)
    build = []
    for key, values in options.items():
        if values:
            for value in values if isinstance(values, list) else [values]:
                build.append("--" + key.replace("_", "-"))
                if value is not True:
                    build.append(value)
    return build, select, run, expressions, names


def private(work):
    """What syq remembers for the user's own copies is none of the tests' business."""
    return ["env", "-u", "SYQ_TUNING_CACHE", "-u", "SYQ_TUNING_HISTORY",
            f"XDG_CACHE_HOME={Path(work) / 'cache'}"]


def main():
    os.chdir(ROOT)
    if sys.platform != "linux":
        # Nextest takes the place of this process, so that it gets each signal once.
        # Nobody is left to remove the directory afterwards, so the next run does.
        work = ROOT / "target" / "test-user"
        shutil.rmtree(work, ignore_errors=True)
        os.execvp("env", [*private(work), "cargo", "nextest", "run", "--locked", *sys.argv[1:]])
    build, select, run, expressions, names = arguments(sys.argv[1:])
    nextest = shutil.which("cargo-nextest")
    if not nextest:
        raise ToolError('run scripts/setup.sh and eval "$(scripts/setup.sh env)" first')
    children = ForwardSignals()

    def checked(*args):
        status, output = children.run(*args, capture=True)
        if status:
            raise ToolError(f"{args[0]} failed with status {status}")
        return output

    # Only compile outside isolation. Test discovery executes the test binaries.
    bins = checked("cargo", "nextest", "list", "--locked", "--list-type", "binaries-only",
                   "--message-format", "json", *build)
    # Dependency filters (deps and rdeps) need the resolved Cargo graph.
    meta = checked("cargo", "metadata", "--locked", "--format-version", "1", "--all-features")
    with tempfile.TemporaryDirectory(prefix="syq-tests-") as work:
        directory = Path(work) / "fixtures"
        directory.mkdir()
        (directory / "bins.json").write_text(bins)
        (directory / "meta.json").write_text(meta)
        mounts = [(nextest, "/nextest")]
        jq = shutil.which("jq")
        if jq:
            mounts.append((Path(jq).resolve(), "/tools/jq"))
        paths = json.loads(bins)["rust-build-meta"]
        for key in ("target-directory", "build-directory"):
            path = Path(paths[key])
            # A symlink in the checkout is already mounted, but the
            # directory it points at can be on a different volume.
            if path.is_relative_to(ROOT):
                path = path.resolve()
            if not path.is_relative_to(ROOT) and (path, path) not in mounts:
                mounts.append((path, path))
        docker = container(directory, mounts=mounts, options=[
            "-e", "NEXTEST_DOUBLE_SPAWN=0", "-e", "NEXTEST_TEST_THREADS", "-e", "NEXTEST_PROFILE",
            "-e", "RUST_BACKTRACE", "-e", "SIM",
            "-e", "SYQ_DST_SEED", "-e", "SYQ_DST_ITERS", "-e", "SYQ_DIFF_SEED", "-e", "SYQ_DIFF_SEEDS",
        ])

        def command(verb, base, *flags):
            return ["nextest", verb, "--binaries-metadata", str(base / "bins.json"),
                    "--cargo-metadata", str(base / "meta.json"), *select, *flags, *names]

        selected = " | ".join(f"({expr})" for expr in expressions) or "all()"
        listing = json.loads(checked(*docker, "/nextest", *command(
            "list", Path("/fixtures"), "--message-format", "json", "-E", selected)))
        groups = {bool(re.search(NATIVE, name)) for suite in listing["rust-suites"].values()
                  for name, case in suite["testcases"].items()
                  if case["filter-match"]["status"] == "matches"}
        if not groups:
            raise ToolError("no tests matched", 4)
        result = 0
        for native in sorted(groups):
            print("Running in a private Linux network namespace" if native else
                  "Running in Docker with networking disabled", flush=True)
            group = f"test(/{NATIVE}/)"
            expr = f"({selected}) & " + (group if native else f"not {group}")
            base = directory if native else Path("/fixtures")
            args = command("run", base, "--no-tests", "fail", *run, "-E", expr)
            cmd = (isolated([*private(work), nextest, *args]) if native
                   else [*docker, "/nextest", *args])
            status, _ = children.run(*cmd)
            result = result or status
        return result


if __name__ == "__main__":
    sys.exit(report_errors(main))
