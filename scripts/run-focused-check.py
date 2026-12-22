#!/usr/bin/env python3
"""Run a command or local Bash script on a GitHub-hosted runner and watch that exact run."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import shlex
import subprocess
import sys
from urllib.parse import quote


def output(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", choices=("linux", "macos", "macos-intel"), required=True)
    parser.add_argument("--ref", help="Pushed branch/tag; defaults to the current branch")
    parser.add_argument("--script", type=Path, help="Local Bash file, including any setup")
    parser.add_argument("--cargo-cache", action="store_true")
    parser.add_argument("--timeout", type=int, default=15, help="Runner timeout in minutes (1–90)")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command after --")
    args = parser.parse_args()
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if bool(command) == bool(args.script):
        parser.error("provide either a command after -- or --script FILE")
    if not 1 <= args.timeout <= 90:
        parser.error("--timeout must be between 1 and 90 minutes")
    script = args.script.read_text() if args.script else shlex.join(command)
    if not script.strip():
        parser.error("the script must not be empty")

    repo = output("gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
    ref = args.ref or output("git", "symbolic-ref", "--quiet", "--short", "HEAD")
    revision = output("gh", "api", f"repos/{repo}/commits/{quote(ref, safe='')}", "--jq", ".sha")
    if not args.ref:
        if output("git", "status", "--porcelain"):
            parser.error("commit and push your changes first; only remote commits are tested")
        if revision != output("git", "rev-parse", "HEAD"):
            parser.error("remote branch differs from HEAD; push first or select --ref explicitly")
    payload = {
        "ref": ref,
        "inputs": {
            "runner": args.runner,
            "revision": revision,
            "script": script,
            "cargo_cache": str(args.cargo_cache).lower(),
            "timeout": str(args.timeout),
        },
    }
    # Reruns of the same script share a job name, which is how
    # scripts/dispatched_checks.py tells whether a later run passed. GitHub rejects
    # inputs the ref's workflow does not declare, so older branches get no label.
    workflow = base64.b64decode(output(
        "gh", "api", f"repos/{repo}/contents/.github/workflows/focused-check.yml?ref={revision}",
        "--jq", ".content")).decode()
    if "\n      label:\n" in workflow:
        payload["inputs"]["label"] = "script " + hashlib.sha256(script.encode()).hexdigest()[:12]
    # Older branches still declare a provider input that defaults to runners
    # this repository no longer has.
    if "\n      provider:\n" in workflow:
        payload["inputs"]["provider"] = "github"
    print(f"Checking {repo}@{revision} on {args.runner}", flush=True)
    response = json.loads(output(
        "gh", "api", f"repos/{repo}/actions/workflows/focused-check.yml/dispatches",
        "-H", "X-GitHub-Api-Version: 2026-03-10", "--input", "-",
        input=json.dumps(payload),
    ))
    run_id = response.get("workflow_run_id")
    if type(run_id) is not int or run_id <= 0:
        raise ValueError(f"dispatch did not return a run ID: {response}")
    print(f"https://github.com/{repo}/actions/runs/{run_id}", flush=True)
    print(f"To cancel: gh run cancel {run_id} --repo {repo}", flush=True)
    # Every agent on the account shares one GitHub API quota, and focused
    # checks take minutes, so check the run twice a minute, not every 3 s.
    return subprocess.call([
        "gh", "run", "watch", str(run_id), "--repo", repo, "--exit-status",
        "--interval", "30",
    ])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
