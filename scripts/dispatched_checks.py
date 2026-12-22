"""Results of manually dispatched test runs on task branches.

A check is one job name in one workflow, and its result is that of its latest
run that passed or failed. A failed check therefore stays failed until a
later dispatched run of the same job on the branch passes, so running more
checks or pushing commits does not hide it. Runs still in progress do not
count as failures. An explicit resolution excuses only one PR's exact failed
job; its original conclusion remains visible. Used by
scripts/dispatched-checks-status.py for the commit status on pull requests.
"""
from concurrent.futures import ThreadPoolExecutor

from tooling import json_output, output

# Workflows whose manually dispatched runs test task branches. Focused jobs
# carry their test or script in the job name so reruns of one check match.
BRANCH_WORKFLOWS = ("ci.yml", "macos.yml", "rsync-compat.yml", "focused-check.yml")
FAILED = ("failure", "timed_out")
DECISIVE = FAILED + ("success",)


def in_parallel(calls):
    """The results of independent GitHub lookups, in order."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        return [future.result() for future in [pool.submit(call) for call in calls]]


def dispatched_runs(repository, workflow, branch):
    """A branch's recent manually dispatched runs of one workflow."""
    return [dict(run, workflow=workflow) for run in json_output(
        "gh", "run", "list", "--repo", repository, "--workflow", workflow, "--event",
        "workflow_dispatch", "--branch", branch, "--limit", "100", "--json",
        "databaseId,attempt,headSha,createdAt,status,conclusion,url", status=2)]


def merged_from_branch(repository, branch):
    """Merged pull requests from one branch name, however long ago."""
    return [pr for pr in json_output(
        "gh", "pr", "list", "--repo", repository, "--state", "merged", "--head", branch,
        "--limit", "100", "--json", "mergedAt,isCrossRepository",
        status=2) if not pr.get("isCrossRepository")]


def run_jobs(repository, run):
    """The jobs of a listed run attempt, which a later rerun cannot change."""
    pages = json_output("gh", "api", f"repos/{repository}/actions/runs/{run['databaseId']}"
                        f"/attempts/{run['attempt']}/jobs?per_page=100",
                        "--paginate", "--slurp", status=2)
    return [job for page in pages for job in page["jobs"]]


def undecided(runs):
    """A branch's runs from the first unsuccessful or unfinished one on, oldest
    first; only these can hold a failure that no later run passed. GitHub marks
    a run cancelled when any job was cancelled, even if another job failed."""
    runs = sorted(runs, key=lambda run: run.get("createdAt") or "")
    first = next((index for index, run in enumerate(runs) if run.get("status") != "completed"
                  or run.get("conclusion") != "success"), len(runs))
    return runs[first:]


def branch_dispatched_runs(repository, branch):
    """A branch's dispatched runs since an earlier pull request from the same
    branch name merged. Branch names get reused, so merges are looked up by name."""
    merged, *found = in_parallel([lambda: merged_from_branch(repository, branch)] + [
        lambda workflow=workflow: dispatched_runs(repository, workflow, branch)
        for workflow in BRANCH_WORKFLOWS])
    since = max((pr.get("mergedAt") or "" for pr in merged), default="")
    return [run for runs in found for run in runs if since < (run.get("createdAt") or "")]


def fetch_jobs(repository, runs):
    """The jobs of the given runs, by run ID."""
    runs = {run.get("databaseId"): run for run in runs}
    return dict(zip(runs, in_parallel(
        [lambda run=run: run_jobs(repository, run) for run in runs.values()])))


def check_results(runs, jobs):
    """Each check's latest result among the given runs whose jobs were fetched,
    in order of first appearance. A cancelled job does not replace an earlier
    pass or failure; unfinished and skipped jobs are left out."""
    latest = {}
    for run in sorted(runs, key=lambda run: run.get("createdAt") or ""):
        for job in jobs.get(run.get("databaseId"), []):
            conclusion = job.get("conclusion")
            key = run["workflow"], job.get("name")
            if conclusion in DECISIVE or (conclusion not in (None, "", "skipped") and (
                    latest.get(key, ({}, {}))[0].get("conclusion") not in DECISIVE)):
                latest[key] = job, run
    return [{"workflow": workflow, "job": name, "conclusion": job.get("conclusion"),
             "job_id": job.get("id"),
             "head": run.get("headSha") or "", "url": job.get("html_url") or run.get("url")}
            for (workflow, name), (job, run) in latest.items()]


def failed_checks(runs, jobs):
    """Failed checks that no later run passed. Only undecided runs need their
    jobs fetched: every check in an earlier run passed."""
    return [entry for entry in check_results(undecided(runs), jobs)
            if entry["conclusion"] in FAILED]


def unresolved(entry):
    return entry["conclusion"] in FAILED and not entry.get("resolution")


def resolution_context(number, job_id):
    return f"dispatched-resolution/{number}/{job_id}"


def fetch_resolutions(repository, results):
    """The latest status per context of each failed commit, including paginated history."""
    heads = sorted({entry["head"] for entry in results
                    if unresolved(entry) and entry.get("job_id")})

    def statuses(head):
        pages = json_output("gh", "api", f"repos/{repository}/commits/{head}/statuses?per_page=100",
                            "--paginate", "--slurp", status=2)
        latest = {}
        # GitHub returns newest first, including across pages.
        for page in pages:
            for entry in page:
                latest.setdefault(entry["context"], entry)
        return latest

    return dict(zip(heads, in_parallel([lambda head=head: statuses(head) for head in heads])))


def post_resolution(repository, entry, number, reason, replacement=None):
    """Record a resolution as a successful commit status: the reason is its
    description and the optional replacement link its target URL."""
    output("gh", "api", "--method", "POST", f"repos/{repository}/statuses/{entry['head']}",
           "-f", "state=success", "-f", f"context={resolution_context(number, entry['job_id'])}",
           "-f", f"description={reason}",
           *(["-f", f"target_url={replacement}"] if replacement else []), status=2)


def read_resolution(by_head, entry, number):
    """The resolution recorded by the latest status for a PR's failed job, or
    None. Only a successful status with a reason counts."""
    status = by_head.get(entry["head"], {}).get(resolution_context(number, entry["job_id"]), {})
    reason = (status.get("description") or "").strip()
    if status.get("state") != "success" or not reason:
        return None
    return {"reason": reason, "replacement": status.get("target_url"),
            "actor": (status.get("creator") or {}).get("login"),
            "created_at": status.get("created_at")}


def apply_resolutions(number, results, by_head):
    """Attach resolutions without changing test conclusions. Commit statuses
    preserve the reason, author, time, and optional replacement link. Only the
    latest successful status with a reason resolves that PR's exact failed job.
    Old tooling ignores these separate contexts and keeps reporting failures.
    """
    return [dict(entry, resolution=read_resolution(by_head, entry, number))
            if unresolved(entry) else entry for entry in results]


def running(runs):
    return sorted((run for run in runs if run.get("status") != "completed"),
                  key=lambda run: run.get("createdAt") or "")


def resolution_lines(results):
    """Report lines for resolved failures."""
    lines = []
    for entry in results:
        resolution = entry["resolution"]
        lines += [f"  resolved {entry['workflow']} {entry['job']} at {entry['head'][:7]}  "
                  f"{entry['url']}",
                  f"    {entry['conclusion']}; resolved by {resolution['actor']} at "
                  f"{resolution['created_at']}: {resolution['reason']}"]
        if resolution["replacement"]:
            lines.append(f"    replacement: {resolution['replacement']}")
    return lines
