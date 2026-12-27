//! `job`: start commands on any machine that you can log in to with SSH, list them, follow
//! them and stop them. They go on without you, and no daemon runs.
//!
//! What a job is and how it runs is in `src/jobs` of `syq`, which uses the same for its
//! detached copies. This adds the command and its way to servers.

// `syq` cannot take this from a crate without having to publish that one, too.
#[path = "../../../src/jobs/mod.rs"]
mod jobs;
mod run;
mod ssh;

use clap::Parser;
use jobs::front::{Front, List, What};
use run::Run;
use std::ffi::OsString;
use std::io::Write;

/// What asks for the other side, on the machine that has the jobs.
const HERE: &str = "--here";

/// Run commands on any machine that you can log in to with SSH. They go on when you log
/// out, close the laptop or lose the network. Nothing else runs there.
#[derive(Debug, clap::Parser)]
#[command(name = "job", version, args_conflicts_with_subcommands = true)]
struct Job {
    #[command(subcommand)]
    what: Option<Do>,
    #[command(flatten)]
    list: List,
}

#[derive(Debug, clap::Subcommand)]
enum Do {
    /// Start a command, and print the name of the job
    Run(Run),
    #[command(flatten)]
    Other(What),
}

fn main() {
    let code = answer().unwrap_or_else(|error| {
        let _ = writeln!(std::io::stderr(), "job: {error:#}");
        1
    });
    std::process::exit(code);
}

fn answer() -> anyhow::Result<i32> {
    let me = std::env::current_exe()?;
    let here = vec![me.clone().into_os_string(), HERE.into()];
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|arg| arg == HERE) {
        return jobs::serve::main(&here, &args[2..]);
    }
    let job = Job::parse_from(args);
    let front = Front {
        me: here,
        servers: &ssh::Ssh::new(me)?,
        program: "job",
    };
    match job.what.unwrap_or(Do::Other(What::List(job.list))) {
        Do::Run(run) => run.main(&front),
        Do::Other(what) => front.main(&what),
    }
}
