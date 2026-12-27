//! `syq jobs`: copies that go on without the command that started them (`cp --detach`).
//! The server that runs one knows all about it ([`crate::jobs`]).

use crate::conn::RemoteSpec;
use crate::jobs::front::{self, Front, List, Servers, What};
use anyhow::{Context, Result};
use clap::{CommandFactory, FromArgMatches};
use std::ffi::OsString;
use std::process::Command;

/// What asks a helper for the server's side.
pub(crate) const FLAG: &str = "--jobs";

/// List, follow and stop copies that go on by themselves (cp --detach)
#[derive(Debug, clap::Parser)]
#[command(name = "syq jobs")]
struct Jobs {
    #[command(subcommand)]
    what: Option<What>,
    #[command(flatten)]
    helpers: Helpers,
}

/// How to reach syq on servers, as for a copy.
#[derive(Clone, Debug, clap::Args)]
#[group(skip)]
struct Helpers {
    /// Remote-shell command, e.g. "ssh -p 2222"
    #[arg(short = 'e', long, global = true, value_name = "COMMAND")]
    rsh: Option<String>,
    /// Run this syq on the servers instead of the one that syq installs
    #[arg(long, global = true, value_name = "PATH")]
    syq_path: Option<String>,
    /// Run the `syq` on the servers' PATH, and install nothing
    #[arg(long, global = true, conflicts_with = "syq_path")]
    no_bootstrap: bool,
}

pub(crate) fn command_for_help() -> clap::Command {
    crate::help::configure(
        Jobs::command()
            .before_help("Examples:\n  syq jobs\n  syq jobs log -f nas:9v4x2\n  syq jobs cancel nas:9v4x2")
            .long_about("List, follow and stop copies that go on by themselves after `syq cp --detach`. Without a subcommand, it lists them on all servers where you have started some from here."),
    )
}

/// This syq on the machine that has the jobs.
fn me() -> Result<Vec<OsString>> {
    let me = std::env::current_exe().context("find this program")?;
    Ok(vec![me.into(), FLAG.into()])
}

/// What `syq --jobs` does with these `args`.
pub(crate) fn serve(args: &[OsString]) -> Result<i32> {
    crate::jobs::serve::main(&me()?, args)
}

pub(crate) fn run(args: &[OsString]) -> Result<i32> {
    let words = std::iter::once("syq jobs".into()).chain(args.iter().cloned());
    let matches = command_for_help().try_get_matches_from(words)?;
    let jobs = Jobs::from_arg_matches(&matches)?;
    let front = Front {
        me: me()?,
        servers: &jobs.helpers,
        program: "syq jobs",
    };
    front.main(&jobs.what.unwrap_or(What::List(List::default())))
}

impl Helpers {
    fn spec(&self, server: &str, silent: bool) -> Result<RemoteSpec> {
        let endpoint = crate::cli::parse_native_endpoint(Some(server))?;
        let endpoint = endpoint.context("no server")?;
        let mut rsh = crate::cli::parse_rsh(&self.rsh)?;
        if self.rsh.is_none() {
            // Whoever only asks for a job need not wait for minutes, or notice much later
            // that the network is gone.
            for option in [
                "ConnectTimeout=10",
                "ServerAliveInterval=5",
                "ServerAliveCountMax=3",
            ] {
                rsh.extend(["-o".into(), option.into()]);
            }
            if silent {
                rsh.extend(["-o".into(), "BatchMode=yes".into()]);
            }
        }
        Ok(RemoteSpec {
            syq_path: self.syq_path.clone(),
            bootstrap_helper: self.syq_path.is_none() && !self.no_bootstrap,
            quiet: silent,
            ..RemoteSpec::new(endpoint.user, endpoint.host, endpoint.port, rsh)
        })
    }
}

impl Servers for Helpers {
    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command> {
        let spec = self.spec(server, silent)?;
        let words = args.iter().map(|arg| arg.to_string_lossy().into_owned());
        let words: Vec<_> = std::iter::once(FLAG.to_owned()).chain(words).collect();
        Ok(crate::remote_to_remote::plain_command(
            &spec,
            &spec.program_command(&words),
        ))
    }

    fn install(&self, server: &str, silent: bool) -> Result<()> {
        self.spec(server, silent)?.install_helper()
    }
}

/// It connects to the other server until then, and reads what authorizes that.
const READY_WITHIN: &str = "30";

/// The command for a server that starts `command` there as a job called `name`. It gives
/// `command` its own input if that `reads_input`. What it prints is for [`started`].
pub(crate) fn start_command(
    spec: &RemoteSpec,
    name: &str,
    reads_input: bool,
    command: &str,
) -> String {
    let mut words = vec![FLAG, "run", "--ready", READY_WITHIN, "--name", name];
    words.extend(reads_input.then_some("--input"));
    words.extend(["--", "sh", "-c", command]);
    let words: Vec<_> = words.into_iter().map(str::to_owned).collect();
    spec.program_command(&words)
}

/// `ask` runs [`start_command`] on `server`, and returns its output. This remembers the
/// server, unless only a `--rsh` leads there, which `syq jobs` would need as well.
pub(crate) fn start(
    server: &str,
    is_found_again: bool,
    ask: impl FnOnce() -> Result<std::process::Output>,
) -> Result<front::Started> {
    let ask = || {
        let output = ask()?;
        Ok((output.status.code(), output.stdout))
    };
    match is_found_again {
        true => front::start(server, ask),
        false => ask().map(front::Started::new),
    }
}
