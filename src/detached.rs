//! `syq jobs`: copies that go on without the command that started them (`cp --detach`).
//! The server that runs one knows all about it ([`crate::jobs`]).

use crate::conn::{RemoteSpec, SshMultiplexer};
use crate::jobs::front::{self, Front, List, Servers, What};
use crate::jobs::run::guarded;
use anyhow::{ensure, Context, Result};
use clap::{CommandFactory, FromArgMatches};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

/// Where jobs are, in the home directory. This is state of syq, which receivers protect.
pub(crate) const JOBS: &str = ".local/state/syq/jobs";
/// What asks a helper for the server's side.
pub(crate) const FLAG: &str = "--jobs";
/// The same with words that no login shell changes ([`guarded`]).
pub(crate) const GUARDED: &str = "--jobs-guarded";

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

/// What `syq --jobs` does with these `args`, or `syq --jobs-guarded`. None for others.
pub(crate) fn serve(args: &[OsString]) -> Option<Result<i32>> {
    let (flag, args) = args.split_first()?;
    let serve = match flag.to_str() {
        Some(FLAG) => crate::jobs::serve::main,
        Some(GUARDED) => crate::jobs::serve::guarded,
        _ => return None,
    };
    Some(me().and_then(|me| serve(&me, args)))
}

/// The command for a server that has its side do this.
fn there<'a>(spec: &RemoteSpec, args: impl IntoIterator<Item = &'a OsStr>) -> String {
    let words = args.into_iter().map(guarded);
    let words: Vec<_> = std::iter::once(GUARDED.to_owned()).chain(words).collect();
    spec.program_command(&words)
}

pub(crate) fn run(args: &[OsString]) -> Result<i32> {
    let words = std::iter::once("syq jobs".into()).chain(args.iter().cloned());
    let matches = command_for_help().try_get_matches_from(words)?;
    let jobs = Jobs::from_arg_matches(&matches)?;
    let front = Front {
        me: None,
        servers: &jobs.helpers,
        program: "syq jobs",
    };
    front.main(&jobs.what.unwrap_or(What::List(List::default())))
}

impl Helpers {
    fn spec(&self, server: &str, silent: bool) -> Result<RemoteSpec> {
        let endpoint = crate::cli::parse_native_endpoint(Some(server))?;
        let endpoint = endpoint.context("no server")?;
        ensure!(
            !endpoint.host.starts_with('@'),
            "jobs are on servers, and {server} is a receiving machine"
        );
        let mut rsh = crate::cli::parse_rsh(&self.rsh)?;
        crate::transfer::ensure_port_reaches_ssh(endpoint.port, &rsh)?;
        let mut open = None;
        if self.rsh.is_none() {
            let persistent = || {
                let scope = crate::persistence::scope_for_implicit_ssh(None)?;
                let (user, host) = (endpoint.user.as_deref(), &endpoint.host);
                scope
                    .map(|scope| {
                        SshMultiplexer::persistent(&scope, user, host, endpoint.port, None)
                    })
                    .transpose()
            };
            open = persistent().unwrap_or_else(|error| {
                crate::output::diagnostic!("syq jobs: warning: cannot use persistent SSH connections ({error:#}); continuing without persistence");
                None
            });
            // Whoever only asks for a job need not wait for minutes, or notice much later
            // that the network is gone.
            for option in [
                "ForwardAgent=no",
                "RemoteCommand=none",
                "ClearAllForwardings=yes",
                "ConnectTimeout=10",
                "ServerAliveInterval=5",
                "ServerAliveCountMax=3",
            ] {
                rsh.extend(["-o".into(), option.into()]);
            }
            rsh.extend(["-T".into(), "-x".into()]);
            if silent {
                rsh.extend(["-o".into(), "BatchMode=yes".into()]);
            }
        }
        Ok(RemoteSpec {
            syq_path: self.syq_path.clone(),
            bootstrap_helper: self.syq_path.is_none() && !self.no_bootstrap,
            quiet: silent,
            ssh_multiplexer: open.map(Arc::new),
            ..RemoteSpec::new(endpoint.user, endpoint.host, endpoint.port, rsh)
        })
    }
}

impl Servers for Helpers {
    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command> {
        let spec = self.spec(server, silent)?;
        let command = there(&spec, args.iter().map(|arg| &**arg));
        let open = spec.on_open_connection(&command);
        Ok(open.unwrap_or_else(|| crate::remote_to_remote::plain_command(&spec, &command)))
    }

    fn is_missing(&self, code: Option<i32>) -> bool {
        let may_install = self.syq_path.is_none() && !self.no_bootstrap;
        may_install && crate::remote_helper::needs_install(code)
    }

    fn install(&self, server: &str, silent: bool) -> Result<()> {
        let mut spec = self.spec(server, silent)?;
        // It could open a connection that stays, of which nobody would know.
        spec.ssh_multiplexer = None;
        spec.install_helper()
    }
}

/// The file that this `variable` names, if this process runs as a job. Others use such names
/// as well, and mean something else.
pub(crate) fn job_file(variable: &str, name: &str) -> Option<PathBuf> {
    let file = PathBuf::from(std::env::var_os(variable)?);
    let is_ours = file.is_absolute()
        && file.file_name().is_some_and(|own| own == name)
        && file.with_file_name("job.json").is_file();
    is_ours.then_some(file)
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
    let mut words = vec!["run", "--ready", READY_WITHIN, "--name", name];
    words.extend(reads_input.then_some("--input"));
    words.extend(["--", "sh", "-c", command]);
    there(spec, words.into_iter().map(OsStr::new))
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
