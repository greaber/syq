//! Starting a job.

use crate::jobs::front::{is_server, start, Front, LOCAL, NO_CONNECTION};
use anyhow::{bail, ensure, Result};
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;

#[derive(Debug, clap::Args)]
pub(crate) struct Run {
    /// Run the command in this directory. Without it, that is your home directory on a
    /// server, or the current one on this machine
    #[arg(short = 'C', long, value_name = "DIR")]
    pub(crate) directory: Option<PathBuf>,
    /// What the list calls the job, instead of its command
    #[arg(long)]
    pub(crate) name: Option<String>,
    /// Where to run it, as you would tell ssh. Without this, on this machine
    #[arg(value_name = "SERVER")]
    pub(crate) server: Option<String>,
    /// The command and its arguments
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<OsString>,
}

impl Run {
    pub(crate) fn main(&self, front: &Front) -> Result<i32> {
        let server = self.server.as_deref().unwrap_or(LOCAL);
        ensure!(is_server(server), "{server} is no name of a server");
        let mut args: Vec<OsString> = vec!["run".into()];
        if let Some(name) = &self.name {
            args.extend(["--name".into(), name.into()]);
        }
        let directory = match &self.directory {
            directory if server != LOCAL => directory.clone(),
            // From where the user is.
            directory => Some(std::env::current_dir()?.join(directory.clone().unwrap_or_default())),
        };
        if let Some(directory) = directory {
            args.extend(["--directory".into(), directory.into()]);
        }
        args.push("--".into());
        args.extend(self.command.iter().cloned());
        let started = start(front.program, server, || {
            front.ask((server, false), &args, |mut command| {
                let output = command.stderr(Stdio::inherit()).output()?;
                Ok((output.status.code(), output.stdout))
            })
        })?;
        let Some(id) = started.id else {
            match started.code {
                _ if started.is_unclear() => bail!(
                    "the connection to {server} was lost. `{} list {server}` shows whether the job has begun",
                    front.program
                ),
                Some(NO_CONNECTION) => bail!("no connection to {server}"),
                _ => bail!("the job did not start"),
            }
        };
        writeln!(std::io::stdout(), "{server}:{id}")?;
        Ok(0)
    }
}
