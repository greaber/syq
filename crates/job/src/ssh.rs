//! Puts this program on servers, and runs it there. It needs nothing there but a shell and
//! room for one file in the home directory.

use crate::jobs::front::{line, Servers, MISSING};
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub(crate) struct Ssh {
    me: PathBuf,
    /// Names what is on a server after what is here, so that both are always the same.
    version: String,
}

/// As `uname` calls them, and as Rust does.
const PLATFORMS: [(&str, &str, &str); 6] = [
    ("Linux", "x86_64", "linux-x86_64"),
    ("Linux", "aarch64", "linux-aarch64"),
    ("Linux", "arm64", "linux-aarch64"),
    ("Darwin", "x86_64", "macos-x86_64"),
    ("Darwin", "arm64", "macos-aarch64"),
    ("Darwin", "aarch64", "macos-aarch64"),
];

fn here() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

impl Ssh {
    pub(crate) fn new(me: PathBuf) -> Result<Self> {
        let mut ssh = Self {
            me,
            version: String::new(),
        };
        let mut sum = Sha256::new();
        for platform in PLATFORMS.map(|(_, _, platform)| platform) {
            let program = ssh.program(platform);
            if program.exists() {
                sum.update(std::fs::read(program).context("read this program")?);
            }
        }
        let sum = sum.finalize();
        let sum: String = sum[..8].iter().map(|byte| format!("{byte:02x}")).collect();
        ssh.version = format!("{}-{sum}", env!("CARGO_PKG_VERSION"));
        Ok(ssh)
    }

    /// This program for that platform: itself, or one beside it.
    fn program(&self, platform: &str) -> PathBuf {
        if platform == here() {
            return self.me.clone();
        }
        self.me.with_file_name(format!("job-{platform}"))
    }

    fn ssh(&self, server: &str, silent: bool, script: &str, args: &[OsString]) -> Command {
        let mut ssh = Command::new("ssh");
        // It ends by itself if the network is gone. A job does not.
        ssh.args(["-T", "-oServerAliveInterval=5", "-oServerAliveCountMax=3"]);
        ssh.arg("-oConnectTimeout=10");
        if silent {
            ssh.arg("-oBatchMode=yes");
        }
        let script = script.replace("VERSION", &self.version);
        let words = [OsStr::new("sh"), OsStr::new("-c"), OsStr::new(&script)];
        let words = words.into_iter().chain([OsStr::new("job")]);
        let words = words.chain(args.iter().map(OsString::as_os_str));
        ssh.arg("--").arg(server).arg(line(words));
        ssh
    }
}

impl Servers for Ssh {
    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command> {
        let script = format!(
            r#"program="$HOME/.local/lib/job/VERSION/job"
[ -x "$program" ] || exit {MISSING}
exec "$program" "$@""#
        );
        let args: Vec<_> = [crate::HERE.into()]
            .into_iter()
            .chain(args.iter().cloned())
            .collect();
        Ok(self.ssh(server, silent, &script, &args))
    }

    fn install(&self, server: &str, silent: bool) -> Result<()> {
        let mut asks = self.ssh(server, silent, "uname -s && uname -m", &[]);
        let output = asks
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()?;
        ensure!(output.status.success(), "no connection to {server}");
        let text = String::from_utf8_lossy(&output.stdout);
        let mut words = text.split_whitespace();
        let (system, machine) = (words.next().unwrap_or("?"), words.next().unwrap_or("?"));
        let platform = PLATFORMS
            .iter()
            .find(|one| (one.0, one.1) == (system, machine));
        let program = platform.map(|platform| self.program(platform.2));
        let Some(program) = program.filter(|program| program.exists()) else {
            bail!(
                "{server} is {system} {machine}, and this program is for {}. Put one for {} beside it",
                here(),
                platform.map_or("that".into(), |platform| format!("it, named job-{},", platform.2)),
            );
        };
        let file = File::open(&program).with_context(|| format!("read {}", program.display()))?;
        let size = file.metadata()?.len();
        // Others may do the same now. None of them ever finds half of it, and neither does
        // anybody if the connection is lost, which ends `cat` like the end of the file.
        let script = format!(
            r#"umask 077
directory="$HOME/.local/lib/job/VERSION"
new="$directory/.new-$$"
mkdir -p "$directory" && cat > "$new" || exit 1
[ "$(($(wc -c < "$new")))" -eq {size} ] || {{ rm -f "$new"; exit 1; }}
chmod 700 "$new" && mv -f "$new" "$directory/job""#
        );
        let status = self
            .ssh(server, silent, &script, &[])
            .stdin(file)
            .status()?;
        ensure!(status.success(), "could not copy this program to {server}");
        Ok(())
    }
}
