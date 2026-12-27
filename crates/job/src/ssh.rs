//! Puts this program on servers, and runs it there. It needs nothing there but a shell and
//! room for one file in the home directory.

use crate::jobs::front::{Servers, HERE, MISSING, NEVER};
use crate::jobs::run::{guarded, quoted};
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

pub(crate) struct Ssh {
    me: PathBuf,
    programs: OnceLock<Vec<Program>>,
}

/// This program for one platform. It is on servers under the name `version`, so that what is
/// there is always the same as what is here.
struct Program {
    path: PathBuf,
    system: &'static str,
    /// What `uname -m` can say.
    machines: &'static [&'static str],
    version: String,
}

const PLATFORMS: [(&str, &str, &[&str]); 4] = [
    ("linux-x86_64", "Linux", &["x86_64"]),
    ("linux-aarch64", "Linux", &["aarch64", "arm64"]),
    ("macos-x86_64", "Darwin", &["x86_64"]),
    ("macos-aarch64", "Darwin", &["arm64", "aarch64"]),
];

fn here() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Neither line breaks nor `!` work in every login shell, not even between quotes.
fn for_any_shell(script: &str) -> String {
    let lines = script.lines().map(str::trim);
    let script = lines.collect::<Vec<_>>().join(" ");
    debug_assert!(!script.contains('!'));
    script
}

impl Ssh {
    pub(crate) fn new(me: PathBuf) -> Self {
        Self {
            me,
            programs: OnceLock::new(),
        }
    }

    /// Itself, and those beside it. Reading them takes a moment, so this is only done for
    /// servers.
    fn programs(&self) -> &[Program] {
        self.programs.get_or_init(|| {
            let program = |(platform, system, machines): (&str, _, _)| {
                let path = match platform == here() {
                    true => self.me.clone(),
                    false => self.me.with_file_name(format!("job-{platform}")),
                };
                let sum = Sha256::digest(std::fs::read(&path).ok()?);
                let sum = sum[..8].iter().map(|byte| format!("{byte:02x}"));
                Some(Program {
                    path,
                    system,
                    machines,
                    version: sum.collect(),
                })
            };
            PLATFORMS.into_iter().filter_map(program).collect()
        })
    }

    fn ssh(&self, server: &str, silent: bool, script: &str, args: &[&OsStr]) -> Command {
        let mut ssh = Command::new("ssh");
        // It ends by itself if the network is gone. A job does not.
        ssh.args([
            "-T",
            "-a",
            "-x",
            "-oServerAliveInterval=5",
            "-oServerAliveCountMax=3",
        ]);
        ssh.args([
            "-oConnectTimeout=10",
            "-oRemoteCommand=none",
            "-oClearAllForwardings=yes",
        ]);
        if silent {
            ssh.arg("-oBatchMode=yes");
        }
        let script = for_any_shell(script);
        let words = [OsStr::new("sh"), OsStr::new("-c"), OsStr::new(&script)];
        let words = words.into_iter().chain([OsStr::new("job")]);
        let words = words.chain(args.iter().copied());
        let words: Vec<_> = words.map(quoted).collect();
        let (server, port) = destination(server);
        if let Some(port) = port {
            ssh.args(["-p", port]);
        }
        ssh.arg("--").arg(server).arg(words.join(OsStr::new(" ")));
        ssh
    }
}

/// `syq` puts a port behind the name, and an address with colons between brackets.
fn destination(server: &str) -> (String, Option<&str>) {
    let (name, port) = match server.rsplit_once(':') {
        Some((name, port))
            if port.parse::<u16>().is_ok()
                && !name.contains("//")
                && (name.ends_with(']') || !name.contains(':')) =>
        {
            (name, Some(port))
        }
        _ => (server, None),
    };
    let is_plain = |ch: &char| !matches!(ch, '[' | ']');
    match name.contains("//") {
        true => (name.to_owned(), port),
        false => (name.chars().filter(is_plain).collect(), port),
    }
}

impl Servers for Ssh {
    fn command(&self, server: &str, args: &[OsString], silent: bool) -> Result<Command> {
        let mut known = String::new();
        for program in self.programs() {
            for machine in program.machines {
                let (system, version) = (program.system, &program.version);
                known += &format!(r#""{system} {machine}") version={version} ;; "#);
            }
        }
        let jobs = crate::JOBS;
        let script = format!(
            r#"version=none;
            case "$(uname -s) $(uname -m)" in {known} esac;
            program="$HOME/.local/lib/job/$version/job";
            [ -x "$program" ] && exec "$program" "$@";
            [ -d "$HOME/{jobs}" ] && exit {MISSING};
            echo {HERE};
            exit {NEVER}"#
        );
        let words: Vec<_> = args.iter().map(|arg| guarded(arg)).collect();
        let mut args = vec![OsStr::new(crate::GUARDED)];
        args.extend(words.iter().map(OsStr::new));
        Ok(self.ssh(server, silent, &script, &args))
    }

    fn says_never(&self) -> bool {
        true
    }

    fn install(&self, server: &str, silent: bool) -> Result<()> {
        let errors = || match silent {
            true => Stdio::null(),
            false => Stdio::inherit(),
        };
        let mark = "job-runs-on:";
        let mut asks = self.ssh(
            server,
            silent,
            &format!("echo {mark}$(uname -s):$(uname -m)"),
            &[],
        );
        let output = asks.stdin(Stdio::null()).stderr(errors()).output()?;
        ensure!(output.status.success(), "no connection to {server}");
        let text = String::from_utf8_lossy(&output.stdout);
        // Before that can be what a login shell says.
        let platform = text
            .lines()
            .find_map(|line| line.split_once(mark)?.1.split_once(':'));
        let (system, machine) = platform.context("the server does not say what it is")?;
        let mut programs = self.programs().iter();
        let fits =
            |program: &&Program| program.system == system && program.machines.contains(&machine);
        let Some(program) = programs.find(fits) else {
            let mut platforms = PLATFORMS.iter();
            let platform = platforms.find(|one| one.1 == system && one.2.contains(&machine));
            let name = platform
                .map(|platform| format!(". Put one for it, named job-{}, beside it", platform.0));
            let here = here();
            bail!(
                "{server} is {system} {machine}, and this program is for {here}{}",
                name.unwrap_or_default()
            );
        };
        let file = File::open(&program.path);
        let file = file.with_context(|| format!("read {}", program.path.display()))?;
        let (size, version) = (file.metadata()?.len(), &program.version);
        // Others may do the same now. None of them ever finds half of it, and neither does
        // anybody if the connection is lost, which ends `cat` like the end of the file.
        let script = format!(
            r#"umask 077;
            all="$HOME/.local/lib/job"; mkdir -p "$all/{version}" || exit 1;
            new=$(mktemp "$all/{version}/.new-XXXXXX") || exit 1;
            cat > "$new" && [ "$(($(wc -c < "$new")))" -eq {size} ] &&
            chmod 700 "$new" && mv -f "$new" "$all/{version}/job" && exit 0;
            rm -f "$new"; exit 1"#
        );
        let mut puts = self.ssh(server, silent, &script, &[]);
        let status = puts
            .stdin(file)
            .stdout(Stdio::null())
            .stderr(errors())
            .status()?;
        ensure!(status.success(), "could not copy this program to {server}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_server_can_have_a_port_and_an_address_with_colons() {
        for (server, name, port) in [
            ("me@box", "me@box", None),
            ("me@box:2222", "me@box", Some("2222")),
            ("me@[fe80::1%eth0]:22", "me@fe80::1%eth0", Some("22")),
            ("[::1]", "::1", None),
            ("fe80::1", "fe80::1", None),
            ("ssh://me@box:2222", "ssh://me@box:2222", None),
        ] {
            assert_eq!(
                super::destination(server),
                (name.to_owned(), port),
                "{server}"
            );
        }
    }
}
