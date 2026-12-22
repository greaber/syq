//! A second machine behind an emulated link: a network namespace with the
//! kernel's own NFS server and an ordinary OpenSSH server. Everything that
//! crosses the link does so over real TCP connections.

use serde_json::Value;
use std::fs;
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

/// This machine's address on the link, and the far one's.
pub const HERE: &str = "10.99.0.1";
pub const THERE: &str = "10.99.0.2";

fn shell(script: &str) -> io::Result<()> {
    let output = Command::new("/bin/bash")
        .args(["-euc", script])
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&output.stderr).into_owned();
    Err(io::Error::other(format!("{script}\n{error}")))
}

/// The queueing discipline that makes one direction of the link: half the
/// round trip, and a buffer of about one round trip at the link's speed.
/// Packets are lost only when that buffer is full or the link is cut. Random
/// loss would make runs differ: only newer versions of `tc` can seed it.
fn emulation(link: &Value, change: &Value) -> String {
    let pick = |name: &str| (change[name].as_f64()).or(link[name].as_f64());
    let round_trip = pick("round_trip_ms").unwrap_or(0.0);
    let megabits = pick("megabytes_per_second").map(|rate| rate * 8.0);
    let mut text = format!("netem delay {:.4}ms", round_trip / 2.0);
    if let Some(megabits) = megabits {
        text += &format!(" rate {megabits:.3}mbit");
    }
    if change["cut"] == true {
        text += " loss 100%";
    }
    // Packets of up to `PACKET` bytes: what is under way, and the buffer.
    let under_way = megabits.unwrap_or(10_000.0) * 1e6 / 8.0 * round_trip / 1e3 / PACKET;
    text + &format!(" limit {}", (1.5 * under_way) as u64 + 200)
}

/// Larger than on a real wire, to pass more bytes for each unit of work.
const PACKET: f64 = 9000.0;

pub struct Far {
    servers: Vec<Child>,
    link: Value,
    /// The thread that changes the link, which ends when this end closes.
    schedule: Option<(Sender<()>, JoinHandle<()>)>,
}

impl Far {
    /// Bring the link up and start the servers a copy needs: one for the
    /// directory NFS is to `export`, and one for SSH that gives its sessions
    /// this environment.
    pub fn new(
        link: &Value,
        export: Option<&Path>,
        sessions: Option<&[(&str, String)]>,
        work: &Path,
    ) -> io::Result<Self> {
        let rules = emulation(link, &Value::Null);
        // Dropping this takes down whatever part of it came up.
        let mut far = Self {
            servers: Vec::new(),
            link: link.clone(),
            schedule: None,
        };
        shell(&format!(
            "ip netns add far
             ip link add near0 type veth peer name far0 netns far
             ip link set near0 gso_max_size {PACKET}
             ip -n far link set far0 gso_max_size {PACKET}
             ip address add {HERE}/24 dev near0
             ip link set near0 up
             ip -n far address add {THERE}/24 dev far0
             ip -n far link set far0 up
             ip -n far link set lo up
             tc qdisc add dev near0 root {rules}
             tc -n far qdisc add dev far0 root {rules}"
        ))?;
        if let Some(export) = export {
            far.serve_nfs(export)?;
        }
        if let Some(environment) = sessions {
            far.serve_ssh(environment, work)?;
        }
        Ok(far)
    }

    fn start(&mut self, script: &str) -> io::Result<()> {
        let server = Command::new("ip")
            .args(["netns", "exec", "far", "/bin/bash", "-euc", script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        self.servers.push(server);
        Ok(())
    }

    /// Serve `export` over NFSv4 without the user-space daemons: the kernel
    /// is told outright what they would have looked up.
    fn serve_nfs(&mut self, export: &Path) -> io::Result<()> {
        let export = export.display();
        const FOREVER: u64 = 2_147_483_647;
        // insecure ports, asynchronous, no subtree checks, numbered (0).
        let flags = 0x2 | 0x10 | 0x400 | 0x2000;
        self.start(&format!(
            r"mount -t nfsd nfsd /proc/fs/nfsd
              echo '-2 -3 +4 +4.1 +4.2' > /proc/fs/nfsd/versions
              echo 10 > /proc/fs/nfsd/nfsv4gracetime
              echo 'tcp 2049' > /proc/fs/nfsd/portlist
              echo 64 > /proc/fs/nfsd/threads
              cd /proc/net/rpc
              echo 'nfsd {HERE} {FOREVER} near' > auth.unix.ip/channel
              echo 'near 1 \x00000000 {FOREVER} {export}' > nfsd.fh/channel
              echo 'near {export} {FOREVER} {flags} 65534 65534 0' > nfsd.export/channel
              exec sleep infinity"
        ))?;
        // A new server first waits for clients of an earlier one to return.
        std::thread::sleep(Duration::from_secs(20));
        Ok(())
    }

    /// Mount what NFS serves at `target`.
    pub fn mount_nfs(&self, target: &Path) -> io::Result<()> {
        fs::create_dir_all(target)?;
        crate::mount(
            &format!("{THERE}:/"),
            &target.display().to_string(),
            "nfs4",
            &format!("vers=4.2,addr={THERE},clientaddr={HERE}"),
        )
    }

    /// An OpenSSH server with its default limits, and a client configuration
    /// that reaches it as `far`.
    fn serve_ssh(&mut self, environment: &[(&str, String)], work: &Path) -> io::Result<()> {
        let directory = work.join("ssh");
        fs::create_dir_all(&directory)?;
        let place = directory.display();
        // The guest cannot read the host's accounts, and needs only these.
        fs::write(
            directory.join("passwd"),
            "root:x:0:0::/root:/bin/bash\nsshd:x:1:65534::/run/sshd:/usr/sbin/nologin\n",
        )?;
        fs::write(directory.join("shadow"), "root:*:19000:0:99999:7:::\n")?;
        let variables: String = environment
            .iter()
            .map(|(name, value)| format!(" {name}=\"{value}\""))
            .collect();
        fs::write(
            directory.join("sshd_config"),
            format!(
                "HostKey {place}/host\nAuthorizedKeysFile {place}/authorized\nStrictModes no\n\
                 UsePAM no\nPermitRootLogin yes\nPidFile none\nSetEnv{variables}\n"
            ),
        )?;
        fs::write(
            directory.join("config"),
            format!("Host far\n HostName {THERE}\n User root\n StrictHostKeyChecking accept-new\n"),
        )?;
        shell(&format!(
            "mount --bind {place}/passwd /etc/passwd
             mount --bind {place}/shadow /etc/shadow
             rm -rf /root/.ssh {place}/host {place}/host.pub
             mkdir -p /run/sshd /root/.ssh
             chmod 700 /root/.ssh
             ssh-keygen -q -t ed25519 -N '' -f {place}/host
             ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
             cp /root/.ssh/id_ed25519.pub {place}/authorized
             cp {place}/config /root/.ssh/config"
        ))?;
        self.start(&format!("exec /usr/sbin/sshd -D -e -f {place}/sshd_config"))?;
        std::thread::sleep(Duration::from_secs(1));
        // Learn the server's key before anything is measured.
        shell("ssh far true")
    }

    /// Follow the link's schedule from `started`, on a thread of its own.
    pub fn start_schedule(&mut self, started: u64) {
        let link = self.link.clone();
        let (end, ended) = channel();
        let thread = std::thread::spawn(move || {
            for change in link["schedule"].as_array().into_iter().flatten() {
                let at = started + (change["at_s"].as_f64().unwrap_or(0.0) * 1e9) as u64;
                let wait = Duration::from_nanos(at.saturating_sub(crate::fuse::now()));
                if ended.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                    return;
                }
                let rules = emulation(&link, change);
                if let Err(error) = shell(&format!(
                    "tc qdisc change dev near0 root {rules}
                     tc -n far qdisc change dev far0 root {rules}"
                )) {
                    // A copy over a link that is not the one described must
                    // not pass for a result.
                    eprintln!("wind-tunnel: the link did not change: {error}");
                    std::process::exit(1);
                }
            }
        });
        self.schedule = Some((end, thread));
    }
}

impl Drop for Far {
    fn drop(&mut self) {
        if let Some((end, thread)) = self.schedule.take() {
            drop(end);
            let _ = thread.join();
        }
        for server in &mut self.servers {
            let _ = server.kill();
            let _ = server.wait();
        }
        let _ = shell("ip link delete near0 || true; ip netns delete far");
    }
}
