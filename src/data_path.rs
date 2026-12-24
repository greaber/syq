//! Payload placement is ordered from source to destination. Login direction,
//! authorization and the machine doing the planning don't change that order.
mod circuit;
mod files;
pub(crate) mod mux;
mod pipe;
use crate::cli::{parse_native_endpoint, Args, NativeEndpoint};
use anyhow::{bail, ensure, Context, Result};
pub(crate) use circuit::serve;
pub(crate) use files::Client as FileClient;
pub(crate) use pipe::Pipe;
use serde::{Deserialize, Serialize};

#[derive(clap::Args, Debug, Default)]
pub(crate) struct PathFlags {
    /// Carry file data through this SSH host, or . for this machine. Repeat in source-to-destination order
    #[arg(long, value_name = "HOST")]
    data_via: Vec<String>,
    /// Set transport=auto|tcp|ssh or bwlimit=RATE on one link, e.g. 'src->nearby,transport=tcp'. Use src and dst for the ends
    #[arg(long, value_name = "FROM->TO,SETTING=VALUE,...")]
    link: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Hop {
    Here,
    Server(NativeEndpoint),
}
impl Hop {
    pub fn label(&self) -> String {
        match self {
            Self::Here => ".".to_owned(),
            Self::Server(host) => host.label(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub(crate) enum Transport {
    #[default]
    Auto,
    Tcp,
    Ssh,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Link {
    pub transport: Transport,
    pub bwlimit: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DataPath {
    pub via: Vec<Hop>,
    // Always one more link than intermediate machines.
    pub links: Vec<Link>,
}

impl PathFlags {
    pub fn present(&self) -> bool {
        !self.data_via.is_empty() || !self.link.is_empty()
    }

    pub fn apply(self, args: &mut Args) -> Result<()> {
        if !self.present() {
            return Ok(());
        }
        let mut path = self.resolve()?;
        ensure!(!args.route.detach, "a data path requires an attached copy");
        ensure!(
            !args.no_tcp_encryption,
            "a data path requires encrypted connections"
        );
        ensure!(
            args.route.coordinate_at == crate::cli::CoordinateAt::Auto,
            "choose --data-via or --coordinate-at, not both"
        );
        ensure!(
            !args
                .native
                .locations
                .iter()
                .any(|loc| loc.host.as_deref().is_some_and(|s| s.starts_with('@'))),
            "--data-via and --link cannot change a receiving machine's approved route"
        );
        let (src, dst) =
            args.native
                .locations
                .split_last()
                .map_or((false, false), |(dst, srcs)| {
                    (
                        srcs.first().is_some_and(|loc| loc.is_remote()),
                        dst.is_remote(),
                    )
                });
        let descriptor_remote = args
            .streams
            .plan
            .as_ref()
            .and_then(|p| p.location.as_ref())
            .is_some_and(|loc| loc.is_remote());
        ensure!(
            src || dst || descriptor_remote || args.storage.options.is_some(),
            "a data path needs an SSH or object storage endpoint"
        );
        if path.via.contains(&Hop::Here) {
            ensure!(src && dst, "--data-via . requires two remote endpoints");
            args.route.relay = true;
        }
        if let Some(storage) = &args.storage.options {
            use crate::s3::Route;
            ensure!(
                !storage.route.is_server_copy(),
                "a server-side copy stays inside object storage and has no syq data path"
            );
            if !matches!(storage.route, Route::Upload) {
                path.check_storage_link(0)?;
            }
            if !matches!(storage.route, Route::Download) {
                path.check_storage_link(path.via.len())?;
            }
        }
        if args.no_tcp {
            for link in &mut path.links {
                ensure!(
                    link.transport != Transport::Tcp,
                    "--no-tcp conflicts with transport=tcp"
                );
                link.transport = Transport::Ssh;
            }
        }
        args.route.path = Some(path);
        Ok(())
    }

    fn resolve(self) -> Result<DataPath> {
        let mut via = Vec::new();
        let mut labels = vec!["src".to_owned()];
        for host in &self.data_via {
            ensure!(
                !matches!(host.as_str(), "src" | "dst")
                    && !host.starts_with('@')
                    && !host.contains("://")
                    && !host.contains("->")
                    && !host.contains(','),
                "invalid --data-via host {host:?}, use an SSH host or ."
            );
            let hop = if host == "." {
                Hop::Here
            } else {
                Hop::Server(parse_native_endpoint(Some(host))?.unwrap())
            };
            let label = hop.label();
            ensure!(
                !labels.contains(&label),
                "duplicate --data-via host {host:?}"
            );
            labels.push(label);
            via.push(hop);
        }
        labels.push("dst".to_owned());
        let mut links = vec![Link::default(); labels.len() - 1];
        let mut seen = vec![(false, false); links.len()];
        for spec in self.link {
            let (pair, settings) = spec
                .split_once(',')
                .context("--link needs FROM->TO,SETTING=VALUE")?;
            let (from, to) = pair
                .split_once("->")
                .context("--link needs FROM->TO in source-to-destination order")?;
            let i = labels
                .windows(2)
                .position(|names| names[0] == from && names[1] == to)
                .with_context(|| {
                    format!(
                        "--link {pair:?} is not an adjacent link in {}",
                        labels.join(" -> ")
                    )
                })?;
            for setting in settings.split(',') {
                let (name, value) = setting
                    .split_once('=')
                    .context("--link needs SETTING=VALUE")?;
                match name {
                    "transport" => {
                        ensure!(!seen[i].0, "duplicate transport for --link {pair}");
                        seen[i].0 = true;
                        links[i].transport = match value {
                            "auto" => Transport::Auto,
                            "tcp" => Transport::Tcp,
                            "ssh" => Transport::Ssh,
                            _ => bail!("--link transport must be auto, tcp or ssh"),
                        };
                    }
                    "bwlimit" => {
                        ensure!(!seen[i].1, "duplicate bwlimit for --link {pair}");
                        seen[i].1 = true;
                        links[i].bwlimit = crate::bwlimit::parse_rate(value)?;
                    }
                    _ => bail!("unknown --link setting {name:?}, use transport or bwlimit"),
                }
            }
        }
        Ok(DataPath { via, links })
    }
}

impl DataPath {
    // Number the endpoints 0 and links.len(), with the intermediate
    // machines in between. A client traverses a source arm in reverse.
    fn arm(&self, here: usize, source: bool) -> Vec<(Hop, Link)> {
        if source {
            (1..here)
                .rev()
                .map(|i| (self.via[i - 1].clone(), self.links[i]))
                .collect()
        } else {
            (here..self.via.len())
                .map(|i| (self.via[i].clone(), self.links[i]))
                .collect()
        }
    }

    fn here(&self) -> Option<usize> {
        self.via
            .iter()
            .position(|hop| *hop == Hop::Here)
            .map(|i| i + 1)
    }

    fn files(&self, args: &mut Args) -> Result<()> {
        crate::auth_from::apply_copy(args)?;
        ensure!(
            !matches!(args.auth_from, crate::cli::AuthFrom::Provider(_))
                && args.receiver.restricted_grant.is_none()
                && args.receiver.source_directive.is_none(),
            "a restricted receiver must approve the data path before it can carry files"
        );
        let endpoint = |loc: &crate::cli::Location| {
            loc.host.as_ref().map(|host| NativeEndpoint {
                host: host.clone(),
                user: loc.user.clone(),
                port: loc.port,
            })
        };
        let (source, destination) = if let Some(plan) = &args.streams.plan {
            let server = plan.location.as_ref().and_then(endpoint);
            if plan.source.is_some() {
                (None, server)
            } else {
                (server, None)
            }
        } else {
            (
                args.native.locations.first().and_then(endpoint),
                args.native.locations.last().and_then(endpoint),
            )
        };
        let here = match (&source, &destination) {
            (Some(source), Some(destination)) => {
                ensure!(
                    source != destination,
                    "a data path requires distinct filesystem endpoints"
                );
                self.here().context("missing remote filesystem data path")?
            }
            (Some(_), None) => self.links.len(),
            (None, Some(_)) => 0,
            (None, None) => bail!("a filesystem data path needs an SSH endpoint"),
        };
        let mut clients = Vec::new();
        for (host, source) in [(source, true), (destination, false)] {
            let Some(host) = host else { continue };
            let mut arm = self.arm(here, source);
            let edge = if source { 0 } else { self.via.len() };
            arm.push((Hop::Server(host.clone()), self.links[edge]));
            let pipe = circuit::connect(args, &arm, circuit::Service::Files)?;
            clients.push((host, FileClient::start(pipe)?));
        }
        args.route.file_paths = clients;
        // Never open a second connection directly from one end to the
        // other, even for a short copy piggybacked on the control.
        args.no_tcp = true;
        args.no_udp = true;
        Ok(())
    }

    fn check_storage_link(&self, index: usize) -> Result<()> {
        ensure!(self.links[index].transport == Transport::Auto,
            "object storage links use the provider's HTTP(S) endpoint, set transport on a link between syq machines");
        Ok(())
    }
}

pub(crate) fn prepare(args: &mut Args) -> Result<()> {
    let Some(path) = args.route.path.clone() else {
        return Ok(());
    };
    let Some(storage) = args.storage.options.as_ref() else {
        return path.files(args);
    };
    ensure!(
        !args
            .native
            .locations
            .iter()
            .any(crate::cli::Location::is_ssh_server),
        "no data path established on the SSH endpoint"
    );
    ensure!(
        !matches!(args.auth_from, crate::cli::AuthFrom::Provider(_)),
        "data path requires storage authorization for the selected helpers"
    );
    crate::s3::authorization::started::refuse_customer_keys(storage)?;
    let download = match storage.route {
        crate::s3::Route::Download => true,
        crate::s3::Route::Upload => false,
        _ => bail!("a cross-service copy needs a data path between both storage services"),
    };
    let mut hops: Vec<_> = path
        .via
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, host)| (host, path.links[i + usize::from(download)]))
        .collect();
    if download {
        hops.reverse();
    }
    let bwlimit = path.links[if download { 0 } else { hops.len() }].bwlimit;
    let pipe = circuit::connect(args, &hops, circuit::Service::Storage { bwlimit })?;
    args.storage.options.as_mut().unwrap().gateway =
        Some(crate::s3::Gateway::new(pipe.paced(bwlimit)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(words: &[&str]) -> Result<Args> {
        Args::parse_args(
            &std::iter::once("cp")
                .chain(words.iter().copied())
                .map(Into::into)
                .collect::<Vec<_>>(),
        )
    }
    #[test]
    fn endpoints_and_links_keep_data_order() {
        let args = parse(&[
            "--from",
            "source",
            "data",
            "--data-via",
            "alice@east:2022",
            "--data-via",
            "west",
            "--to",
            "destination",
            "--link",
            "alice@east:2022->west,transport=tcp",
            "--link",
            "west->dst,bwlimit=100M",
        ])
        .unwrap();
        let path = args.route.path.unwrap();
        assert_eq!(path.via[0].label(), "alice@east:2022");
        assert_eq!(path.links[0], Link::default());
        assert_eq!(path.links[1].transport, Transport::Tcp);
        assert_eq!(path.links[2].bwlimit, 100 << 20);
        assert_eq!(args.route.coordinate_at, crate::cli::CoordinateAt::Auto);
        let args = parse(&["--from", "origin", "f", "--data-via", ".", "--to", "target"]).unwrap();
        assert!(args.route.relay);
    }
    #[test]
    fn storage_edges_follow_object_direction() {
        let input = parse(&[
            "--from",
            "s3://bucket/set",
            "--data-via",
            "nearby",
            "--into",
            "set",
            "--link",
            "nearby->dst,transport=ssh",
        ])
        .unwrap();
        let output = parse(&[
            "--srcs-in",
            "set",
            "--data-via",
            "nearby",
            "--to",
            "s3://bucket/set",
            "--link",
            "src->nearby,transport=tcp",
        ])
        .unwrap();
        assert_eq!(input.route.path.unwrap().links[1].transport, Transport::Ssh);
        assert_eq!(
            output.route.path.unwrap().links[0].transport,
            Transport::Tcp
        );
        assert!(parse(&[
            "--from",
            "s3://bucket",
            "f",
            "--data-via",
            "nearby",
            "--link",
            "src->nearby,transport=ssh"
        ])
        .is_err());
    }
    #[test]
    fn reject_ambiguous_routes_and_settings() {
        for words in [
            &["--data-via", "east", "--data-via", "east"][..],
            &["--data-via", "dst"],
            &["--data-via", "@other"],
            &["--data-via", "s3://bucket"],
            &["--data-via", "near", "--link", "src->dst,transport=tcp"],
            &["--data-via", "near", "--link", "dst->near,bwlimit=10M"],
            &["--link", "src->dst,bwlimit=10M,bwlimit=1M"],
            &["--link", "src->dst,typo=ssh"],
            &["--data-via", "near", "--coordinate-at", "local"],
            &["--data-via", "near", "--no-tcp-encryption"],
            &["--data-via", "near", "--detach"],
        ] {
            let mut input = vec!["--from", "one", "f", "--to", "two"];
            input.extend_from_slice(words);
            assert!(parse(&input).is_err(), "{input:?}");
        }
        assert!(parse(&["file", "--to", "two", "--data-via", "."]).is_err());
    }
}
