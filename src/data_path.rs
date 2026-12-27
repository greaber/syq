//! Payload placement is ordered from source to destination. Login direction,
//! authorization and the machine doing the planning don't change that order.
mod adaptive;
mod circuit;
mod files;
mod login;
pub(crate) mod mux;
mod pipe;
use crate::cli::{parse_native_endpoint, Args, NativeEndpoint};
use anyhow::{bail, ensure, Context, Result};
pub(crate) use circuit::{identify_helper, receive, serve};
pub(crate) use files::Client as FileClient;
pub(crate) use pipe::Pipe;
use serde::{Deserialize, Serialize};

#[derive(clap::Args, Debug, Default)]
pub(crate) struct PathFlags {
    /// Carry file data through this SSH host, or . for this machine. Repeat in source-to-destination order
    #[arg(long, value_name = "HOST")]
    data_via: Vec<String>,
    /// Set transport=auto|tcp|udp|ssh or bwlimit=RATE on one link, e.g. 'src->nearby,transport=tcp'. Use src and dst for the ends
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
    Udp,
    Ssh,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Link {
    pub transport: Transport,
    pub bwlimit: u64,
}

impl Link {
    fn slowest<'a>(links: impl Iterator<Item = &'a Self>) -> Option<u64> {
        links
            .map(|link| link.bwlimit)
            .filter(|rate| *rate > 0)
            .min()
    }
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
            ensure!(
                args.receiver.max_entries.is_none() && args.receiver.max_bytes.is_none(),
                "--receiver-max-entries and --receiver-max-bytes require a restricted receiver, which --data-via . does not use"
            );
            args.route.relay = args.storage.options.is_none();
        } else if src && dst && args.streams.mapping_fd.is_some() {
            bail!("callbacks run on this machine, include --data-via . between the servers");
        }
        if let Some(storage) = &mut args.storage.options {
            use crate::s3::Route;
            ensure!(
                !storage.route.is_server_copy(),
                "a server-side copy stays inside object storage and has no syq data path"
            );
            if !matches!(storage.route, Route::Upload) {
                path.check_storage_link(0)?;
                storage.provider_rate = path.links[0].bwlimit;
            }
            if !matches!(storage.route, Route::Download) {
                path.check_storage_link(path.via.len())?;
                storage.provider_rate = path.links[path.via.len()].bwlimit;
                if storage.route.is_relay() && !path.via.is_empty() {
                    storage.source_rate = path.links[0].bwlimit;
                }
            }
            if let Some(limit) = path.request_limit() {
                if let Some(fixed) = args
                    .transfer
                    .tuning_options
                    .as_mut()
                    .and_then(|t| t.s3_requests.as_mut())
                {
                    *fixed = (*fixed).min(limit);
                } else if crate::s3::limits_requests(limit) {
                    let limits = args
                        .transfer
                        .resource_limits
                        .get_or_insert_with(Default::default);
                    limits.s3_requests = Some(limits.s3_requests.unwrap_or(limit).min(limit));
                }
            }
        }
        if path
            .links
            .iter()
            .any(|link| link.transport == Transport::Udp)
        {
            ensure!(!args.no_tcp, "--no-tcp conflicts with transport=udp");
            ensure!(!args.no_udp, "--no-udp conflicts with transport=udp");
            ensure!(
                args.tcp_congestion.is_none(),
                "--tcp-congestion conflicts with transport=udp"
            );
        }
        if args.no_tcp {
            let last = path.via.len();
            for (index, link) in path.links.iter_mut().enumerate() {
                if args.storage.options.as_ref().is_some_and(|s| {
                    index == 0 && s.route != crate::s3::Route::Upload
                        || index == last && s.route != crate::s3::Route::Download
                }) {
                    continue;
                }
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
                            "udp" => Transport::Udp,
                            "ssh" => Transport::Ssh,
                            _ => bail!("--link transport must be auto, tcp, udp or ssh"),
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
    // Keep at most four seconds of small objects queued behind a paced
    // edge. Requests wait for admission before their header deadline
    // starts. Large bodies can use bigger frames than these small objects.
    fn request_limit(&self) -> Option<usize> {
        Link::slowest(self.links.iter()).map(crate::s3::request_limit)
    }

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
                let Some(here) = self.here() else {
                    ensure!(matches!(args.route.peer_auth, crate::cli::PeerAuth::Restricted | crate::cli::PeerAuth::OwnCredentials),
                        "explicit data paths between servers require restricted or own-credentials peer access");
                    return Ok(());
                };
                here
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
            let pipe = circuit::connect(args, &arm, circuit::Service::Files, source)?;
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
    prepare_with_callbacks(args, 0)
}

pub(crate) fn prepare_with_callbacks(args: &mut Args, storage_streams: usize) -> Result<()> {
    let Some(path) = args.route.path.clone() else {
        return Ok(());
    };
    // A mixed mapping's pathname phase inherits its open sessions.
    if !args.route.file_paths.is_empty()
        || args
            .storage
            .options
            .as_ref()
            .is_some_and(|s| s.gateway.is_some() || s.source_gateway.is_some())
    {
        return Ok(());
    }
    let Some(storage) = args.storage.options.as_ref() else {
        return path.files(args);
    };
    if path.via.is_empty() {
        return Ok(());
    }
    if let Some(source) = storage.for_source() {
        if let Some(here) = path.here() {
            let reader = path.storage(args, here, true, storage_streams)?;
            let writer = path.storage(args, here, false, storage_streams)?;
            let storage = args.storage.options.as_mut().unwrap();
            storage.source_gateway = reader;
            storage.gateway = writer;
        } else {
            // The first helper streams between services. Only its signing
            // requests and results travel to the command machine.
            crate::s3::authorization::started::refuse_customer_keys(storage)?;
            crate::s3::authorization::started::refuse_customer_keys(&source)?;
        }
        return Ok(());
    }
    crate::s3::authorization::started::refuse_customer_keys(storage)?;
    if args
        .native
        .locations
        .iter()
        .any(crate::cli::Location::is_ssh_server)
    {
        return Ok(());
    }
    let download = storage.route == crate::s3::Route::Download;
    let gateway = path.storage(
        args,
        if download { path.links.len() } else { 0 },
        download,
        storage_streams,
    )?;
    args.storage.options.as_mut().unwrap().gateway = gateway;
    Ok(())
}

impl DataPath {
    fn storage(
        &self,
        args: &mut Args,
        here: usize,
        source: bool,
        storage_streams: usize,
    ) -> Result<Option<std::sync::Arc<crate::s3::Gateway>>> {
        let hops = self.arm(here, source);
        let bwlimit = self.links[if source { 0 } else { self.via.len() }].bwlimit;
        if hops.is_empty() {
            return Ok(None);
        }
        let options = args.storage.options.as_ref().unwrap();
        let source_options = source.then(|| options.for_source()).flatten();
        crate::s3::authorization::started::refuse_customer_keys(
            source_options.as_ref().unwrap_or(options),
        )?;
        let pipe = circuit::connect(
            args,
            &hops,
            circuit::Service::Storage {
                bwlimit,
                callback_batch: storage_streams > 1,
                target: None,
            },
            source,
        )?;
        Ok(Some(crate::s3::Gateway::new(pipe)?))
    }
}

pub(crate) fn storage_engine(args: &Args) -> Option<crate::cli::Location> {
    let path = args.route.path.as_ref()?;
    if !args.storage.options.as_ref()?.route.is_relay() || path.here().is_some() {
        return None;
    }
    let Hop::Server(host) = path.via.first()? else {
        return None;
    };
    Some(crate::cli::Location {
        host: Some(host.host.clone()),
        user: host.user.clone(),
        port: host.port,
        path: Vec::new(),
        selection: crate::cli::SourceSelection::Named,
    })
}

pub(crate) const ENGINE: &str = "--internal-data-engine";

fn server(loc: &crate::cli::Location) -> Result<NativeEndpoint> {
    Ok(NativeEndpoint {
        host: loc.host.clone().context("missing data path endpoint")?,
        user: loc.user.clone(),
        port: loc.port,
    })
}

/// An attached remote copy keeps its signing and results channel. Its
/// separate data connection is ready before it can read any copy input.
pub(crate) fn attach(args: &mut Args, pipe: Pipe) -> Result<()> {
    ensure!(
        args.route.delegated && args.route.path.is_none(),
        "unexpected data path on this command"
    );
    if let Some(storage) = args.storage.options.as_mut() {
        ensure!(
            args.storage.signing.is_some(),
            "missing signing channel on routed storage copy"
        );
        storage.gateway = Some(crate::s3::Gateway::new(pipe)?);
    } else {
        ensure!(
            args.receiver.directive_stdin.is_some(),
            "missing receiver directive on data path"
        );
        let host = server(args.native.locations.last().context("missing receiver")?)?;
        args.route.file_paths = vec![(host, FileClient::start(pipe)?)];
        args.no_tcp = true;
        args.no_udp = true;
    }
    Ok(())
}

pub(crate) struct RemotePath {
    hops: Vec<(Hop, Link)>,
    service: circuit::Service,
    engine: NativeEndpoint,
}

impl RemotePath {
    pub(crate) fn new(
        args: &Args,
        engine: &crate::cli::Location,
        peer: &crate::cli::Location,
        receiver: Option<(String, u64)>,
    ) -> Result<Option<Self>> {
        let Some(path) = &args.route.path else {
            return Ok(None);
        };
        let download = args
            .storage
            .options
            .as_ref()
            .is_some_and(|s| matches!(s.route, crate::s3::Route::Download));
        let start = if download {
            path.links.len()
        } else {
            usize::from(storage_engine(args).is_some())
        };
        let mut hops = path.arm(start, download);
        let edge = path.links[if download { 0 } else { path.via.len() }];
        let service = if args.storage.options.is_some() {
            if hops.is_empty() {
                return Ok(None);
            }
            circuit::Service::Storage {
                bwlimit: edge.bwlimit,
                callback_batch: false,
                target: None,
            }
        } else if let Some((enrollment, generation)) = receiver {
            hops.push((Hop::Server(server(peer)?), edge));
            circuit::Service::Receiver {
                enrollment,
                generation,
            }
        } else {
            ensure!(args.rsh.is_some() || args.route.peer_auth == crate::cli::PeerAuth::OwnCredentials,
                "a data path between servers requires an enrolled destination or the coordinator's own SSH access");
            return Ok(None);
        };
        Ok(Some(Self {
            hops,
            service,
            engine: server(engine)?,
        }))
    }

    pub(crate) fn start(
        &self,
        args: &Args,
        child: &mut std::process::Child,
        endpoint: Option<&str>,
    ) -> Result<pipe::Lifetime> {
        let mut service = self.service.clone();
        if let circuit::Service::Storage { target, .. } = &mut service {
            let options = args
                .storage
                .options
                .as_ref()
                .context("missing storage service")?;
            *target = Some(crate::s3::StorageTarget {
                endpoint: endpoint
                    .context("missing authorized storage endpoint")?
                    .to_owned(),
                bucket: options.bucket.clone(),
                read_only: args.dry_run || options.route == crate::s3::Route::Download,
            });
        }
        circuit::remote(args, &self.hops, service, child, &self.engine)
    }
}

impl DataPath {
    // With --peer-auth own-credentials the remote process starts its
    // helpers itself. Rebuild the public path in the original order.
    pub(crate) fn append(&self, words: &mut Vec<String>) {
        let mut labels = vec!["src".to_owned()];
        for hop in &self.via {
            labels.push(hop.label());
            words.push(format!("--data-via={}", hop.label()));
        }
        labels.push("dst".to_owned());
        for (pair, link) in labels.windows(2).zip(&self.links) {
            let transport = match link.transport {
                Transport::Auto => "auto",
                Transport::Tcp => "tcp",
                Transport::Udp => "udp",
                Transport::Ssh => "ssh",
            };
            words.push(format!(
                "--link={}->{},transport={transport},bwlimit={}B",
                pair[0], pair[1], link.bwlimit
            ));
        }
    }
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
    fn nice_on_a_path_still_requires_filesystems_and_the_callers_ssh_access() {
        let path = ["--data-via", "relay", "--resource-limits=nice=100"];
        let copy = |route: &[&str]| parse(&[&path[..], route].concat());
        let error = copy(&["file", "--to", "s3://bucket/set"]).unwrap_err();
        assert!(format!("{error:#}").contains("nice requires a copy between filesystems"));
        let error = copy(&["file", "--to", "@laptop", "--into", "set"]).unwrap_err();
        assert!(format!("{error:#}").contains("approved route"));
        let mut args = copy(&[
            "file",
            "--to",
            "host",
            "--into",
            "set",
            "--auth-from",
            "@laptop",
        ])
        .unwrap();
        let error = prepare(&mut args).unwrap_err();
        assert!(format!("{error:#}").contains("must approve the data path"));
    }

    #[test]
    fn a_remote_engine_never_substitutes_a_whole_prefix_for_a_mapping() {
        for input in [["--mapping", "missing"], ["--mapping-fd", "0"]] {
            let args = [
                "--from",
                "first://same/input",
                input[0],
                input[1],
                "--data-via",
                "nearby",
                "--to",
                "second://same/output",
                "--s3-profile",
                "first=one",
                "--s3-profile",
                "second=two",
            ];
            let remote = parse(&args).unwrap();
            assert!(remote.mapping.input.is_some());
            assert_eq!(
                storage_engine(&remote).unwrap().host.as_deref(),
                Some("nearby")
            );
            let mut here = args.to_vec();
            here.extend(["--data-via", "."]);
            assert!(storage_engine(&parse(&here).unwrap()).is_none());
        }
    }

    #[test]
    fn a_local_relay_cannot_apply_restricted_receiver_limits() {
        for flag in ["--receiver-max-entries", "--receiver-max-bytes"] {
            let error = parse(&[
                "--from",
                "origin",
                "f",
                "--data-via",
                ".",
                "--to",
                "target",
                flag,
                "1",
            ])
            .err()
            .unwrap()
            .to_string();
            assert!(error.contains("require a restricted receiver"), "{error}");
        }
    }

    #[test]
    fn udp_is_only_for_encrypted_syq_links_that_allow_it() {
        for option in [
            "--no-udp",
            "--no-tcp",
            "--no-tcp-encryption",
            "--tcp-congestion=cubic",
        ] {
            let words = [
                "file",
                "--to",
                "target",
                "--link",
                "src->dst,transport=udp",
                option,
            ];
            assert!(parse(&words).is_err(), "{option}");
        }
        for (src, dst, service, syq) in [
            ("s3://bucket/set", "target", "src->nearby", "nearby->dst"),
            ("origin", "s3://bucket/set", "nearby->dst", "src->nearby"),
        ] {
            let args = ["--from", src, "file", "--to", dst, "--data-via", "nearby"];
            let with = |extra: &[&str]| parse(&[&args[..], extra].concat());
            assert!(with(&["--link", &format!("{service},transport=udp")]).is_err());
            assert!(with(&["--link", &format!("{syq},transport=udp")]).is_ok());
            assert!(with(&["--no-udp"]).unwrap().no_udp);
        }
    }

    #[test]
    fn the_source_machine_reconstructs_the_path_with_its_own_credentials() {
        let args = parse(&[
            "--from",
            "origin",
            "f",
            "--data-via",
            "alice@east:2022",
            "--data-via",
            "west",
            "--link",
            "alice@east:2022->west,transport=tcp,bwlimit=4M",
            "--link",
            "west->dst,transport=udp",
            "--to",
            "target",
            "--peer-auth=own-credentials",
        ])
        .unwrap();
        let mut words = vec!["f".to_owned(), "--to=target".to_owned()];
        args.route.path.as_ref().unwrap().append(&mut words);
        let peer = parse(&words.iter().map(String::as_str).collect::<Vec<_>>()).unwrap();
        assert_eq!(peer.route.path, args.route.path);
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
    fn a_slow_provider_bounds_admission_and_only_paces_its_own_edge() {
        let args = parse(&[
            "--from",
            "first://same/input",
            "--data-via",
            "nearby",
            "--to",
            "second://same/output",
            "--s3-profile",
            "first=one",
            "--s3-profile",
            "second=two",
            "--link",
            "src->nearby,bwlimit=4K",
            "--link",
            "nearby->dst,bwlimit=1M",
        ])
        .unwrap();
        let options = args.storage.options.as_ref().unwrap();
        assert_eq!(options.provider_rate, 1 << 20);
        assert_eq!(options.for_source().unwrap().provider_rate, 4096);
        assert_eq!(args.transfer.bwlimit_bytes, 0);
        assert_eq!(args.transfer.resource_limits.unwrap().s3_requests, Some(1));
    }

    #[test]
    fn an_inner_link_can_limit_the_whole_data_path() {
        let mut path = parse(&[
            "file",
            "--data-via",
            "one",
            "--data-via",
            "two",
            "--to",
            "target",
        ])
        .unwrap()
        .route
        .path
        .unwrap();
        assert_eq!(path.request_limit(), None);
        path.links[0].bwlimit = 2 << 20;
        path.links[1].bwlimit = 8 << 10;
        assert_eq!(path.request_limit(), Some(2));
        for hops in [path.arm(0, false), path.arm(3, true)] {
            assert_eq!(
                Link::slowest(hops.iter().map(|(_, link)| link)),
                Some(8 << 10)
            );
        }
    }

    #[test]
    fn a_fast_link_does_not_make_reads_and_writes_share_a_request_limit() {
        let args = parse(&[
            "--from",
            "first://same/input",
            "--data-via",
            "nearby",
            "--to",
            "second://same/output",
            "--s3-profile",
            "first=one",
            "--s3-profile",
            "second=two",
            "--link",
            "src->nearby,bwlimit=100M",
        ])
        .unwrap();
        assert_eq!(
            args.transfer
                .resource_limits
                .and_then(|limits| limits.s3_requests),
            None
        );
        assert_eq!(
            args.storage
                .options
                .unwrap()
                .for_source()
                .unwrap()
                .provider_rate,
            100 << 20
        );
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
