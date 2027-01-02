//! Reusable internal library layers and CLI implementation for `syq`.
//!
//! Public modules (`expr`, `proto`, `rooted`, `tune`) expose workspace layers
//! for fuzzers, microbenchmarks, and SDK tooling. APIs are internal to `syq`
//! releases.
// Product code writes stdout and stderr through crate::output, never std's
// print!, println!, eprint! or eprintln!, which panic when the stream is
// closed (see clippy.toml).
#![cfg_attr(not(test), deny(clippy::disallowed_macros))]

pub use syq_expr as expr;
pub use syq_rooted as rooted;

#[doc(hidden)]
pub use identity::BuildInfo;

// Cargo attaches `build.rs` native link directives (`syq_macos_link_speed` and
// its Apple frameworks) to the package's library target when both `[lib]` and
// `[[bin]]` exist; keeping the FFI shim in the library ensures the binary links them.
#[cfg(target_os = "macos")]
pub(crate) fn macos_link_speed(name: &std::ffi::CStr) -> f64 {
    unsafe extern "C" {
        fn syq_macos_link_speed(name: *const libc::c_char) -> f64;
    }
    // SAFETY: `name` is NUL-terminated and lives throughout the native call.
    unsafe { syq_macos_link_speed(name.as_ptr()) }
}

// The receiver modules below forbid subprocess launches on macOS: SCM_RIGHTS
// has no atomic close-on-exec receive there. Other executable roles can spawn.

mod advanced;
mod agent_broker;
mod agent_socket;
mod approval_command;
mod auth_from;
mod bwlimit;
mod checks;
mod cli;
mod completion;
mod completion_details;
mod compression;
mod conn;
mod connect;
mod copy_policy;
mod delegation;
mod deletion;
#[cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]
mod descriptor_broker;
mod descriptor_copy;
mod destination;
mod destination_results;
mod diff;
mod directive;
mod doctor;
#[cfg(test)]
mod dst;
mod enrollment;
mod expression;
#[cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]
mod fsops;
mod hashing;
mod help;
mod http_source;
mod identity;
mod inode_metadata;
mod janky_cat;
mod job;
#[cfg(target_os = "linux")]
mod local_copy;
mod lock_file;
mod mapping;
mod mv;
mod native_find;
mod native_map;
mod native_rm;
mod nice;
mod open_files;
mod output;
mod persistence;
#[cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]
mod private_broker;
mod process;
use process::group as process_group;
mod data_path;
mod progress;
pub mod proto;
#[cfg(target_os = "linux")]
mod read_ahead;
mod receive_approval;
mod receive_service;
mod remote_helper;
mod remote_to_remote;
mod remote_user_install;
mod resources;
mod restricted;
mod results;
mod resume;
mod rm;
mod route;
mod rsync_filter;
mod s3;
#[cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]
mod sandbox;
mod scan;
mod sched;
#[cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]
mod server;
mod service;
mod session_pool;
mod sparse;
mod ssh_config;
mod ssh_connect;
mod state_file;
mod stream_mapping;
mod streaming;
#[cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]
mod sys;
mod tcp_records;
#[cfg(test)]
mod test_support;
mod tls;
mod transfer;
mod transfer_observations;
mod transfer_tuning;
mod tree_digest;
pub mod tune;
mod unexpected;
mod update;
mod use_version;
mod user_dirs;
mod version_is;
mod wire_budget;
mod write_gate;

#[cfg(target_os = "linux")]
fn copy_process(argv: &[std::ffi::OsString]) -> bool {
    match argv.get(1).and_then(|arg| arg.to_str()) {
        Some(cmd @ ("cp" | "rsync" | "mv")) => match argv.get(2).and_then(|arg| arg.to_str()) {
            Some("--help" | "--help-all") => false,
            Some("-h") => cmd == "rsync",
            _ => true,
        },
        Some(
            "--server" | "--restricted-receiver" | "--receive-service" | "--receive-successor",
        ) => true,
        _ => false,
    }
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
#[test]
fn rsync_human_readable_still_gets_the_copy_heap_settings() {
    let copying = |cmd: &str, flag: &str| {
        copy_process(&[
            "syq".into(),
            std::ffi::OsString::from(cmd),
            std::ffi::OsString::from(flag),
        ])
    };
    assert!(copying("rsync", "-h"));
    assert!(!copying("rsync", "--help"));
    assert!(!copying("cp", "-h"));
}

/// Exit as `--restricted-receiver` does after this, unless it has succeeded.
pub(crate) fn end_restricted_receiver(served: anyhow::Result<i32>) {
    match served {
        Ok(0) => {}
        Ok(code) => crate::output::exit(code),
        Err(error) => {
            if error.is::<server::ClientGone>() {
                crate::output::exit(1);
            }
            let code = if crate::restricted::is_sessions_full(&error) {
                crate::restricted::SESSIONS_FULL_EXIT
            } else if crate::restricted::is_other_build(&error) {
                crate::restricted::OTHER_BUILD_EXIT
            } else if error.is::<crate::restricted::Refused>() {
                crate::restricted::REFUSED_EXIT
            } else {
                1
            };
            crate::output::exit_on_error(&error, code, "syq restricted receiver");
        }
    }
}

/// Tune glibc once, before starting threads. Changing the heap padding
/// later cannot reliably give back space acquired during startup.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn tune_allocator(argv: &[std::ffi::OsString]) {
    // Only copy commands and helpers need an early memory sample.
    // Worker admission takes a fresh reading when the transfer starts.
    let copying = copy_process(argv);
    let heap = resources::Capacity::heap_settings(copying);
    unsafe {
        // glibc caps the mapping threshold at 32 MiB.
        libc::mallopt(libc::M_MMAP_THRESHOLD, heap.map);
        libc::mallopt(libc::M_TRIM_THRESHOLD, heap.trim);
        libc::mallopt(libc::M_TOP_PAD, heap.pad);
    }
    if let Some(arenas) = heap.arenas {
        // Keep explicit choices. Never use memory headroom to give a
        // small machine more arenas than its processors call for.
        if std::env::var_os("MALLOC_ARENA_MAX").is_some()
            || std::env::var_os("GLIBC_TUNABLES").is_some_and(|s| {
                s.as_encoded_bytes()
                    .split(|b| *b == b':')
                    .any(|k| k.starts_with(b"glibc.malloc.arena_max="))
            })
        {
            return;
        }
        unsafe {
            let cpus = libc::sysconf(libc::_SC_NPROCESSORS_ONLN).max(1);
            let limit = libc::c_long::from(arenas).min(cpus.saturating_mul(2));
            libc::mallopt(libc::M_ARENA_MAX, limit as i32);
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn tune_allocator(_argv: &[std::ffi::OsString]) {
    // Without glibc there is no heap adjustment. Still sample before
    // this process starts filling the page cache with the copy itself.
    #[cfg(target_os = "linux")]
    if copy_process(_argv) {
        resources::Capacity::initial_memory();
    }
}

/// Many workers each keep a few files open; the default soft limit (1024 on
/// Linux, 256 on macOS) is too small for -j32, so use whatever the hard limit
/// allows. Best effort: the source descriptor budget later reports what the
/// endpoint actually permits.
fn raise_nofile() {
    let Some((limits, wanted)) = nofile_raise_target() else {
        return;
    };
    let _ = fsops::set_nofile_limits(&libc::rlimit {
        rlim_cur: wanted,
        rlim_max: limits.rlim_max,
    });
}

/// The current limits and the soft limit worth requesting, or `None` when the
/// soft limit is already as high as it can usefully go. The request stays at
/// or below one million descriptors and the platform ceiling.
fn nofile_raise_target() -> Option<(libc::rlimit, libc::rlim_t)> {
    let limits = fsops::nofile_limits().ok()?;
    let wanted = platform_nofile_ceiling(limits.rlim_max.min(1 << 20));
    (wanted > limits.rlim_cur).then_some((limits, wanted))
}

/// macOS usually reports an unlimited hard limit but enforces
/// `kern.maxfilesperproc` as the real per-process ceiling. macOS 11 and later
/// store a higher soft limit and apply the ceiling internally; macOS 10.15 and
/// earlier rejected such a request with EINVAL instead of clamping it, which
/// left the default soft limit of 256 in place. Requesting at most the ceiling
/// behaves the same on both. `OPEN_MAX` is the kernel's initial value for the
/// ceiling and stands in when the sysctl is unavailable.
#[cfg(target_os = "macos")]
fn platform_nofile_ceiling(wanted: libc::rlim_t) -> libc::rlim_t {
    const OPEN_MAX: libc::rlim_t = 10240;
    wanted.min(max_files_per_process().unwrap_or(OPEN_MAX))
}

#[cfg(not(target_os = "macos"))]
fn platform_nofile_ceiling(wanted: libc::rlim_t) -> libc::rlim_t {
    wanted
}

#[cfg(target_os = "macos")]
fn max_files_per_process() -> Option<libc::rlim_t> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>();
    // SAFETY: sysctlbyname writes at most `length` bytes into `value` and
    // stores the bytes written back through `length`; no new value is set.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    (result == 0 && length == std::mem::size_of::<libc::c_int>() && value > 0)
        .then_some(value as libc::rlim_t)
}

/// Whether a parsed copy, removal or listing names an SSH endpoint, so that
/// it can start ssh: among its locations, its rsync-style paths, or a
/// descriptor copy's one location. Receiving names and object storage use no
/// SSH login.
fn reaches_ssh(args: &cli::Args) -> bool {
    let ssh = cli::Location::is_ssh_server;
    args.route.path.as_ref().is_some_and(|path| {
        path.via
            .iter()
            .any(|hop| matches!(hop, data_path::Hop::Server(_)))
    }) || args.native.locations.iter().any(ssh)
        || args
            .streams
            .plan
            .as_ref()
            .and_then(|plan| plan.location.as_ref())
            .is_some_and(ssh)
        || args
            .paths
            .iter()
            .any(|path| cli::Location::parse(path).is_ok_and(|location| ssh(&location)))
}

/// Entry point for the `syq` executable.
///
/// # Safety
///
/// Must be called once at process startup before any other threads exist:
/// startup mutates process-wide state including environment variables
/// (`std::env::remove_var`, `std::env::set_var`), the process umask, and
/// the C allocator (`libc::mallopt`).
#[doc(hidden)]
pub unsafe fn cli_main(build_info: BuildInfo) {
    identity::init(build_info);
    unexpected::report_crashes();
    run();
    // A command that returned normally succeeds, unless its output could
    // not all be written (crate::output::exit).
    crate::output::exit(0);
}

fn run() {
    syq_rooted::set_diagnostic_sink(output::emit_diagnostic);
    syq_tune::set_diagnostic_sink(output::emit_diagnostic);
    #[cfg(target_os = "linux")]
    process::restore_self_started_name();
    let argv = match use_version::enter(std::env::args_os().collect()) {
        Ok(argv) => argv,
        Err(error) => {
            if let Some(error) = error.downcast_ref::<clap::Error>() {
                crate::output::exit_with(error);
            }
            crate::output::exit_on_error(&error, 1, "syq");
        }
    };
    // All that this starts is to find the environment as it is.
    match job::served(argv.get(1..).unwrap_or_default()) {
        None => {}
        Some(Ok(code)) => crate::output::exit(code),
        Some(Err(error)) => crate::output::exit_on_error(&error, 1, "syq job"),
    }
    let environment_options = cli::EnvironmentOptions::take_from_environment();
    raise_nofile();
    fsops::capture_process_umask();
    let mut argv = match destination::handoff::enter(argv) {
        Ok(argv) => argv,
        Err(error) => {
            crate::output::exit_on_error(&error, 1, "syq");
        }
    };
    tune_allocator(&argv);
    let path = if argv.get(1).is_some_and(|a| a == data_path::ENGINE) {
        argv.remove(1);
        match data_path::receive() {
            Ok(pipe) => Some(pipe),
            Err(error) => crate::output::exit_on_error(&error, 1, "syq data path"),
        }
    } else {
        None
    };
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("help") {
        if let Err(error) = help::show_topic(&argv[2..]) {
            crate::output::exit_on_error(&error, 2, "syq");
        }
        return;
    }
    if argv.len() == 2 && argv[1] == "--install-remote-command" {
        fsops::reserve_startup_descriptors();
        remote_user_install::install();
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("--build-identity") {
        crate::output::command_println!("{}", identity::build());
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("--release-manifest-signing-payload") {
        if argv.len() != 3 {
            crate::output::diagnostic!(
                "syq: --release-manifest-signing-payload requires one manifest path"
            );
            crate::output::exit(2);
        }
        fsops::reserve_startup_descriptors();
        if let Err(e) = update::write_manifest_signing_payload(std::path::Path::new(&argv[2])) {
            crate::output::exit_on_error(&e, 1, "syq");
        }
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("--restricted-install") {
        if argv.len() != 2 {
            crate::output::diagnostic!("syq: restricted installer takes no command-line arguments");
            crate::output::exit(2);
        }
        fsops::reserve_startup_descriptors();
        if let Err(error) = restricted::remote_install() {
            crate::output::exit_on_error(&error, 1, "syq restricted installer");
        }
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("--restricted-revoke") {
        if argv.len() != 2 {
            crate::output::diagnostic!("syq: restricted revoker takes no command-line arguments");
            crate::output::exit(2);
        }
        fsops::reserve_startup_descriptors();
        if let Err(error) = restricted::remote_revoke() {
            crate::output::exit_on_error(&error, 1, "syq restricted revoker");
        }
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("--restricted-receiver") {
        let value = |index: usize, prefix: &str| {
            argv.get(index)
                .and_then(|argument| argument.to_str())
                .and_then(|argument| argument.strip_prefix(prefix))
        };
        let (enrollment, generation) = (value(2, "--enrollment="), value(3, "--generation="));
        let (Some(enrollment), Some(generation)) = (enrollment, generation) else {
            crate::output::diagnostic!(
                "syq: restricted receiver requires exactly --enrollment=ID --generation=N"
            );
            crate::output::exit(2);
        };
        if argv.len() != 4 {
            crate::output::diagnostic!(
                "syq: restricted receiver requires exactly --enrollment=ID --generation=N"
            );
            crate::output::exit(2);
        }
        fsops::reserve_startup_descriptors();
        end_restricted_receiver(server::run_checker(enrollment, generation));
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some(ssh_connect::FLAG) {
        if !ssh_connect::run(&argv[2..]) {
            crate::output::exit(255);
        }
        return;
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("--session-pool") {
        fsops::reserve_startup_descriptors();
        if let Err(error) = session_pool::run(&argv[2..]) {
            crate::output::exit_on_error(&error, 1, "syq session pool");
        }
        return;
    }
    if argv.len() == 2 && argv[1] == "--internal-data-hop" {
        if let Err(error) = data_path::serve() {
            crate::output::exit_on_error(&error, 1, "syq data path");
        }
        return;
    }
    // Remote launches may invoke either `syq --server` or
    // `syq rsync --server`; both enter the same internal server.
    let server_mode = argv.get(1).and_then(|arg| arg.to_str()) == Some("--server")
        || (argv.get(1).and_then(|arg| arg.to_str()) == Some("rsync")
            && argv.get(2).and_then(|arg| arg.to_str()) == Some("--server"));
    if server_mode {
        fsops::reserve_startup_descriptors();
        let local_receiver = argv.get(1).and_then(|arg| arg.to_str()) == Some("--server")
            && argv.get(2).and_then(|arg| arg.to_str()) == Some("--local-receiver");
        let run = || {
            let hello = match argv.get(2..4) {
                Some([flag, hello]) if flag == "--hello" => {
                    Some(conn::decoded_hello(&hello.to_string_lossy())?)
                }
                _ => None,
            };
            server::run(local_receiver, hello)
        };
        if let Err(e) = run() {
            if e.is::<server::ClientGone>() {
                crate::output::exit(1);
            }
            crate::output::exit_on_error(&e, 1, "syq server");
        }
        return;
    }
    // A coordinator that another syq started may get its named sources at
    // the start of its input, which nothing else has read yet.
    if let Err(error) = remote_to_remote::take_sources_from_input(&mut argv) {
        crate::output::exit_on_error(&error, 1, "syq");
    }
    open_files::runs_a_command();
    // Internal entry points above never see environment options. Insert them
    // here, before `exec` and the copy commands, and record the result for
    // the return-helper handoff, which both of those may perform.
    if let Err(error) = environment_options.insert(&mut argv) {
        crate::output::exit_on_error(&error, 2, "syq");
    }
    destination::handoff::record_command_line(&argv);
    // Before these commands start ssh, or any thread. The copy commands
    // check their endpoints after parsing, below, and completion before it
    // lists a remote directory.
    if matches!(
        argv.get(1).and_then(|arg| arg.to_str()),
        Some("ssh" | "persist" | "receiver" | "job")
    ) {
        agent_socket::repair_from_tmux();
    }
    // `syq ssh` does this once it knows its persistence domain.
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("exec")
        && !destination::handoff::handed_off()
    {
        receive_service::refresh_outdated(&persistence::Domain::default(), false);
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("ssh") {
        match destination::ssh::run(&argv[1..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                if let Some(error) = error.downcast_ref::<clap::Error>() {
                    crate::output::exit_with(error);
                }
                crate::output::exit_on_error(&error, 255, "syq ssh");
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("exec") {
        match destination::exec::run(&argv[1..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                if let Some(error) = error.downcast_ref::<clap::Error>() {
                    crate::output::exit_with(error);
                }
                crate::output::exit_on_error(&error, 1, "syq exec");
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("cat") {
        fsops::reserve_startup_descriptors();
        match janky_cat::run(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                crate::output::exit_on_error(&error, 1, "syq cat");
            }
        }
    }
    if let Some(name @ ("diff" | "manifest")) = argv.get(1).and_then(|arg| arg.to_str()) {
        fsops::reserve_startup_descriptors();
        match diff::run(name, &argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                if let Some(error) = error.downcast_ref::<clap::Error>() {
                    crate::output::exit_with(error);
                }
                crate::output::exit_comparison_error(&error);
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("mv") {
        fsops::reserve_startup_descriptors();
        match mv::run(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                if let Some(error) = error.downcast_ref::<clap::Error>() {
                    crate::output::exit_with(error);
                }
                let code = if error.is::<mv::Usage>() { 2 } else { 1 };
                crate::output::exit_on_error(&error, code, "syq mv");
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("persist") {
        match persistence::run(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                crate::output::exit_on_error(&error, 1, "syq persist");
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("tuning-cache") {
        match tune::history::run(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                crate::output::exit_on_error(&error, 1, "syq tuning-cache");
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("doctor") {
        match doctor::run(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => crate::output::exit_on_error(&error, 1, "syq doctor"),
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("job") {
        match job::front::main(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                if let Some(error) = error.downcast_ref::<clap::Error>() {
                    crate::output::exit_with(error);
                }
                crate::output::exit_on_error(&error, 1, "syq job");
            }
        }
    }
    if argv.get(1).and_then(|arg| arg.to_str()) == Some("completion") {
        match completion::run(&argv[2..]) {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                crate::output::exit_on_error(&error, 1, "syq completion");
            }
        }
    }
    if let Some(result) = restricted::dispatch_receiver_command(&argv) {
        match result {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                crate::output::exit_on_error(&error, 1, "syq");
            }
        }
    }
    if let Some(result) = receive_service::dispatch(&argv).or_else(|| destination::dispatch(&argv))
    {
        match result {
            Ok(code) => crate::output::exit(code),
            Err(error) => {
                crate::output::exit_on_error(&error, 1, "syq");
            }
        }
    }
    let mut args = match cli::Args::parse_args(&argv[1..]) {
        Ok(a) => a,
        Err(e) => {
            if let Some(error) = e.downcast_ref::<clap::Error>() {
                crate::output::exit_with(error);
            }
            crate::output::exit_on_error(&e, 2, "syq");
        }
    };
    if matches!(
        args.output.results,
        Some(cli::ResultsTarget::Descriptor(libc::STDOUT_FILENO))
    ) {
        output::reserve_stdout_for_results();
    }
    if let Err(error) = destination::handoff::protect_copy_inputs(&args) {
        crate::output::exit_on_error(&error, 2, "syq");
    }
    if reaches_ssh(&args) {
        agent_socket::repair_from_tmux();
    }
    fsops::reserve_startup_descriptors();
    args.warn_unsupported_options();
    args.normalize();
    if args.self_update {
        if let Err(e) = update::self_update() {
            crate::output::exit_on_error(&e, 1, "syq");
        }
        return;
    }
    if args.register_standalone_install {
        if let Err(e) = update::register_standalone_install() {
            crate::output::exit_on_error(&e, 1, "syq");
        }
        return;
    }
    if let Err(error) = persistence::mark_explicit_scope(&mut args) {
        crate::output::exit_on_error(&error, 2, "syq");
    }
    if let Err(error) = destination::account_copy::prepare_handoff(&args) {
        crate::output::exit_on_error(&error, 2, "syq");
    }
    if args.native.interface != cli::Interface::NativeCp && args.storage.options.is_none() {
        if let Err(error) = destination::prepare(&mut args) {
            crate::output::exit_on_error(&error, 2, "syq");
        }
    }
    let quiet = args.quiet;
    // A command handed off to another build's helper leaves the services to
    // the build that started them.
    if !destination::handoff::handed_off() {
        if let Ok(domain) = persistence::Domain::select(args.pscope.as_deref()) {
            receive_service::refresh_outdated(&domain, quiet);
        }
    }
    // A coordinator for a copy between two servers that this syq's build
    // started reports a destination's receiver of another build by its
    // status, so that the syq that started it can mark its record of the
    // enrollment out of date and the next copy updates the receiver.
    let reports_other_build = args.route.delegated
        && std::env::var_os(remote_to_remote::REPORT_OTHER_BUILD).is_some_and(|value| value == "1");
    // Only the remote engine receives an already open connection. The
    // initiating copy opens its helpers inside its results lifecycle.
    let prepared = path.map_or(Ok(()), |pipe| data_path::attach(&mut args, pipe));
    let result = if let Err(error) = prepared {
        Err(error)
    } else if let Some(plan) = &args.streams.http_source {
        http_source::download(plan, &args)
    } else if args.streams.mapping_fd.is_some() {
        stream_mapping::run(args)
    } else if args.streams.plan.is_some() {
        descriptor_copy::run(args)
    } else if args.native.interface == cli::Interface::NativeMap {
        native_map::run(&args)
    } else if args.native.interface == cli::Interface::NativeFind {
        native_find::run(&args)
    } else if args.storage.options.is_some() {
        s3::run(args)
    } else if args.native.rm {
        rm::run(args)
    } else {
        transfer::run(args)
    };
    match result {
        Ok(code) => {
            if code == 0 {
                update::after_success(quiet);
            }
            crate::output::exit(code)
        }
        Err(e) => {
            let code = if reports_other_build && crate::restricted::is_other_build(&e) {
                crate::restricted::OTHER_BUILD_EXIT
            } else {
                1
            };
            crate::output::exit_on_error(&e, code, "syq");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn raise_nofile_reaches_its_target() {
        let target = super::nofile_raise_target();
        super::raise_nofile();
        let after = crate::fsops::nofile_limits().unwrap();
        if let Some((before, wanted)) = target {
            assert!(wanted > before.rlim_cur);
            assert_eq!(
                after.rlim_cur, wanted,
                "soft descriptor limit {} did not reach {wanted} under hard limit {}",
                after.rlim_cur, before.rlim_max
            );
        }
        assert!(
            super::nofile_raise_target().is_none(),
            "soft descriptor limit {} can still be raised under hard limit {}",
            after.rlim_cur,
            after.rlim_max
        );
    }
}
