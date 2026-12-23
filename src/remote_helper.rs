//! Release/build-identified remote helper discovery and installation commands.
//!
//! Official clients name their exact release; development clients carry a Git
//! identity and upload their own executable to compatible hosts. Helpers live in
//! the server's binary store, `~/.local/lib/syq/<identity>/<target>/syq`, the
//! layout `--use-version` uses locally. An installed helper adds no extra ssh
//! round trip: the normal remote command computes the target name and execs it
//! directly. When it is missing, `conn` probes the target and either authorizes
//! a release download or uploads a matching executable.

#[cfg(test)]
use crate::process::CommandExt as _;
pub const RELEASE_BASE_URL: &str = "https://dl.syq.christmas";
pub const HELPER_MISSING_EXIT: i32 = 125;
pub const HELPER_NOT_EXECUTABLE_EXIT: i32 = 126;
/// Direct download could not be used, but installing an uploaded helper may work.
pub const REMOTE_DOWNLOAD_FALLBACK_EXIT: i32 = 75;
/// Direct download completed, but its digest did not match the signed manifest.
pub const REMOTE_DOWNLOAD_INTEGRITY_EXIT: i32 = 76;
/// The remote store itself could not be written or finalized; upload cannot fix it.
pub const INSTALL_FAILED_EXIT: i32 = 77;

/// Launcher failures for which installing the matching helper can repair the store.
pub fn needs_install(code: Option<i32>) -> bool {
    matches!(code, Some(HELPER_MISSING_EXIT | HELPER_NOT_EXECUTABLE_EXIT))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub key: &'static str,
    pub asset: &'static str,
}

impl Target {
    pub fn from_uname(os: &str, arch: &str) -> Option<Self> {
        match (os.trim(), arch.trim()) {
            ("Linux", "x86_64") => Some(Self {
                key: "linux-x86_64",
                asset: "syq-linux-x86_64",
            }),
            ("Linux", "aarch64" | "arm64") => Some(Self {
                key: "linux-aarch64",
                asset: "syq-linux-aarch64",
            }),
            ("Darwin", "x86_64") => Some(Self {
                key: "macos-x86_64",
                asset: "syq-macos-x86_64",
            }),
            ("Darwin", "arm64" | "aarch64") => Some(Self {
                key: "macos-arm64",
                asset: "syq-macos-arm64",
            }),
            _ => None,
        }
    }

    /// Unknown platforms have no upstream asset. A self-upload can still be
    /// tried: executing the temporary binary is the final compatibility check.
    pub fn for_bootstrap(os: &str, arch: &str) -> Option<Self> {
        Self::from_uname(os, arch).or_else(|| {
            (!crate::identity::uses_release_helpers()).then_some(Self {
                key: "self",
                asset: "",
            })
        })
    }

    /// The store target of a helper that reported `platform` in its
    /// handshake (see `identity::platform`).
    pub fn key_for_platform(platform: &str) -> Option<&'static str> {
        let (os, arch) = platform.split_once('-')?;
        let os = match os {
            "linux" => "Linux",
            "macos" => "Darwin",
            other => other,
        };
        Self::for_bootstrap(os, arch).map(|target| target.key)
    }

    pub fn can_upload_self(self) -> bool {
        self.key == "self" || Some(self) == Self::local()
    }

    pub fn local() -> Option<Self> {
        Self::from_uname(
            match std::env::consts::OS {
                "linux" => "Linux",
                "macos" => "Darwin",
                other => other,
            },
            std::env::consts::ARCH,
        )
    }
}

pub fn helper_identity() -> &'static str {
    crate::identity::build()
}

/// The shell expression for this build's helper directory for one target. Each
/// release tag or development build identity has its own directory, shared
/// with `--use-version` when a home directory is shared.
fn helper_directory(target: &str) -> String {
    format!(
        "$HOME/{store}/{identity}/{target}",
        store = crate::user_dirs::BINARY_STORE_IN_HOME,
        identity = helper_identity(),
    )
}

/// Shell commands that create a helper directory `$dir` in the binary store.
/// Directories above the store follow the umask, like other programs' files
/// there; the store's own directories are owner-only, as on the client.
fn create_helper_directory() -> String {
    let above = std::path::Path::new(crate::user_dirs::BINARY_STORE_IN_HOME)
        .parent()
        .expect("the binary store has a parent directory")
        .display()
        .to_string();
    format!(
        r#"if ! mkdir -p "$HOME/{above}" || ! (umask 077 && mkdir -p "$dir"); then
    echo "syq: cannot create the remote helper directory" >&2
    exit {INSTALL_FAILED_EXIT}
fi"#
    )
}

pub fn probe_command() -> &'static str {
    r#"sh -c 'downloader=
if command -v curl >/dev/null 2>&1; then downloader=curl
elif command -v wget >/dev/null 2>&1; then downloader=wget
fi
hasher=
if command -v sha256sum >/dev/null 2>&1; then hasher=sha256sum
elif command -v shasum >/dev/null 2>&1; then hasher=shasum
elif command -v openssl >/dev/null 2>&1; then hasher=openssl
fi
decompressor=
if command -v gzip >/dev/null 2>&1; then decompressor=gzip; fi
printf "syq-helper-target:%s:%s\n" "$(uname -s)" "$(uname -m)"
printf "syq-helper-tools:%s:%s:%s\n" "$downloader" "$hasher" "$decompressor"'"#
}

/// Run this release's helper from its deterministic store path. The target
/// selection deliberately lives in this command so an installed helper needs
/// no probe connection before the real server connection. Once a handshake has
/// named the host's platform, later sessions pass `target` and skip `uname`.
pub fn launcher(args: &[String], target: Option<&str>) -> String {
    let select = match target {
        Some(target) => format!("target={target}"),
        None => format!(
            r#"case "$(uname -sm)" in
"Linux x86_64") target=linux-x86_64 ;;
"Linux aarch64"|"Linux arm64") target=linux-aarch64 ;;
"Darwin x86_64") target=macos-x86_64 ;;
"Darwin arm64"|"Darwin aarch64") target=macos-arm64 ;;
*) {unknown_target} ;;
esac"#,
            unknown_target = if crate::identity::uses_release_helpers() {
                format!("exit {HELPER_MISSING_EXIT}")
            } else {
                "target=self".into()
            },
        ),
    };
    let script = format!(
        r#"{select}
program="{directory}/syq"
[ -x "$program" ] || exit {HELPER_MISSING_EXIT}
exec "$program" "$@""#,
        directory = helper_directory("$target"),
    );
    format!(
        "sh -c {} syq {}",
        shell_words::quote(&script),
        shell_words::join(args)
    )
}

const INSTALL_COMMAND: &str = r#"if [ ! -e "$HOME/.local/bin/syq" ] && [ ! -L "$HOME/.local/bin/syq" ]; then
    "$program" --install-remote-command </dev/null >/dev/null || :
fi"#;

fn install_command() -> &'static str {
    if crate::identity::is_release_build() {
        INSTALL_COMMAND
    } else {
        ""
    }
}

/// Download this release's helper on the server, from its zstd archive when
/// the server has `zstd` and the release lists one, and from gzip otherwise.
/// The server reports the signed metadata it used and the archive's digest,
/// and installs only once the client has verified them.
pub fn download_script(target: Target) -> String {
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    let archive_url = format!("{RELEASE_BASE_URL}/{tag}/{}.gz", target.asset);
    let zstd_archive_url = format!("{RELEASE_BASE_URL}/{tag}/{}.zst", target.asset);
    let manifest_url = format!("{RELEASE_BASE_URL}/{tag}/syq-release-manifest.json");
    let zstd_manifest_url = format!(
        "{RELEASE_BASE_URL}/{tag}/{}",
        crate::update::ZSTD_MANIFEST_NAME
    );
    let expected_identity = helper_identity();
    let expected_version = format!("syq {}", crate::identity::version());
    format!(
        r#"set -u
dir="{directory}"
program="$dir/syq"
tmp="$dir/.syq.$$.tmp"
archive="$tmp.archive"
manifest="$tmp.json"
zstd_manifest="$tmp.zstd.json"
{create_directory}
cleanup() {{ rm -f "$tmp" "$archive" "$manifest" "$zstd_manifest"; }}
trap cleanup EXIT HUP INT TERM PIPE
if command -v curl >/dev/null 2>&1; then
    downloader=curl
elif command -v wget >/dev/null 2>&1; then
    downloader=wget
else
    echo "syq: remote helper download needs curl or wget" >&2
    exit {remote_download_fallback_exit}
fi
if [ "$(printf ab | head -c 1 2>/dev/null)" != a ]; then
    echo "syq: remote helper download needs head -c" >&2
    exit {remote_download_fallback_exit}
fi
fetch() {{
    if [ "$downloader" = curl ]; then
        curl --fail --silent --show-error --location --connect-timeout 5 --max-time 30 --speed-limit 1024 --speed-time 10 --proto '=https' --proto-redir '=https' --output - "$1"
    else
        wget -q --timeout=10 --tries=1 -O - "$1"
    fi
}}
# A fourth argument makes a failed download return 1 instead of exiting.
download() {{
    source=$1
    destination=$2
    limit=$3
    if ! : > "$destination"; then
        echo "syq: cannot write the remote helper directory" >&2
        exit {install_failed_exit}
    fi
    # Keep at most one byte more than the limit, so that a larger download
    # stops early instead of filling the disk. The downloader's status comes
    # back on descriptor 3; the pipeline's is the writer's.
    if ! status=$({{ {{ fetch "$source"; echo "$?" >&3; }} | head -c "$((limit + 1))" > "$destination"; }} 3>&1); then
        echo "syq: remote helper download could not write its temporary file" >&2
        exit {install_failed_exit}
    fi
    if [ "$(($(wc -c < "$destination")))" -gt "$limit" ]; then
        echo "syq: remote helper download is larger than expected" >&2
        exit {remote_download_fallback_exit}
    fi
    if [ "$status" != 0 ]; then
        [ -z "${{4:-}}" ] || return 1
        echo "syq: remote helper download with $downloader failed" >&2
        exit {remote_download_fallback_exit}
    fi
}}
download {manifest_url} "$manifest" {max_manifest}
# Releases before zstd archives have no zstd listing, so gzip remains.
if command -v zstd >/dev/null 2>&1 &&
    download {zstd_manifest_url} "$zstd_manifest" {max_manifest} optional; then
    format=zstd
    download {zstd_archive_url} "$archive" {max_archive}
else
    format=gzip
    download {archive_url} "$archive" {max_archive}
fi
# Set digest to the SHA-256 of the file $1.
sha256_of() {{
    if command -v sha256sum >/dev/null 2>&1; then
        if output=$(sha256sum "$1" 2>/dev/null); then
            digest=${{output%%[[:space:]]*}}
        else
            echo "syq: remote helper hashing with sha256sum failed" >&2
            exit {remote_download_fallback_exit}
        fi
    elif command -v shasum >/dev/null 2>&1; then
        if output=$(shasum -a 256 "$1" 2>/dev/null); then
            digest=${{output%%[[:space:]]*}}
        else
            echo "syq: remote helper hashing with shasum failed" >&2
            exit {remote_download_fallback_exit}
        fi
    elif command -v openssl >/dev/null 2>&1; then
        if output=$(openssl dgst -sha256 "$1" 2>/dev/null); then
            digest=${{output##* }}
        else
            echo "syq: remote helper hashing with openssl failed" >&2
            exit {remote_download_fallback_exit}
        fi
    else
        echo "syq: remote helper verification needs sha256sum, shasum, or openssl" >&2
        exit {remote_download_fallback_exit}
    fi
    if ! is_sha256 "$digest"; then
        echo "syq: remote helper hasher returned an invalid SHA-256 digest" >&2
        exit {remote_download_fallback_exit}
    fi
}}
is_sha256() {{
    case "$1" in
        ''|*[!0123456789abcdef]*) return 1 ;;
    esac
    [ "${{#1}}" -eq 64 ]
}}
sha256_of "$archive"
actual=$digest
report() {{
    printf '%s\n' "$1"
    while IFS= read -r line || [ -n "$line" ]; do
        printf 'syq-helper-manifest-data:%s\n' "$line"
    done < "$2"
    printf 'syq-helper-manifest-end\n'
}}
report syq-helper-manifest-begin "$manifest"
if [ "$format" = zstd ]; then
    report syq-helper-zstd-manifest-begin "$zstd_manifest"
fi
printf 'syq-helper-sha256:%s\n' "$actual"
printf 'syq-helper-report-end\n'
# The client answers "install SIZE SHA256" with the helper's size and digest
# from the signed manifest, which the unpacked helper must match before it
# runs: the signed digest checked so far is the archive's.
if ! read -r decision expected_size expected_sha; then
    echo "syq: local client did not authorize the remote helper download" >&2
    exit {remote_download_fallback_exit}
fi
if [ "$decision" != install ]; then
    echo "syq: remote helper download was discarded after local integrity verification" >&2
    exit {remote_download_integrity_exit}
fi
case "$expected_size" in
    ''|0*|*[!0123456789]*)
        echo "syq: local client sent no valid helper size" >&2
        exit {remote_download_fallback_exit}
        ;;
esac
if ! is_sha256 "$expected_sha"; then
    echo "syq: local client sent no valid helper SHA-256 digest" >&2
    exit {remote_download_fallback_exit}
fi
decompress() {{
    if [ "$format" = zstd ]; then
        zstd -d -q -c "$archive"
    else
        gzip -dc "$archive"
    fi
}}
# As for downloads, keep at most one byte more than the helper, and take the
# decompressor's status from descriptor 3.
if ! status=$({{ {{ decompress; echo "$?" >&3; }} | head -c "$((expected_size + 1))" > "$tmp"; }} 3>&1); then
    echo "syq: cannot write the remote helper" >&2
    exit {install_failed_exit}
fi
size=$(($(wc -c < "$tmp")))
if [ "$size" -gt "$expected_size" ]; then
    echo "syq: unpacked remote helper is larger than the signed $expected_size bytes" >&2
    exit {remote_download_integrity_exit}
fi
if [ "$status" != 0 ]; then
    echo "syq: remote helper decompression with $format failed" >&2
    exit {remote_download_fallback_exit}
fi
if [ "$size" -ne "$expected_size" ]; then
    echo "syq: unpacked remote helper has $size bytes, not the signed $expected_size" >&2
    exit {remote_download_integrity_exit}
fi
sha256_of "$tmp"
if [ "$digest" != "$expected_sha" ]; then
    echo "syq: unpacked remote helper failed SHA-256 verification" >&2
    exit {remote_download_integrity_exit}
fi
if ! chmod 700 "$tmp"; then
    echo "syq: cannot make the remote helper executable" >&2
    exit {install_failed_exit}
fi
got=$("$tmp" --version 2>/dev/null) || {{
    echo "syq: downloaded helper cannot run on this host" >&2
    exit {install_failed_exit}
}}
[ "$got" = {expected_version} ] || {{
    echo "syq: downloaded helper has unexpected version: $got" >&2
    exit {install_failed_exit}
}}
got_id=$("$tmp" --build-identity 2>/dev/null) || {{
    echo "syq: downloaded helper does not report a build identity" >&2
    exit {install_failed_exit}
}}
[ "$got_id" = {expected_identity} ] || {{
    echo "syq: downloaded helper has unexpected identity: $got_id" >&2
    exit {install_failed_exit}
}}
if ! mv "$tmp" "$program"; then
    echo "syq: cannot install the remote helper" >&2
    exit {install_failed_exit}
fi
cleanup
trap - EXIT HUP INT TERM PIPE
{install_command}"#,
        directory = helper_directory(target.key),
        create_directory = create_helper_directory(),
        archive_url = shell_words::quote(&archive_url),
        zstd_archive_url = shell_words::quote(&zstd_archive_url),
        manifest_url = shell_words::quote(&manifest_url),
        zstd_manifest_url = shell_words::quote(&zstd_manifest_url),
        expected_version = shell_words::quote(&expected_version),
        expected_identity = shell_words::quote(expected_identity),
        remote_download_fallback_exit = REMOTE_DOWNLOAD_FALLBACK_EXIT,
        remote_download_integrity_exit = REMOTE_DOWNLOAD_INTEGRITY_EXIT,
        install_failed_exit = INSTALL_FAILED_EXIT,
        install_command = install_command(),
        max_manifest = MAX_DOWNLOADED_MANIFEST,
        max_archive = MAX_DOWNLOADED_ARCHIVE,
    )
}

/// The most a server keeps of each download before the client has checked
/// it: a signed manifest is a few kilobytes, and an archive under 20 MiB.
const MAX_DOWNLOADED_MANIFEST: u64 = 1024 * 1024;
const MAX_DOWNLOADED_ARCHIVE: u64 = 128 * 1024 * 1024;

/// Install a verified release asset or the client executable over authenticated SSH.
/// This path deliberately needs no remote downloader, hasher, or decompressor.
pub fn upload_script(target: Target) -> String {
    let expected_identity = helper_identity();
    let expected_version = format!("syq {}", crate::identity::version());
    format!(
        r#"set -u
install_umask=$(umask)
dir="{directory}"
program="$dir/syq"
tmp="$dir/.syq.$$.upload"
{create_directory}
umask 077
cleanup() {{ rm -f "$tmp"; }}
trap cleanup EXIT HUP INT TERM PIPE
if ! cat > "$tmp"; then
    echo "syq: could not upload the remote helper" >&2
    exit {install_failed_exit}
fi
if [ ! -s "$tmp" ]; then
    echo "syq: the uploaded remote helper is empty" >&2
    exit {install_failed_exit}
fi
if ! chmod 700 "$tmp"; then
    echo "syq: cannot make the uploaded remote helper executable" >&2
    exit {install_failed_exit}
fi
got=$("$tmp" --version 2>/dev/null) || {{
    echo "syq: uploaded helper cannot run on this host ($(uname -s) $(uname -m)); use a build compatible with its system libraries and CPU" >&2
    exit {install_failed_exit}
}}
[ "$got" = {expected_version} ] || {{
    echo "syq: uploaded helper has unexpected version: $got" >&2
    exit {install_failed_exit}
}}
got_id=$("$tmp" --build-identity 2>/dev/null) || {{
    echo "syq: uploaded helper does not report a build identity on $(uname -s) $(uname -m); check that the binary runs there and supports --build-identity" >&2
    exit {install_failed_exit}
}}
[ "$got_id" = {expected_identity} ] || {{
    echo "syq: uploaded helper has unexpected identity: $got_id" >&2
    exit {install_failed_exit}
}}
if ! mv "$tmp" "$program"; then
    echo "syq: cannot install the uploaded remote helper" >&2
    exit {install_failed_exit}
fi
cleanup
trap - EXIT HUP INT TERM PIPE
umask "$install_umask"
{install_command}"#,
        directory = helper_directory(target.key),
        create_directory = create_helper_directory(),
        expected_version = shell_words::quote(&expected_version),
        expected_identity = shell_words::quote(expected_identity),
        install_failed_exit = INSTALL_FAILED_EXIT,
        install_command = install_command(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_command_skips_the_installer_process() {
        use std::fs;
        use std::os::unix::fs::symlink;
        for entry in ["absent", "file", "directory", "symlink", "dangling symlink"] {
            let home = crate::test_support::tempdir().unwrap();
            let bin = home.path().join(".local/bin");
            fs::create_dir_all(&bin).unwrap();
            let destination = bin.join("syq");
            match entry {
                "absent" => {}
                "file" => fs::write(&destination, b"existing").unwrap(),
                "directory" => fs::create_dir(&destination).unwrap(),
                "symlink" => symlink(&bin, &destination).unwrap(),
                "dangling symlink" => symlink("missing", &destination).unwrap(),
                _ => unreachable!(),
            }
            // A missing executable makes any attempted launch visible on stderr.
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", INSTALL_COMMAND])
                .env("HOME", home.path())
                .env("program", home.path().join("missing-installer"))
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{entry}: {output:?}");
            assert_eq!(
                output.stderr.is_empty(),
                entry != "absent",
                "{entry}: {output:?}"
            );
        }
    }

    #[test]
    fn maps_supported_uname_pairs() {
        assert_eq!(
            Target::from_uname("Linux", "x86_64").unwrap().asset,
            "syq-linux-x86_64"
        );
        assert_eq!(
            Target::from_uname("Linux", "arm64").unwrap().key,
            "linux-aarch64"
        );
        assert_eq!(
            Target::from_uname("Darwin", "arm64").unwrap().asset,
            "syq-macos-arm64"
        );
        assert!(Target::from_uname("FreeBSD", "x86_64").is_none());
    }

    #[test]
    fn launcher_uses_versioned_path_and_quotes_arguments() {
        let command = launcher(&["--server".into(), "argument with spaces".into()], None);
        assert!(command.contains(&format!(
            "$HOME/.local/lib/syq/{}/$target/syq",
            helper_identity()
        )));
        assert!(!command.contains(".cache"));
        assert!(command.contains("linux-x86_64"));
        assert!(command.contains("'argument with spaces'"));
        assert_eq!(command.matches("uname").count(), 1);
    }

    #[test]
    fn launcher_with_a_known_target_runs_no_uname() {
        let command = launcher(&["--server".into()], Some("linux-aarch64"));
        assert!(!command.contains("uname"));
        assert!(command.contains("target=linux-aarch64"));
    }

    #[test]
    fn handshake_platforms_map_to_store_targets() {
        for (platform, key) in [
            ("linux-x86_64", "linux-x86_64"),
            ("linux-aarch64", "linux-aarch64"),
            ("macos-x86_64", "macos-x86_64"),
            ("macos-aarch64", "macos-arm64"),
        ] {
            assert_eq!(Target::key_for_platform(platform), Some(key));
        }
        assert_eq!(Target::key_for_platform("nonsense"), None);
    }

    /// The launcher must select the same target on the host that runs it as
    /// the mapping from that host's own handshake platform.
    #[test]
    fn launcher_selects_the_local_target_with_one_uname() {
        let Some(expected) = Target::local() else {
            return;
        };
        let script = launcher(&["--version".into()], None);
        let script = script
            .replace("exec \"$program\" \"$@\"", "printf %s \"$target\"")
            .replace("[ -x \"$program\" ] || exit 125", "");
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected.key);
        assert_eq!(
            Target::key_for_platform(&crate::identity::platform()),
            Some(expected.key)
        );
    }

    #[test]
    fn release_download_is_pinned_and_verified() {
        let target = Target::from_uname("Linux", "x86_64").unwrap();
        let script = download_script(target);
        assert!(script.contains(&format!(
            "/v{}/syq-linux-x86_64.gz",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(script.contains(&format!(
            "/v{}/syq-release-manifest.json",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(script.contains(&format!(
            "/v{}/syq-linux-x86_64.zst",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(script.contains(&format!(
            "/v{}/syq-release-zstd.json",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(script.contains("syq-helper-zstd-manifest-begin"));
        assert!(script.contains("sha256sum"));
        assert!(script.contains("local integrity verification"));
        assert!(script.contains("syq-helper-manifest-begin"));
        assert!(script.contains("syq-helper-manifest-data:%s"));
        assert!(script.contains("syq-helper-sha256:"));
        assert!(script.contains("syq-helper-report-end"));
        assert!(script.contains("read -r decision"));
        assert!(!script.contains(".sha256"));
        assert!(script.contains(helper_identity()));
        assert!(script.contains("--build-identity"));
    }

    /// How the fake `curl` of `run_download` answers for a file it does not
    /// serve.
    #[derive(Clone, Copy)]
    enum Absent {
        /// With data that never ends.
        Endless,
        /// With a 404.
        Missing,
    }

    /// Run the download script on this host with a fake `curl` that serves
    /// `files` by name and answers as `absent` for any other, with `zstd` on
    /// `PATH` or not, and with `decision` as the client's answer. `PATH` holds
    /// only the tools the script needs before installing.
    fn run_download(
        files: &[(&str, &[u8])],
        absent: Absent,
        zstd: bool,
        decision: &str,
    ) -> std::process::Output {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let root = crate::test_support::tempdir().unwrap();
        let served = root.path().join("served");
        std::fs::create_dir(&served).unwrap();
        for (name, contents) in files {
            std::fs::write(served.join(name), contents).unwrap();
        }
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        for tool in [
            "cat",
            "chmod",
            "gzip",
            "head",
            "mkdir",
            "rm",
            "wc",
            "yes",
            "sha256sum",
            "shasum",
            "openssl",
        ] {
            if let Some(source) = ["/usr/bin", "/bin"]
                .iter()
                .map(|directory| std::path::Path::new(directory).join(tool))
                .find(|path| path.exists())
            {
                std::os::unix::fs::symlink(source, bin.join(tool)).unwrap();
            }
        }
        if zstd {
            // Unpacks a served archive as itself.
            crate::test_support::write_executable(
                &bin.join("zstd"),
                b"#!/bin/sh\nfor archive; do :; done\nexec cat \"$archive\"\n",
                0o700,
            );
        }
        crate::test_support::write_executable(
            &bin.join("curl"),
            format!(
                "#!/bin/sh\nfor url; do :; done\nfile='{}'/\"${{url##*/}}\"\n\
                 if [ -f \"$file\" ]; then exec cat \"$file\"; fi\n{}\n",
                served.display(),
                match absent {
                    Absent::Endless => "exec yes",
                    Absent::Missing => "exit 22",
                }
            ),
            0o700,
        );
        let target = Target::from_uname("Linux", "x86_64").unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", &download_script(target)])
            .env("HOME", root.path())
            .env("PATH", &bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(decision.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let directory = root
            .path()
            .join(".local/lib/syq")
            .join(helper_identity())
            .join(target.key);
        assert_eq!(
            std::fs::read_dir(directory).unwrap().count(),
            0,
            "the download left files behind"
        );
        output
    }

    /// Nobody reads why it fails then.
    #[test]
    fn an_upload_cut_off_with_its_connection_leaves_no_file() {
        use crate::process::CommandExt as _;
        use std::io::Write as _;
        use std::process::{Command, Stdio};
        let root = crate::test_support::tempdir().unwrap();
        let target = Target::from_uname("Linux", "x86_64").unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", &upload_script(target)])
            .env("HOME", root.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        drop((child.stdout.take(), child.stderr.take()));
        let mut input = child.stdin.take().unwrap();
        input.write_all(b"the first part of a helper").unwrap();
        drop(input);
        assert!(!child.wait().unwrap().success());
        let directory = root
            .path()
            .join(".local/lib/syq")
            .join(helper_identity())
            .join(target.key);
        assert_eq!(std::fs::read_dir(directory).unwrap().count(), 0);
    }

    #[test]
    fn a_remote_download_without_end_stops_at_its_limit() {
        // Neither file is served: the manifest download never ends.
        let output = run_download(&[], Absent::Endless, false, "");
        assert_eq!(
            output.status.code(),
            Some(REMOTE_DOWNLOAD_FALLBACK_EXIT),
            "{output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("larger than expected"),
            "{output:?}"
        );
        // The manifest arrives, and the archive never ends.
        let output = run_download(
            &[("syq-release-manifest.json", b"{}")],
            Absent::Endless,
            false,
            "",
        );
        assert_eq!(
            output.status.code(),
            Some(REMOTE_DOWNLOAD_FALLBACK_EXIT),
            "{output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("larger than expected"),
            "{output:?}"
        );
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        <sha2::Sha256 as sha2::Digest>::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn a_remote_download_with_zstd_fetches_and_reports_the_zstd_archive() {
        let archive = b"zstd archive bytes";
        // No gzip archive is served, so fetching it would fail the download.
        let output = run_download(
            &[
                ("syq-release-manifest.json", b"{\"signed\": true}"),
                ("syq-release-zstd.json", b"{\"zstd\": true}"),
                ("syq-linux-x86_64.zst", archive),
            ],
            Absent::Missing,
            true,
            "discard\n",
        );
        assert_eq!(
            output.status.code(),
            Some(REMOTE_DOWNLOAD_INTEGRITY_EXIT),
            "{output:?}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains(&format!(
                "syq-helper-manifest-data:{{\"signed\": true}}\nsyq-helper-manifest-end\n\
                 syq-helper-zstd-manifest-begin\nsyq-helper-manifest-data:{{\"zstd\": true}}\n\
                 syq-helper-manifest-end\nsyq-helper-sha256:{}\n",
                sha256_hex(archive)
            )),
            "{stdout}"
        );
    }

    #[test]
    fn a_remote_download_uses_gzip_without_zstd_or_a_zstd_listing() {
        let archive = b"gzip archive bytes";
        for (zstd, listing) in [(false, true), (true, false)] {
            let mut files: Vec<(&str, &[u8])> = vec![
                ("syq-release-manifest.json", b"{\"signed\": true}"),
                ("syq-linux-x86_64.gz", archive),
            ];
            if listing {
                files.push(("syq-release-zstd.json", b"{\"zstd\": true}"));
            }
            let output = run_download(&files, Absent::Missing, zstd, "discard\n");
            assert_eq!(
                output.status.code(),
                Some(REMOTE_DOWNLOAD_INTEGRITY_EXIT),
                "zstd={zstd}: {output:?}"
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(!stdout.contains("zstd"), "zstd={zstd}: {stdout}");
            assert!(
                stdout.contains(&format!("syq-helper-sha256:{}\n", sha256_hex(archive))),
                "zstd={zstd}: {stdout}"
            );
        }
    }

    /// An archive whose own digest the client authorized must still unpack
    /// to the signed helper, of its exact size and SHA-256, before anything
    /// runs it: a signed zstd listing could name an archive of another binary.
    #[test]
    fn an_authorized_archive_runs_only_if_it_unpacks_to_the_signed_helper() {
        let markers = crate::test_support::tempdir().unwrap();
        let marker = markers.path().join("executed");
        let helper = format!("#!/bin/sh\n: > '{}'\n", marker.display()).into_bytes();
        let mut same_size = helper.clone();
        *same_size.last_mut().unwrap() = b' ';
        let longer = [helper.as_slice(), b"\n"].concat();
        let cases: [(&[u8], &str); 3] = [
            (
                &same_size,
                "unpacked remote helper failed SHA-256 verification",
            ),
            (&longer, "unpacked remote helper is larger than the signed"),
            (&helper[..helper.len() - 1], "unpacked remote helper has"),
        ];
        for (unpacked, error) in cases {
            let output = run_download(
                &[
                    ("syq-release-manifest.json", b"{}"),
                    ("syq-release-zstd.json", b"{}"),
                    ("syq-linux-x86_64.zst", unpacked),
                ],
                Absent::Missing,
                true,
                &format!("install {} {}\n", helper.len(), sha256_hex(&helper)),
            );
            assert_eq!(
                output.status.code(),
                Some(REMOTE_DOWNLOAD_INTEGRITY_EXIT),
                "{output:?}"
            );
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(error),
                "{output:?}"
            );
            assert!(!marker.exists(), "{error}: the mismatched helper ran");
        }
        // The signed helper itself gets as far as running (and then reports
        // no version), from either archive.
        for (name, zstd) in [
            ("syq-linux-x86_64.zst", true),
            ("syq-linux-x86_64.gz", false),
        ] {
            let archive = if zstd {
                helper.clone()
            } else {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                std::io::Write::write_all(&mut encoder, &helper).unwrap();
                encoder.finish().unwrap()
            };
            let output = run_download(
                &[
                    ("syq-release-manifest.json", b"{}"),
                    ("syq-release-zstd.json", b"{}"),
                    (name, &archive),
                ],
                Absent::Missing,
                zstd,
                &format!("install {} {}\n", helper.len(), sha256_hex(&helper)),
            );
            assert_eq!(
                output.status.code(),
                Some(INSTALL_FAILED_EXIT),
                "{output:?}"
            );
            assert!(marker.exists(), "{name}: {output:?}");
            std::fs::remove_file(&marker).unwrap();
        }
    }

    #[test]
    fn an_invalid_install_decision_installs_nothing() {
        for decision in [
            "install\n",
            "install 012 x\n",
            &format!("install 1 {}\n", "A".repeat(64)),
        ] {
            let output = run_download(
                &[
                    ("syq-release-manifest.json", b"{}"),
                    ("syq-linux-x86_64.gz", b"archive"),
                ],
                Absent::Missing,
                false,
                decision,
            );
            assert_eq!(
                output.status.code(),
                Some(REMOTE_DOWNLOAD_FALLBACK_EXIT),
                "{decision}: {output:?}"
            );
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("local client sent no valid helper"),
                "{decision}: {output:?}"
            );
        }
    }

    #[test]
    fn a_complete_remote_download_is_reported_for_verification() {
        let archive = b"archive bytes";
        let output = run_download(
            &[
                ("syq-release-manifest.json", b"{\"signed\": true}"),
                ("syq-linux-x86_64.gz", archive),
            ],
            Absent::Endless,
            false,
            "discard\n",
        );
        assert_eq!(
            output.status.code(),
            Some(REMOTE_DOWNLOAD_INTEGRITY_EXIT),
            "{output:?}"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("syq-helper-manifest-data:{\"signed\": true}"));
        let digest: String = <sha2::Sha256 as sha2::Digest>::digest(archive)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(
            stdout.contains(&format!("syq-helper-sha256:{digest}")),
            "{stdout}"
        );
    }

    #[test]
    fn probe_reports_the_complete_remote_download_toolchain() {
        let command = probe_command();
        assert!(command.contains("curl"));
        assert!(command.contains("wget"));
        assert!(command.contains("sha256sum"));
        assert!(command.contains("shasum"));
        assert!(command.contains("openssl"));
        assert!(command.contains("gzip"));
        assert!(command.contains("syq-helper-tools:"));
    }

    #[test]
    fn upload_identity_failure_reports_remote_platform() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let root = crate::test_support::tempdir().unwrap();
        let bin = root.path().join("bin");
        crate::test_support::write_executable(
            &bin.join("uname"),
            b"#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo riscv64;; esac\n",
            0o700,
        );
        let mut child = Command::new("sh")
            .args([
                "-c",
                &upload_script(Target {
                    key: "self",
                    asset: "",
                }),
            ])
            .env("HOME", root.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let binary = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'syq {}'; else exit 1; fi\n",
            crate::identity::version()
        );
        child
            .stdin
            .take()
            .unwrap()
            .write_all(binary.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.code(), Some(INSTALL_FAILED_EXIT));
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            error.contains("does not report a build identity on Linux riscv64"),
            "{error}"
        );
        let directory = root
            .path()
            .join(".local/lib/syq")
            .join(helper_identity())
            .join("self");
        assert_eq!(std::fs::read_dir(directory).unwrap().count(), 0);
    }

    /// An empty upload is refused as empty, and nothing is installed.
    #[test]
    fn an_empty_upload_is_refused() {
        use std::process::{Command, Stdio};

        let root = crate::test_support::tempdir().unwrap();
        let result = Command::new("sh")
            .args([
                "-c",
                &upload_script(Target {
                    key: "self",
                    asset: "",
                }),
            ])
            .env("HOME", root.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert_eq!(result.status.code(), Some(INSTALL_FAILED_EXIT));
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            error.contains("syq: the uploaded remote helper is empty"),
            "{error}"
        );
        let directory = root
            .path()
            .join(".local/lib/syq")
            .join(helper_identity())
            .join("self");
        assert_eq!(std::fs::read_dir(directory).unwrap().count(), 0);
    }

    #[test]
    fn upload_needs_no_download_verification_or_decompression_tools() {
        let target = Target::from_uname("Linux", "x86_64").unwrap();
        let script = upload_script(target);
        assert!(script.contains("cat > \"$tmp\""));
        assert!(script.contains("--build-identity"));
        assert!(!script.contains("curl"));
        assert!(!script.contains("wget"));
        assert!(!script.contains("sha256"));
        assert!(!script.contains("gzip"));
    }
}
