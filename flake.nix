{
  description = "Reproducible syq release binaries and Python distributions";

  inputs = {
    crane.url = "github:ipetkov/crane/v0.24.0";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay, crane }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
          lib = pkgs.lib;
          toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          # LLVM's indexed profile format must match the pinned compiler.
          rust = (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain.channel;
          target = pkgs.stdenv.hostPlatform.rust.rustcTarget;
          llvm = "${pkgs.rust-bin.stable.${rust}.llvm-tools-preview}/lib/rustlib/${target}/bin";
          useProfile = cache: lib.optionalAttrs (system == "x86_64-linux") {
            SYQ_LIBRARY_PROFILE = "${cache}/libraries.profdata";
          };
          craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
          manifest = builtins.fromTOML (builtins.readFile ./Cargo.toml);
          syqVersion =
            if builtins.isString manifest.package.version
            then manifest.package.version
            else manifest.workspace.package.version;
          workspacePackages = [ "syq" "syq-expr" "syq-proto" "syq-rooted" "syq-tune" ];
          neutralizeWorkspaceDep = _name: spec:
            if builtins.isAttrs spec && spec ? path && spec ? version
            then spec // { version = "0.0.0"; }
            else spec;
          # Nix removes these SDK stubs in favor of its own libiconv dylib.
          # Standalone executables must instead reference macOS's system copy.
          systemLibiconv = pkgs.runCommand "syq-system-libiconv" { } ''
            mkdir -p "$out/lib"
            cp -d ${pkgs.apple-sdk.src}/usr/lib/libiconv*.tbd "$out/lib/"
          '';
          # Keep Cargo's flags stable across Nix sandbox directories. Apply
          # path normalization inside wrappers so cached dependencies stay fresh.
          # Cargo passes --target only for the target, excluding host tools.
          # The placeholder workspace crates must use the final build's flags.
          # The trainer never selects XXH3. Its zero counts make LLVM
          # optimize zenhash's SIMD loops for size even on large inputs.
          rustcWrapper = pkgs.writeShellScript "syq-release-rustc"
            ((lib.optionalString (system == "x86_64-linux") ''
              case "$CARGO_PKG_NAME" in
                ""|syq|syq-*|zenhash) ;;
                *)
                  for arg do
                    if [ "$arg" = --target ] && [ -n "''${SYQ_LIBRARY_PROFILE-}" ]; then
                      set -- "$@" -Cprofile-use="$SYQ_LIBRARY_PROFILE"
                      break
                    fi
                  done ;;
              esac
            '') + ''
            exec "$@" --remap-path-prefix="$NIX_BUILD_TOP"=/build \
              ${lib.optionalString pkgs.stdenv.isDarwin ''-C link-arg=-Wl,-oso_prefix,"$NIX_BUILD_TOP/"''}
          '');
          cWrapper = compiler: pkgs.writeShellScript "syq-release-${compiler}" ''
            exec ${pkgs.stdenv.cc}/bin/${compiler} \
              -ffile-prefix-map="$NIX_BUILD_TOP"=/build "$@"
          '';
          releaseArgs = {
            pname = "syq";
            version = syqVersion;
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./build.rs ./src ./crates ];
            };
            # Intel macOS keeps the ordinary release profile: its runners are the
            # slowest, and whole-program optimization would lengthen every release.
            CARGO_PROFILE = if system == "x86_64-darwin" then "release" else "dist";
            cargoExtraArgs = "--locked --bin syq";
            # The ordinary test suites run separately; this derivation produces
            # the distributable executable and checks its release identity.
            doCheck = false;
            env = {
              # Keep in sync with .cargo/config.toml: seed aws-lc from the
              # operating system, not from about 30 ms of CPU-jitter sampling.
              AWS_LC_SYS_NO_JITTER_ENTROPY = "1";
              # Tuning history uses ordinary SQLite tables and indexes.
              LIBSQLITE3_FLAGS = lib.concatStringsSep " " [
                "-USQLITE_ENABLE_FTS3" "-USQLITE_ENABLE_FTS3_PARENTHESIS" "-USQLITE_ENABLE_FTS5"
                "-USQLITE_ENABLE_RTREE" "-USQLITE_ENABLE_LOAD_EXTENSION"
                "-DSQLITE_OMIT_LOAD_EXTENSION" "-DSQLITE_OMIT_DEPRECATED"
              ];
              CARGO_BUILD_TARGET = target;
              RUSTC_WRAPPER = rustcWrapper;
              CC = cWrapper "cc";
              CXX = cWrapper "c++";
              RUSTFLAGS = if pkgs.stdenv.isLinux
                # The pinned Linux linker and static glibc support RELR in static PIEs.
                then "-C target-feature=+crt-static -C link-arg=-Wl,-z,pack-relative-relocs -L native=${pkgs.glibc.static}/lib"
                else "-L native=${systemLibiconv}/lib";
            } // lib.optionalAttrs pkgs.stdenv.isLinux {
              # Static glibc (+crt-static) with LLVM fat LTO lets libstd's
              # extern_weak declarations (statx, copy_file_range, ...) override
              # strong libc calls from library crates that sort after std
              # (libsyq, syq-rooted), leaving null GOT slots that SIGSEGV at
              # runtime. ThinLTO keeps each crate's strong undefined reference
              # intact while Apple Silicon macOS retains fat LTO from Cargo.toml.
              CARGO_PROFILE_DIST_LTO = "thin";
            };
            # Keep the deployment targets of the published v0.6.0 binaries.
            # Build tools may require a newer macOS than the produced executable.
            preBuild = lib.optionalString pkgs.stdenv.isDarwin ''
              export MACOSX_DEPLOYMENT_TARGET=${if system == "x86_64-darwin" then "10.12" else "11.0"}
            '';
          };
          # A syq version bump does not change third-party dependencies. Keep
          # the placeholder workspace crates and their lock entries version-neutral as well.
          depsLib = craneLib.overrideScope (_final: prev: {
            cleanCargoToml = args:
              let
                cleaned = prev.cleanCargoToml args;
                withPackage =
                  if cleaned ? package && cleaned.package ? version && builtins.isString cleaned.package.version
                  then cleaned // { package = cleaned.package // { version = "0.0.0"; }; }
                  else cleaned;
                withWorkspacePkg =
                  if withPackage ? workspace && withPackage.workspace ? package && withPackage.workspace.package ? version
                  then withPackage // {
                    workspace = withPackage.workspace // {
                      package = withPackage.workspace.package // { version = "0.0.0"; };
                    };
                  }
                  else withPackage;
              in
                if withWorkspacePkg ? workspace && withWorkspacePkg.workspace ? dependencies
                then withWorkspacePkg // {
                  workspace = withWorkspacePkg.workspace // {
                    dependencies = builtins.mapAttrs neutralizeWorkspaceDep withWorkspacePkg.workspace.dependencies;
                  };
                }
                else withWorkspacePkg;
          });
          release-deps = depsLib.buildDepsOnly (releaseArgs // {
            env = releaseArgs.env // useProfile (builtins.placeholder "out");
            version = "0.0.0";
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [ ./Cargo.toml ./build.rs ./src ./crates ];
            };
            cargoLock = builtins.toFile "Cargo.lock" (builtins.replaceStrings
              (map (pkg: "name = \"${pkg}\"\nversion = \"${syqVersion}\"") workspacePackages)
              (map (pkg: "name = \"${pkg}\"\nversion = \"0.0.0\"") workspacePackages)
              (builtins.readFile ./Cargo.lock));
            cargoVendorDir = craneLib.vendorCargoDeps { src = releaseArgs.src; };
            # Only release dependencies are needed, not cargo-check metadata.
            buildPhaseCargoCommand = "cargoWithProfile build --locked --bin syq";
          } // lib.optionalAttrs (system == "x86_64-linux") {
            # Cargo records the absolute profile path in each library's
            # dep-info. Cache it alongside the libraries at that same path,
            # so a warm build never needs LLVM tools or a dependency rebuild.
            preBuild = ''
              mkdir -p "$out"
              ${pkgs.zstd}/bin/zstd -q -dc ${./nix/linux-x86_64.txt.zst} > "$TMPDIR/counts"
              ${llvm}/llvm-profdata merge --num-threads=1 "$TMPDIR/counts" -o "$SYQ_LIBRARY_PROFILE"
            '';
            # Compare the 100 functions with the busiest blocks with the
            # compiled symbols. LLVM prefixes local names with their codegen
            # unit. Inlining can hide symbols, so this is only an estimate.
            postBuild = ''
              if ${llvm}/llvm-profdata show --topn=100 "$SYQ_LIBRARY_PROFILE" \
                | sed -n 's/^  \(.*\), max count = [0-9]*$/\1/p' \
                | LC_ALL=C sort -u > "$TMPDIR/hot" &&
                matched=$(${llvm}/llvm-nm --quiet --defined-only -j -A \
                  "''${CARGO_TARGET_DIR:-target}/$CARGO_BUILD_TARGET/$CARGO_PROFILE/deps/"*.rlib \
                  | sed -nE 's#^.*[.]rlib:[^.]*[.]([^:]*)[.]rcgu[.]o: (.*)$#\2\n\1;\2#p' \
                  | LC_ALL=C sort -u | LC_ALL=C comm -12 "$TMPDIR/hot" - | wc -l)
              then
                echo "Release libraries contain $matched of the 100 hottest profile names."
                if [ "$matched" -lt 75 ]; then
                  echo "warning: review the profile with scripts/train-release-profile.py" >&2
                fi
              else
                echo "warning: could not check release profile coverage" >&2
              fi
            '';
            # Only built on request by scripts/train-release-profile.py.
            passthru.trainer = craneLib.buildPackage (releaseArgs // {
              cargoArtifacts = null;
              env = releaseArgs.env // {
                RUSTFLAGS = releaseArgs.env.RUSTFLAGS + " -Cprofile-generate=.";
              };
              postInstall = ''
                mv "$out/bin/syq" "$out/bin/syq-instrumented"
                ln -s ${llvm}/llvm-profdata ${pkgs.zstd}/bin/zstd "$out/bin/"
                ln -s ${pkgs.caddy}/bin/caddy ${pkgs.openssl.bin}/bin/openssl "$out/bin/"
              '';
            });
          });
          # A workspace version bump during release preparation restores
          # the tagged identity. Until then these optimized binaries need
          # helpers from the same source, just like local Cargo builds.
          sourceOnly = "v${syqVersion}" == lib.strings.trim (builtins.readFile ./src/incompatible-release.txt);
          revision =
            if self ? rev then builtins.substring 0 12 self.rev
            else "source." + builtins.substring 0 12 (builtins.hashString "sha256" (toString releaseArgs.src));
          binaryVersion = syqVersion + lib.optionalString sourceOnly "+dev.${revision}";
          release = craneLib.buildPackage (releaseArgs // {
            cargoArtifacts = release-deps;
            allowSubstitutes = false;
            env = releaseArgs.env // useProfile release-deps // {
              SYQ_RELEASE_PUBLIC_KEY = lib.strings.trim (builtins.readFile ./src/release-public-key.txt);
            } // (if sourceOnly then {
              SYQ_NIX_REVISION = revision;
            } else {
              SYQ_RELEASE_BUILD = "1";
            });
            # Nix strips the standalone binary with its pinned tools.
            # Compress only after final stripping and Darwin signing fixups.
            dontPatchELF = true;
            postFixup = ''
              test "$("$out/bin/syq" --version)" = "syq ${binaryVersion}"
              test "$("$out/bin/syq" --build-identity)" = "v${binaryVersion}"
              (
                unset XDG_RUNTIME_DIR
                smoke="$(mktemp -d)"
                trap 'rm -rf "$smoke"' EXIT
                smoke="$(CDPATH="" cd -- "$smoke" && pwd -P)"
                mkdir -p "$smoke/home" "$smoke/cache" "$smoke/config" "$smoke/src" "$smoke/dst"
                printf 'syq-dist-smoke\n' > "$smoke/src/tiny.txt"
                # Keep large.bin between the 64 KiB local small-file threshold
                # and the 1 MiB reflink threshold so the smoke copy exercises
                # statx and (on filesystems without whole-file reflink cloning)
                # copy_file_range on Linux.
                awk 'BEGIN { s = "0123456789abcdef"; for (i = 0; i < 4; i++) s = s s; for (i = 0; i < 1024; i++) print s }' > "$smoke/src/large.bin"
                HOME="$smoke/home" \
                  XDG_CACHE_HOME="$smoke/cache" \
                  XDG_CONFIG_HOME="$smoke/config" \
                  "$out/bin/syq" cp --no-tcp --srcs-in "$smoke/src" --into "$smoke/dst"
                cmp "$smoke/src/tiny.txt" "$smoke/dst/tiny.txt"
                cmp "$smoke/src/large.bin" "$smoke/dst/large.bin"
              )
              ${pkgs.gzip}/bin/gzip -9 -n -c "$out/bin/syq" > "$out/bin/syq.gz"
              # Single-threaded, so the archive does not depend on the zstd
              # command's default threading or ZSTD_NBTHREADS.
              ${pkgs.zstd}/bin/zstd -19 --single-thread -q -c "$out/bin/syq" > "$out/bin/syq.zst"
              ${pkgs.zstd}/bin/zstd -d -q -c "$out/bin/syq.zst" | cmp - "$out/bin/syq"
            '';
          });
        in {
          inherit release release-deps;
          default = release;
          python-dist = import ./nix/python-dist.nix {
            inherit pkgs;
            root = ./.;
            epoch = self.lastModified;
          };
        });
    };
}
