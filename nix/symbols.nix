# A release's executable with its symbols and line numbers, to read the call stack
# of a crash report. Its functions lie where those of the published one do. See
# "Read a call stack" in infra/syq-report/README.md.
{ flake }:
let
  source = builtins.getFlake flake;
  system = builtins.currentSystem;
  pkgs = source.inputs.nixpkgs.legacyPackages.${system};
in source.packages.${system}.release.overrideAttrs (old: {
  dontStrip = true;
  env = old.env // {
    # Cargo has to see the settings of the release, since they decide the order
    # of the functions. Only rustc learns that it must keep more.
    RUSTC_WRAPPER = pkgs.writeShellScript "syq-symbols-rustc" ''
      exec ${old.env.RUSTC_WRAPPER} "$@" -C strip=none -C debuginfo=line-tables-only
    '';
  };
})
