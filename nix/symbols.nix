# A release's executable with its symbols, to name the call stack of a crash
# report. Without them it is byte for byte the published one. See "Name a call
# stack" in infra/syq-report/README.md.
{ flake }:
let
  source = builtins.getFlake flake;
  system = builtins.currentSystem;
  pkgs = source.inputs.nixpkgs.legacyPackages.${system};
in source.packages.${system}.release.overrideAttrs (old: {
  dontStrip = true;
  env = old.env // {
    # Cargo has to see the settings of the release, since they decide the order
    # of the functions. Only rustc learns that it must keep their names.
    RUSTC_WRAPPER = pkgs.writeShellScript "syq-symbols-rustc" ''
      exec ${old.env.RUSTC_WRAPPER} "$@" -C strip=none
    '';
  };
})
