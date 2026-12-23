# SPDX-License-Identifier: Apache-2.0

{ inputs, ... }:
{
  flake.openshellRev = inputs.openshell.rev;

  perSystem =
    { pkgs, rustToolchain, ... }:
    let
      inherit (pkgs) lib;
      inherit (inputs.openshell) rev;
      lock = builtins.fromJSON (builtins.readFile ../../flake.lock);
      pinned = lock.nodes.${lock.nodes.${lock.root}.inputs.openshell}.locked;
      repo = "git+https://github.com/${pinned.owner}/${pinned.repo}";
      openshellRepos = [
        "git+https://github.com/ai-openshell/openshell"
        "git+https://github.com/lightforgedev/OpenShell"
      ];
      lockfiles = lib.fileset.toList (lib.fileset.fileFilter (file: file.name == "Cargo.lock") ../..);

      hasWrongPin =
        pkg:
        let
          source = pkg.source or "";
          url = builtins.head (builtins.split "[?#]" source);
        in
        builtins.any (candidate: url == candidate || url == "${candidate}.git") openshellRepos
        && !(source == "${repo}#${rev}" || source == "${repo}.git#${rev}");

      staleLockfiles = builtins.filter (
        path: builtins.any hasWrongPin (builtins.fromTOML (builtins.readFile path)).package
      ) lockfiles;
    in
    {
      packages.bump-openshell = pkgs.writeShellApplication {
        name = "bump-openshell";
        runtimeInputs = [
          rustToolchain
          pkgs.git
        ];
        runtimeEnv = {
          OPENSHELL_REV = rev;
          LOCKFILES = map (lib.path.removePrefix ../..) lockfiles;
        };
        text = builtins.readFile ./bump-core.sh;
      };

      checks.openshell-pins =
        pkgs.runCommand "openshell-pins"
          {
            stale = lib.concatMapStringsSep "\n" (lib.path.removePrefix ../..) staleLockfiles;
          }
          ''
            if [[ -n "$stale" ]]; then
              echo "Expected OpenShell ${rev} in the following lockfiles" >&2
              echo "$stale" >&2
              exit 1
            fi
            touch "$out"
          '';
    };
}
