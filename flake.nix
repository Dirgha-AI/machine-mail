{
  description = "Machine Mail (postboxd / Dirgha Inbox) - stdlib-only agent mail console";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f:
        nixpkgs.lib.genAttrs systems (system: f (import nixpkgs { inherit system; }));
      version = "0.1.1";
    in
    {
      # nix run github:Dirgha-AI/machine-mail
      #   -> starts `inbox serve` on 127.0.0.1:8090 with an in-memory demo store.
      #   Pass a database to persist state:
      #     nix run github:Dirgha-AI/machine-mail -- --db ./inbox.db
      #   (the wrapper passes extra arguments through to `inbox serve`).
      # nix build github:Dirgha-AI/machine-mail  -> result/bin/machine-mail, inbox, postbox
      packages = forAllSystems (pkgs:
        let
          python = pkgs.python312;
          machine-mail = python.pkgs.buildPythonApplication {
            pname = "postboxd";
            inherit version;
            format = "pyproject";

            # Only what the wheel needs: the two packages, pyproject, README, licences.
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [
                ./pyproject.toml
                ./README.md
                ./LICENSE-MIT
                ./LICENSE-APACHE
                ./inbox
                ./postboxd
              ];
            };

            nativeBuildInputs = [ python.pkgs.setuptools ];

            # Zero runtime dependencies: the core imports only the standard library.
            dependencies = [ ];

            # The full suite (tests/, scripts/) runs in CI and `nix develop`, not here.
            doCheck = false;
            pythonImportsCheck = [ "inbox" "postboxd" ];

            meta = with pkgs.lib; {
              description = "Machine Mail (MIMP) + Inbox - stdlib-only agent mail console";
              homepage = "https://github.com/Dirgha-AI/machine-mail";
              license = licenses.mit; # MIT OR Apache-2.0; see LICENSE-MIT / LICENSE-APACHE
              mainProgram = "machine-mail";
              platforms = platforms.unix;
            };
          };
          # `nix run` cannot pass a subcommand, so the default app wraps `inbox serve`.
          machine-mail-serve = pkgs.writeShellScriptBin "machine-mail-serve" ''
            exec ${machine-mail}/bin/machine-mail serve "$@"
          '';
        in
        {
          inherit machine-mail machine-mail-serve;
          default = machine-mail;
        });

      apps = forAllSystems (pkgs:
        let
          system = pkgs.stdenv.hostPlatform.system;
        in
        {
          default = {
            type = "app";
            program = "${self.packages.${system}.machine-mail-serve}/bin/machine-mail-serve";
          };
          machine-mail = {
            type = "app";
            program = "${self.packages.${system}.machine-mail}/bin/machine-mail";
          };
        });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.python3
            pkgs.python312Packages.pytest
          ];
          shellHook = ''
            echo "Machine Mail dev shell - $(python3 --version 2>&1)"
            echo "  run:   python3 -m inbox serve --port 8090 --db ./inbox.db --no-mailgw"
            echo "  tests: python3 -m unittest discover -s tests -p 'test_*.py'"
          '';
        };
      });
    };
}
