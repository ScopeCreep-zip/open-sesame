{
  description = "Open Sesame — Programmable Desktop System";

  nixConfig = {
    extra-substituters = [ "https://scopecreep-zip.cachix.org" ];
    extra-trusted-public-keys = [
      "scopecreep-zip.cachix.org-1:LPiVDsYXJvgljVfZPN43zBWB7ZCGFr2jZ/lBinnPGvU="
    ];
  };

  inputs = {
    # A NixOS release, and Home Manager's branch of the same release: Home
    # Manager's release check (home.enableNixpkgsReleaseCheck) compares the
    # two and warns on every evaluation where they differ.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    home-manager = {
      url = "github:nix-community/home-manager/release-26.11";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    konductor = {
      url = "github:braincraftio/konductor";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.home-manager.follows = "home-manager";
      # konductor takes open-sesame as an input; this flake is that input,
      # so the lock does not nest another open-sesame and konductor pair on
      # every update.
      inputs.open-sesame.follows = "";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
      konductor,
      ...
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      pkgsFor =
        system:
        import nixpkgs {
          inherit system;
          overlays = [
            konductor.inputs.rust-overlay.overlays.default
            konductor.overlays.default
          ];
        };
    in
    {
      packages = forAllSystems (system: {
        open-sesame = (pkgsFor system).callPackage ./nix/package.nix { };
        open-sesame-desktop = (pkgsFor system).callPackage ./nix/package-desktop.nix {
          open-sesame = self.packages.${system}.open-sesame;
        };
        default = self.packages.${system}.open-sesame-desktop;
      });

      # nix flake check (mise run test:nix; the Test workflow's nix job).
      checks = forAllSystems (system: {
        user-config = (pkgsFor system).callPackage ./nix/config-check.nix { };
        home-manager-module = (pkgsFor system).callPackage ./nix/home-manager-check.nix {
          homeManager = home-manager;
          module = self.homeModules.default;
          headlessPkg = self.packages.${system}.open-sesame;
          desktopPkg = self.packages.${system}.open-sesame-desktop;
        };
        nixos-module = (pkgsFor system).callPackage ./nix/nixos-module-check.nix {
          inherit nixpkgs system;
          module = self.nixosModules.default;
          headlessPkg = self.packages.${system}.open-sesame;
        };
        nixos-module-vm = (pkgsFor system).callPackage ./nix/nixos-module-test.nix {
          module = self.nixosModules.default;
          headlessPkg = self.packages.${system}.open-sesame;
        };
      });

      overlays.default = final: prev: {
        open-sesame = final.callPackage ./nix/package.nix { };
        open-sesame-desktop = final.callPackage ./nix/package-desktop.nix {
          open-sesame = final.open-sesame;
        };
      };

      # The Home Manager module, under the output name `nix flake check`
      # knows (src/nix/flake.cc: homeModule, homeModules); it warns
      # "unknown flake output" on any other.
      homeModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.programs.open-sesame;
          tomlFormat = pkgs.formats.toml { };
          iniFormat = pkgs.formats.ini { };
          systemPkgs = self.packages.${pkgs.stdenv.hostPlatform.system};
          headlessPkg = systemPkgs.open-sesame;
          desktopPkg = systemPkgs.open-sesame-desktop;
          isHeadless = cfg.headless;
          userConfig = import ./nix/config.nix { inherit lib; };

          # The units are the packages' own (contrib/systemd, ExecStart
          # patched to the store, named by each package's passthru), the
          # units the .deb, .rpm, and Arch packages ship and the lifecycle
          # validation runs: linked into ~/.config/systemd/user where Home
          # Manager links the units it generates, with the [Install] links
          # `systemctl enable` creates, so sd-switch starts and restarts them
          # on activation.
          unitsOf = import ./nix/user-units.nix { inherit lib; };
          headlessShipped = unitsOf headlessPkg;
          desktopShipped = unitsOf desktopPkg;
          unitSource = pkg: unit: { source = "${pkg}/lib/systemd/user/${unit}"; };
          unitFiles =
            pkg: units:
            lib.listToAttrs (map (unit: lib.nameValuePair "systemd/user/${unit}" (unitSource pkg unit)) units);
          wantedBy =
            target: pkg: units:
            lib.listToAttrs (
              map (unit: lib.nameValuePair "systemd/user/${target}.wants/${unit}" (unitSource pkg unit)) units
            );
          # RUST_LOG for every daemon, as a drop-in over the unit's own
          # Environment=RUST_LOG=info.
          logLevelDropIn = iniFormat.generate "open-sesame-log-level.conf" {
            Service.Environment = "RUST_LOG=${cfg.logLevel}";
          };
          logLevel =
            units:
            lib.listToAttrs (
              map (
                unit: lib.nameValuePair "systemd/user/${unit}.d/50-log-level.conf" { source = logLevelDropIn; }
              ) units
            );
          headlessUnits = lib.mergeAttrsList [
            (unitFiles headlessPkg headlessPkg.passthru.userUnits)
            (wantedBy "default.target" headlessPkg [ headlessShipped.target ])
            (wantedBy headlessShipped.target headlessPkg headlessShipped.services)
            (logLevel headlessShipped.services)
          ];
          desktopUnits = lib.mergeAttrsList [
            (unitFiles desktopPkg desktopPkg.passthru.userUnits)
            (wantedBy "graphical-session.target" desktopPkg [ desktopShipped.target ])
            (wantedBy desktopShipped.target desktopPkg desktopShipped.services)
            (logLevel desktopShipped.services)
          ];
        in
        {
          options.programs.open-sesame = {
            enable = lib.mkEnableOption "Open Sesame desktop suite for COSMIC/Wayland";

            headless = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Run in headless mode (no GUI daemons). Only starts profile,
                secrets, launcher, and snippets daemons. Suitable for servers,
                containers, and SSH-only environments like Konductor VMs.
              '';
            };

            package = lib.mkOption {
              type = lib.types.package;
              default = if isHeadless then headlessPkg else desktopPkg;
              defaultText = lib.literalExpression "if headless then open-sesame else open-sesame-desktop";
              description = "The open-sesame package to use.";
            };

            settings = lib.mkOption {
              type = tomlFormat.type;
              default = { };
              example = lib.literalExpression ''
                {
                  key_bindings.g = {
                    apps = [ "ghostty" "com.mitchellh.ghostty" ];
                    launch = "ghostty";
                    tags = [ "dev" "work:corp" ];
                  };
                }
              '';
              description = ''
                Window manager key bindings and WM settings for the default profile,
                deep-merged over `profiles.default.wm` (these win per key) into the
                user configuration layer. Unset keys keep the compiled defaults: each
                key binding field set here replaces only that field of the key's
                default.
              '';
            };

            profiles = lib.mkOption {
              type = lib.types.attrsOf tomlFormat.type;
              default = { };
              example = lib.literalExpression ''
                {
                  default = {
                    launch_profiles.dev = {
                      env = { RUST_LOG = "debug"; };
                      secrets = [ "github-token" ];
                    };
                  };
                  work = {
                    launch_profiles.corp = {
                      env = { CORP_ENV = "production"; };
                      secrets = [ "corp-api-key" ];
                    };
                  };
                }
              '';
              description = ''
                Additional profile configuration. Each key is a trust profile name.
                Values are deep-merged into `profiles.<name>` in the generated config.
                The "default" profile's `wm` table is deep-merged with `settings`
                above, `settings` winning per key; use this for `launch_profiles` and
                additional profiles/vaults.
              '';
            };

            logLevel = lib.mkOption {
              type = lib.types.enum [
                "error"
                "warn"
                "info"
                "debug"
                "trace"
              ];
              default = "info";
              description = "RUST_LOG level for all Open Sesame daemons.";
            };
          };

          config = lib.mkIf cfg.enable (
            lib.mkMerge [
              { xdg.configFile = headlessUnits; }
              (lib.mkIf (!isHeadless) { xdg.configFile = desktopUnits; })
              {
                home.packages = [ cfg.package ];

                # Stable SSH_AUTH_SOCK for systemd user services.
                # On Konductor VMs, /etc/profile.d/konductor-ssh-agent.sh creates
                # a symlink at ~/.ssh/agent.sock pointing to the forwarded agent
                # socket, then imports this variable into the systemd user manager.
                # This environment.d entry ensures newly started services always
                # get the stable path even without an explicit import-environment.
                systemd.user.sessionVariables.SSH_AUTH_SOCK = "\${HOME}/.ssh/agent.sock";

                xdg.configFile."pds/config.toml" = lib.mkIf (cfg.settings != { } || cfg.profiles != { }) {
                  source = tomlFormat.generate "open-sesame-config" (userConfig {
                    inherit (cfg) settings profiles;
                  });
                };

                # The units' ReadWritePaths (%t/pds, %E/pds, %C/open-sesame)
                # bind-mount into each service's namespace and must exist on the
                # real filesystem first: the daemons that do not declare the
                # matching *Directory= (secrets, snippets, wm, clipboard, input)
                # fail with 226/NAMESPACE until the profile daemon has created
                # them. Created owner-only, as the daemons keep them; fontconfig's
                # cache (optional in open-sesame-wm.service) so the window
                # manager caches fonts.
                systemd.user.tmpfiles.rules = [
                  "d %t/pds 0700 - - -"
                  "d ${config.xdg.configHome}/pds 0700 - - -"
                  "d ${config.xdg.cacheHome}/open-sesame 0700 - - -"
                ]
                ++ lib.optionals (!isHeadless) [
                  "d ${config.xdg.cacheHome}/fontconfig 0755 - - -"
                ];
              }
            ]
          );
        };

      # The storage helper on NixOS: a system service, which a user's Home
      # Manager cannot install. The package's units (systemd.packages, as
      # nixpkgs' tailscale module), its tmpfiles (systemd.tmpfiles.packages),
      # its polkit actions (share/polkit-1, linked into the system profile by
      # the polkit module); its socket wanted by sockets.target, since NixOS
      # reads no package's own .wants links (nixos/lib/systemd-lib.nix).
      #
      # userDaemons enables the package's user units for every user.
      # systemd.packages installs the units into /etc/systemd/user. Each
      # systemd.user.units entry has empty text and generates two files: the
      # .wants link that the unit's [Install] section names, and an empty
      # overrides.conf. A systemd.user.services entry would also write PATH,
      # LOCALE_ARCHIVE and TZDIR into that overrides.conf.
      nixosModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.services.open-sesame;
          shipped = import ./nix/user-units.nix { inherit lib; } cfg.package;
          enabledFor = wantedBy: {
            text = "";
            inherit wantedBy;
          };
        in
        {
          options.services.open-sesame = {
            enable = lib.mkEnableOption ''
              the Open Sesame storage helper: the privileged service that holds
              the audit history and the managed workspace storage, socket-activated
              and authorizing each operation through polkit
            '';

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.open-sesame;
              defaultText = lib.literalExpression "open-sesame";
              description = "The headless package, which ships the storage helper and the user units.";
            };

            userDaemons.enable = lib.mkEnableOption ''
              the headless daemons (profile, secrets, launcher, snippets) in every
              user's systemd instance: the package's own user units, enabled as
              their [Install] sections name, and the directories the units grant
              created for each user
            '';
          };

          config = lib.mkMerge [
            {
              assertions = [
                {
                  assertion = cfg.userDaemons.enable -> cfg.enable;
                  message = "services.open-sesame.userDaemons.enable requires services.open-sesame.enable, which installs the user units.";
                }
              ];
            }
            (lib.mkIf cfg.enable {
              environment.systemPackages = [ cfg.package ];
              security.polkit.enable = true;
              systemd.packages = [ cfg.package ];
              systemd.tmpfiles.packages = [ cfg.package ];
              systemd.sockets.${lib.removeSuffix ".socket" cfg.package.passthru.helperSocketUnit}.wantedBy = [
                "sockets.target"
              ];
            })
            (lib.mkIf (cfg.enable && cfg.userDaemons.enable) {
              systemd.user.units = {
                ${shipped.target} = enabledFor [ "default.target" ];
              }
              // lib.genAttrs shipped.services (_: enabledFor [ shipped.target ]);
              # The user units bind-mount these directories with ReadWritePaths.
              # A service whose directory is missing fails with 226/NAMESPACE.
              # The units name the configuration directory %E. tmpfiles.d has
              # no such specifier. %h/.config equals %E while XDG_CONFIG_HOME
              # is unset in the user manager.
              systemd.user.tmpfiles.rules = [
                "d %t/pds 0700 - - -"
                "d %h/.config/pds 0700 - - -"
                "d %C/open-sesame 0700 - - -"
              ];
            })
          ];
        };

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          common = pkgs.callPackage ./nix/common.nix { };
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = with pkgs; [
              # Rust toolchain: rust-toolchain.toml (nix/common.nix) plus
              # rust-src and rust-analyzer
              common.devToolchain

              # Build tools
              pkg-config
              patchelf
              cargo-deb
              (pkgs.callPackage ./nix/cargo-generate-rpm.nix { })

              # tests/protocol_validation.sh: the doctor's JSON report
              jq

              # Documentation
              mdbook
              lychee
              tokei

              # Node (semantic-release, commitlint)
              nodejs

              # Linting & formatting
              taplo
              shellcheck
              shfmt
              actionlint
              markdownlint-cli2
              lefthook

              # Supply chain: advisories, licenses, sources, bans (deny.toml).
              # cargo-deny fetches the advisory database with git; a host git
              # run under this shell's LD_LIBRARY_PATH loads the shell's glibc
              # and aborts.
              cargo-deny
              git

              # Task runner (.mise.toml: qa:*, ci:*, cargo:*)
              mise
            ];

            buildInputs = with pkgs; [
              # SQLCipher (rusqlite bundled-sqlcipher)
              openssl

              # Wayland (the platform crate, the window manager's overlay)
              wayland
              wayland-protocols
              libxkbcommon

              # System libs
              fontconfig
              pcsclite
              libseccomp
            ];

            # pkg-config needs to find .pc files from buildInputs
            PKG_CONFIG_PATH = pkgs.lib.makeSearchPath "lib/pkgconfig" (
              with pkgs;
              [
                openssl.dev
                wayland.dev
                wayland-protocols
                libxkbcommon.dev
                fontconfig.dev
                pcsclite.dev
                libseccomp.dev
              ]
            );

            # rust-lld does not consume NIX_LDFLAGS; LIBRARY_PATH ensures
            # the linker can find native .so/.a files from buildInputs.
            LIBRARY_PATH = pkgs.lib.makeLibraryPath (
              with pkgs;
              [
                libseccomp
                openssl
                pcsclite
                fontconfig
                wayland
                libxkbcommon
              ]
            );

            # Runtime library path for test binaries. Nix-built test executables
            # have RUNPATH pointing to cargo's build dir, not the nix store where
            # shared libs actually live. LD_LIBRARY_PATH fills the gap at runtime.
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (
              with pkgs;
              [
                libseccomp
                openssl
                pcsclite
                fontconfig
                wayland
                libxkbcommon
              ]
            );

            shellHook = ''
              echo "open-sesame v2 devShell ready"
              echo "  cargo check --workspace"
            '';
          };
        }
      );
    };
}
