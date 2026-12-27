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
      # The architecture gate requires these Linux targets to match the
      # package matrix. The development shell needs only the toolchain pin.
      toolchainSpec = (builtins.fromTOML (builtins.readFile ./rust-toolchain.toml)).toolchain;
      supportedSystems = map (target: "${nixpkgs.lib.removeSuffix "-unknown-linux-gnu" target}-linux") (
        builtins.filter (nixpkgs.lib.hasSuffix "-unknown-linux-gnu") toolchainSpec.targets
      );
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

      # The tools the tasks of .mise.toml call, beside the Rust toolchain and
      # mise itself. Stated once: `packages.ci` and the devshell both hold
      # them, so a CI job and a developer run a task with the same tools.
      ciTools =
        pkgs: with pkgs; [
          # The C compiler and linker cargo's build scripts and rustc call,
          # and objdump for the packaged executables' glibc floor.
          stdenv.cc
          binutils
          # Independent digest vectors for stored journal and audit records.
          b3sum

          # Build tools
          pkg-config
          patchelf
          # cargo:build:packaged builds the packaged executables with
          # cargo-zigbuild. zig links them against the symbol versions of
          # the glibc release .mise.toml names in glibc_floor.
          cargo-zigbuild
          zig
          cargo-deb
          (callPackage ./nix/cargo-generate-rpm.nix { })

          # The Arch packages: makepkg and repo-add, with what they call.
          # makepkg prints every message through gettext. A distribution's
          # gettext aborts under this flake's LD_LIBRARY_PATH and the
          # messages come out empty.
          pacman
          gettext
          fakeroot
          libarchive
          zstd

          # The package repositories: dpkg-deb and apt-ftparchive for APT,
          # createrepo_c for DNF.
          dpkg
          apt
          createrepo_c

          # Documentation
          mdbook
          lychee

          # semantic-release and commitlint run on node.
          nodejs

          # Linting & formatting
          taplo
          shellcheck
          shfmt
          actionlint
          markdownlint-cli2

          # cargo-deny checks advisories, licenses, sources and bans against
          # deny.toml. It fetches the advisory database with git, so git is
          # this toolchain's own, linked for this flake's libraries.
          cargo-deny
          git

          # tests/protocol_validation.sh and cargo:check:each parse JSON.
          jq
        ];

      # The libraries the workspace links, loads with dlopen(3), or reads
      # the .pc files of.
      buildLibraries =
        pkgs: with pkgs; [
          # rusqlite's bundled SQLCipher links libcrypto.
          openssl

          # The platform crate and the window manager's overlay are Wayland
          # clients.
          wayland
          wayland-protocols
          libxkbcommon

          # System libs
          fontconfig
          pcsclite
          libseccomp
        ];

      # What a build and its test binaries read beside PATH, as environment
      # variables. Stated once: the devshell exports them, and the `ci`
      # package's mise carries them to every task it runs. `searchPaths`
      # are colon-separated lists a caller's own value follows. `settings`
      # hold one value, which a caller's own value replaces.
      buildEnvironment =
        pkgs:
        let
          inherit (pkgs) lib;
          libraries = buildLibraries pkgs;
        in
        {
          searchPaths = {
            # pkg-config finds the libraries' .pc files here.
            PKG_CONFIG_PATH = lib.makeSearchPathOutput "dev" "lib/pkgconfig" libraries;
            # A build script's C compiler finds their headers here.
            C_INCLUDE_PATH = lib.makeSearchPathOutput "dev" "include" libraries;
            # rust-lld does not consume NIX_LDFLAGS: the linker finds the
            # libraries' .so and .a files here.
            LIBRARY_PATH = lib.makeLibraryPath libraries;
            # A test binary's RUNPATH names cargo's build directory, not the
            # store: the dynamic loader finds the libraries here.
            LD_LIBRARY_PATH = lib.makeLibraryPath libraries;
          };
          settings = {
            # makepkg reads this file. Its default, /etc/makepkg.conf,
            # exists on Arch alone.
            MAKEPKG_CONF = "${pkgs.pacman}/etc/makepkg.conf";
            # libsqlite3-sys's build script reads these two for the bundled
            # SQLCipher and gives rustc the library directory as a link
            # search path. zig's linker reads no LIBRARY_PATH and finds
            # libcrypto through that search path.
            OPENSSL_LIB_DIR = "${lib.getLib pkgs.openssl}/lib";
            OPENSSL_INCLUDE_DIR = "${lib.getDev pkgs.openssl}/include";
          };
        };

      # The CI toolchain: the Rust toolchain rust-toolchain.toml pins, the
      # tools, and mise wrapped with the tools on its PATH and the build
      # environment exported. mise runs the tasks of .mise.toml and
      # installs nothing, so a task run by this mise has the whole
      # toolchain whatever the caller's shell holds. A CI job installs this
      # package into a profile and runs `mise run <task>`.
      ciToolchain =
        pkgs:
        let
          inherit (pkgs) lib;
          common = pkgs.callPackage ./nix/common.nix { };
          tools = [ common.toolchain ] ++ ciTools pkgs;
          # stdenv.initialPath is coreutils, findutils, grep, sed, awk, tar,
          # gzip and bash, the ones the devshell has on PATH. A task runs
          # these and not the distribution's: LD_LIBRARY_PATH names
          # libraries built for this flake's glibc, and a distribution's
          # program that loads one of them aborts. They are on the PATH of
          # a task alone. The package's own bin directory leaves them out,
          # so a workflow step outside mise runs the runner's shell: this
          # bash is built without the completion builtins, compgen among
          # them.
          taskPath = tools ++ pkgs.stdenv.initialPath;
          inherit (buildEnvironment pkgs) searchPaths settings;
          environment = lib.concatStringsSep " " (
            lib.mapAttrsToList (name: value: "--prefix ${name} : ${lib.escapeShellArg value}") searchPaths
            ++ lib.mapAttrsToList (name: value: "--set-default ${name} ${lib.escapeShellArg value}") settings
          );
          mise = pkgs.symlinkJoin {
            name = "mise-with-build-environment";
            paths = [ pkgs.mise ];
            nativeBuildInputs = [ pkgs.makeWrapper ];
            postBuild = ''
              wrapProgram $out/bin/mise \
                --prefix PATH : ${lib.makeBinPath taskPath} \
                ${environment}
            '';
          };
        in
        pkgs.symlinkJoin {
          name = "open-sesame-ci";
          paths = [ mise ] ++ tools;
        };
    in
    {
      packages = forAllSystems (system: {
        open-sesame = (pkgsFor system).callPackage ./nix/package.nix { };
        open-sesame-desktop = (pkgsFor system).callPackage ./nix/package-desktop.nix {
          open-sesame = self.packages.${system}.open-sesame;
        };
        default = self.packages.${system}.open-sesame-desktop;
        ci = ciToolchain (pkgsFor system);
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
        # The lifecycle validation in virtual machines
        # (mise run test:lifecycle:vm).
        lifecycle = (pkgsFor system).callPackage ./nix/lifecycle-test.nix {
          headlessPkg = self.packages.${system}.open-sesame;
          desktopPkg = self.packages.${system}.open-sesame-desktop;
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
                # git-lfs: the content filter `sesame workspace` runs to
                # read and check out repositories that store files with it.
                home.packages = [
                  cfg.package
                  pkgs.git-lfs
                ];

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

                # The daemons' runtime, configuration and cache directories,
                # owner-only, as the daemons keep them, present before the
                # first daemon starts; fontconfig's cache so the window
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

      # Open Sesame on NixOS: the package and its units (systemd.packages, as
      # nixpkgs' tailscale module), the system policy, the storage helper,
      # and the user daemons.
      #
      # storageHelper is a system service, which a user's Home Manager cannot
      # install: its tmpfiles (systemd.tmpfiles.packages), its polkit actions
      # (share/polkit-1, linked into the system profile by the polkit
      # module), and its socket wanted by sockets.target, since NixOS reads
      # no package's own .wants links (nixos/lib/systemd-lib.nix). Without
      # it the socket is never bound, and each account keeps its own audit
      # checkpoints.
      #
      # policy is /etc/pds/policy.toml, the configuration layer no user file
      # overrides. It is read only as root's regular 0644 file in root's 0755
      # directory, so the entry states a mode: environment.etc copies a file
      # with a mode and links one without (nixos/modules/system/etc).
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
          tomlFormat = pkgs.formats.toml { };
          shipped = import ./nix/user-units.nix { inherit lib; } cfg.package;
          enabledFor = wantedBy: {
            text = "";
            inherit wantedBy;
          };
        in
        {
          options.services.open-sesame = {
            enable = lib.mkEnableOption ''
              Open Sesame: the package, its units, and the system policy
            '';

            storageHelper.enable = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = ''
                Run the storage helper: the privileged service that holds each
                account's audit checkpoints and the managed workspace storage,
                socket-activated and authorizing each operation through polkit.
                Without it each account keeps its own audit checkpoints, which
                `sesame status --doctor audit` reports as a warning.
              '';
            };

            policy = lib.mkOption {
              type = tomlFormat.type;
              default = { };
              example = lib.literalExpression ''
                {
                  global.audit.custody = "require";
                  global.sandbox.require = [ "filesystem" "scopes" ];
                  global.sandbox.require_process = [ "untraceable" ];
                  global.memory.require_locked = "64M";
                }
              '';
              description = ''
                The system policy, `/etc/pds/policy.toml`: configuration no
                user file overrides. A floor set here is one no user file
                lowers. The floors are `global.audit.custody`,
                `global.memory.require_locked`, and in `global.sandbox`:
                `require`, `require_process`, `require_unit` and
                `require_helper`.

                A daemon with a floor unmet fails its start. Its journal and
                `sesame status --doctor` state the policy key, this file as
                its source, the fact measured on the host, and the change
                that meets the floor.

                `require_unit` and `require_helper` name protections the
                storage helper gives. Both require `storageHelper.enable`.
                `require_unit` is met for the protections each daemon's
                service states: `system` and `home` for every daemon,
                `session-bus` for every daemon but the launcher, `network`
                for the secrets daemon.
              '';
            };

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
              # git-lfs: the content filter `sesame workspace` runs to read
              # and check out repositories that store files with it.
              environment.systemPackages = [
                cfg.package
                pkgs.git-lfs
              ];
              systemd.packages = [ cfg.package ];
              environment.etc."pds/policy.toml" = lib.mkIf (cfg.policy != { }) {
                source = tomlFormat.generate "open-sesame-policy.toml" cfg.policy;
                mode = "0644";
              };
            })
            (lib.mkIf (cfg.enable && cfg.storageHelper.enable) {
              security.polkit.enable = true;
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
              # The daemons' directories, owner-only, present before the first
              # daemon starts.
              # The units name the configuration directory %E. tmpfiles.d has
              # no such specifier. %h/.config equals %E while XDG_CONFIG_HOME
              # is unset in the user manager.
              systemd.user.tmpfiles.rules = [
                "d %t/pds 0700 - - -"
                "d %h/.config/pds 0700 - - -"
                "d %C/open-sesame 0700 - - -"
              ];
              # A user unit's LimitMEMLOCK= is granted by the user's manager,
              # which is unprivileged: it gives a unit no more than its own
              # hard limit. systemd starts that manager under
              # DefaultLimitMEMLOCK, 8M. This is the LimitMEMLOCK= of the
              # package's user units and the default of [global.memory]
              # locked, so each daemon holds the limit it asks for. A policy
              # whose global.memory.locked or require_locked is greater
              # needs this raised to match. The VM test compares every
              # service's limit with its unit.
              systemd.services."user@".serviceConfig.LimitMEMLOCK = "64M";
            })
          ];
        };

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          common = pkgs.callPackage ./nix/common.nix { };
          inherit (buildEnvironment pkgs) searchPaths settings;
        in
        {
          # The tools, libraries and build environment of `packages.ci`, as
          # a shell. It adds the Rust toolchain's editor components and the
          # tools only a developer runs.
          default = pkgs.mkShell (
            pkgs.lib.recursiveUpdate (pkgs.lib.recursiveUpdate searchPaths settings) {
              nativeBuildInputs = [
                # The Rust toolchain rust-toolchain.toml pins, with rust-src
                # and rust-analyzer.
                common.devToolchain
              ]
              ++ ciTools pkgs
              ++ (with pkgs; [
                # mise runs the tasks of .mise.toml and installs nothing.
                # Every tool a task calls is in this list.
                mise

                # The arm64 build of a local `mise run build:arm64`.
                cargo-cross

                # Line counts, and the git hooks of `mise run hooks:install`.
                tokei
                lefthook
              ]);

              buildInputs = buildLibraries pkgs;

              shellHook = ''
                echo "open-sesame v2 devShell ready"
                echo "  cargo check --workspace"
              '';
            }
          );
        }
      );
    };
}
