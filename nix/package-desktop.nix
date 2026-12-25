{
  lib,
  stdenv,
  buildPackages,
  callPackage,
  pkg-config,
  installShellFiles,
  perl,
  openssl,
  fontconfig,
  wayland,
  wayland-protocols,
  libxkbcommon,
  libseccomp,
  makeFontsConf,
  dejavu_fonts,
  open-sesame,
}:

let
  common = callPackage ./common.nix { };

  # The desktop daemons, and the command line built with its desktop
  # commands.
  selection = common.matrix.desktop;

  expectedBinaries = [
    "sesame"
    "sesame-daemon-wm"
    "sesame-daemon-clipboard"
    "sesame-daemon-input"
  ];

  # The desktop user units (contrib/systemd), each daemon's and their target.
  userUnits = [
    "open-sesame-desktop.target"
    "open-sesame-wm.service"
    "open-sesame-clipboard.service"
    "open-sesame-input.service"
  ];

  # The user preset enables these units.
  userPreset = "90-open-sesame-desktop.preset";

  # The repository tool renders the man pages and completions of this build
  # of the command line (with its desktop commands), under the host's
  # emulator in a cross build.
  canRun = stdenv.hostPlatform.emulatorAvailable buildPackages;
  run = stdenv.hostPlatform.emulator buildPackages;
in
assert lib.assertMsg (builtins.elem stdenv.hostPlatform.rust.cargoShortTarget common.matrix.targets)
  "open-sesame-desktop: target missing from nix/packages.toml";
common.rustPlatform.buildRustPackage {
  pname = "open-sesame-desktop";
  inherit (common) version src cargoLock;

  nativeBuildInputs = [
    pkg-config
    installShellFiles
    perl
  ];

  # The sources the deb, rpm, and Arch packages build: rusqlite's bundled
  # SQLCipher, git2's vendored libgit2 and OpenSSL. nixpkgs' cargoUseSystemLibs
  # hook would link nixpkgs' sqlcipher instead (LIBSQLITE3_SYS_USE_PKG_CONFIG
  # overrides bundled-sqlcipher, libsqlite3-sys build.rs), whose system calls
  # differ (fdatasync where the bundled build calls fsync). openssl is the
  # libcrypto the bundled SQLCipher links.
  dontCargoUseSystemLibs = true;
  buildInputs = [
    openssl
    fontconfig
    wayland
    wayland-protocols
    libxkbcommon
    libseccomp
  ];

  # Built with default features (desktop enabled), the repository tool
  # beside them.
  cargoBuildFlags = common.buildFlags selection;

  # Every crate's tests but those the build sandbox cannot run
  # (`common.testsOutsideTheSandbox`, each with why), which the workspace
  # gates run.
  cargoTestFlags = common.workspaceTestFlags;

  # The window manager's text tests shape with real fonts. The platform
  # crate loads libwayland-client by its soname (dlopen), which nothing in a
  # build resolves: the tests find it on the library path, the installed
  # daemons in their RUNPATH (postFixup).
  preCheck = ''
    export HOME=$(mktemp -d)
    export FONTCONFIG_FILE=${makeFontsConf { fontDirectories = [ dejavu_fonts ]; }}
    export LD_LIBRARY_PATH=${lib.makeLibraryPath [ wayland ]}
  '';

  # The headless package provides the base binaries on PATH.
  propagatedBuildInputs = [ open-sesame ];

  dontCargoInstall = true;

  installPhase = ''
    runHook preInstall

    releaseDir=target/${stdenv.hostPlatform.rust.cargoShortTarget}/release
    for bin in ${lib.concatStringsSep " " expectedBinaries}; do
      install -Dm755 "$releaseDir/$bin" "$out/bin/$bin"
    done

    for unit in ${lib.concatStringsSep " " userUnits}; do
      install -Dm644 "contrib/systemd/$unit" "$out/lib/systemd/user/$unit"
    done
    install -Dm644 "contrib/systemd/user-preset/${userPreset}" "$out/lib/systemd/user-preset/${userPreset}"

    # Every unit's ExecStart names the FHS /usr/bin/; the store's is $out/bin.
    for unit in $out/lib/systemd/user/*.service; do
      substituteInPlace "$unit" --replace-fail "/usr/bin/" "$out/bin/"
    done
  ''
  + lib.optionalString canRun ''
    # The man page of the command and of each subcommand, and the
    # completions, of the command line with its desktop commands.
    ${run} "$releaseDir/xtask" man
    ${run} "$releaseDir/xtask" completions
    installManPage target/man/*.1.gz
    installShellCompletion --cmd sesame \
      --bash target/completions/sesame.bash \
      --fish target/completions/sesame.fish \
      --nushell target/completions/sesame.nu \
      --zsh target/completions/_sesame
    # The hook knows no elvish; elvish loads modules from share/elvish/lib.
    install -Dm644 target/completions/sesame.elv $out/share/elvish/lib/sesame.elv
  ''
  + ''
    runHook postInstall
  '';

  # The Wayland clients load libwayland-client with dlopen(3) by its soname
  # (the platform crate, before the sandbox): their RUNPATH names it. Added
  # after fixupPhase's RUNPATH shrinking, which keeps only the directories of
  # linked (DT_NEEDED) libraries.
  postFixup = ''
    for bin in sesame-daemon-wm sesame-daemon-clipboard; do
      patchelf --add-rpath ${lib.makeLibraryPath [ wayland ]} "$out/bin/$bin"
    done
  '';

  passthru = {
    inherit userUnits userPreset;
  };

  meta = lib.recursiveUpdate common.meta {
    description = "Open Sesame desktop — window switcher and clipboard for COSMIC/Wayland (requires open-sesame)";
  };
}
