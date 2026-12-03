{
  lib,
  stdenv,
  callPackage,
  pkg-config,
  installShellFiles,
  makeWrapper,
  perl,
  openssl,
  fontconfig,
  wayland,
  wayland-protocols,
  libxkbcommon,
  xkeyboard-config,
  libseccomp,
  makeFontsConf,
  dejavu_fonts,
  open-sesame,
}:

let
  common = callPackage ./common.nix { };

  # Desktop-only binary crates + CLI (rebuilt with desktop features).
  binaryCrates = [
    "open-sesame"
    "daemon-wm"
    "daemon-clipboard"
    "daemon-input"
  ];

  expectedBinaries = [
    "sesame"
    "daemon-wm"
    "daemon-clipboard"
    "daemon-input"
  ];
in
common.rustPlatform.buildRustPackage {
  pname = "open-sesame-desktop";
  inherit (common) version src cargoLock;

  nativeBuildInputs = [
    pkg-config
    installShellFiles
    makeWrapper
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

  # Build desktop crates with default features (desktop enabled).
  cargoBuildFlags = common.packageFlags binaryCrates;

  cargoTestFlags = [ "--workspace" ];

  # daemon-wm's text tests shape with real fonts; daemon-input's XKB tests
  # compile the default keymap. platform-linux loads libwayland-client by
  # its soname (dlopen), which nothing in a build resolves: the tests find it
  # on the library path, the installed daemons in their RUNPATH (postFixup).
  preCheck = ''
    export HOME=$(mktemp -d)
    export XKB_CONFIG_ROOT=${xkeyboard-config}/etc/X11/xkb
    export FONTCONFIG_FILE=${makeFontsConf { fontDirectories = [ dejavu_fonts ]; }}
    export LD_LIBRARY_PATH=${lib.makeLibraryPath [ wayland ]}
  '';

  # The headless package provides the base binaries on PATH.
  propagatedBuildInputs = [ open-sesame ];

  dontCargoInstall = true;

  installPhase = ''
    runHook preInstall

    mkdir -p $out/bin
    releaseDir=target/${stdenv.hostPlatform.rust.cargoShortTarget}/release
    for bin in ${lib.concatStringsSep " " expectedBinaries}; do
      install -Dm755 "$releaseDir/$bin" "$out/bin/$bin"
    done

    # daemon-input compiles the system keymap from XKB data
    # (xkb_keymap_new_from_names); daemon-wm takes the compositor's keymap.
    wrapProgram $out/bin/daemon-input \
      --set XKB_CONFIG_ROOT "${xkeyboard-config}/etc/X11/xkb"

    # Desktop systemd units
    install -Dm644 contrib/systemd/open-sesame-desktop.target \
      $out/lib/systemd/user/open-sesame-desktop.target
    for svc in wm clipboard input; do
      install -Dm644 "contrib/systemd/open-sesame-$svc.service" \
        "$out/lib/systemd/user/open-sesame-$svc.service"
    done

    # Patch systemd unit ExecStart from FHS /usr/bin/ to nix store path.
    for unit in $out/lib/systemd/user/*.service; do
      substituteInPlace "$unit" \
        --replace-fail "/usr/bin/" "$out/bin/"
    done

    runHook postInstall
  '';

  # The Wayland clients load libwayland-client with dlopen(3) by its soname
  # (platform-linux, before the sandbox): their RUNPATH names it. Added after
  # fixupPhase's RUNPATH shrinking, which keeps only the directories of
  # linked (DT_NEEDED) libraries.
  postFixup = ''
    for bin in daemon-wm daemon-clipboard; do
      patchelf --add-rpath ${lib.makeLibraryPath [ wayland ]} "$out/bin/$bin"
    done
  '';

  meta = lib.recursiveUpdate common.meta {
    description = "Open Sesame desktop — window switcher, clipboard, input for COSMIC/Wayland (requires open-sesame)";
  };
}
