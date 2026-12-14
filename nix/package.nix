{
  lib,
  stdenv,
  buildPackages,
  callPackage,
  pkg-config,
  installShellFiles,
  perl,
  openssl,
  libseccomp,
  # The product identity, { teamId, domain }: the two inputs every signing,
  # service and authorization name derives from (sesame-types build.rs).
  # Without it the build is the explicitly marked development identity.
  # Named so no nixpkgs attribute matches it: callPackage fills an argument
  # from the package set by name, and nixpkgs has a package `identity`.
  productIdentity ? null,
}:

let
  common = callPackage ./common.nix { };

  # The development domain (sesame_product_identity::v1::DEVELOPMENT_DOMAIN)
  # when no identity is given.
  domain = if productIdentity == null then "zip.scopecreep.open-sesame" else productIdentity.domain;

  # The storage helper's socket unit as the build derives it
  # (`<domain>.workspace-helper.socket`); the install phase fails unless the
  # built helper rendered exactly this file.
  helperSocketUnit = "${domain}.workspace-helper.socket";

  # The polkit action the helper asks for an audit enrollment, as
  # sesame-product-identity derives it from RIGHT_AUDIT_ENROLL_SUFFIX. The
  # package ships the action, granted by default, and no rule. A host
  # that restricts enrollment names this action in a polkit rule of its
  # own. The install phase fails unless the helper rendered exactly this
  # action.
  auditEnrollmentAction = "${domain}.audit.enroll";

  # The polkit action the helper asks to run one of an account's daemons
  # as a service of the system's service manager, as
  # sesame-product-identity derives it from RIGHT_SERVICE_RUN_SUFFIX.
  # Shipped as the enrollment action is: granted by default, with no rule.
  serviceRunAction = "${domain}.service.run";

  # The actions the package grants without an administrator: each acts
  # within the account that asks.
  grantedActions = [
    auditEnrollmentAction
    serviceRunAction
  ];

  # The headless package: the command line, the headless daemons and the
  # storage helper, built without the desktop feature.
  binaryCrates = [
    "sesame-cli"
    "sesame-daemon-profile"
    "sesame-daemon-secrets"
    "sesame-daemon-launcher"
    "sesame-daemon-snippets"
    "sesame-storage-helper"
  ];

  expectedBinaries = [
    "sesame"
    "sesame-daemon-profile"
    "sesame-daemon-secrets"
    "sesame-daemon-launcher"
    "sesame-daemon-snippets"
    "sesame-storage-helper"
  ];

  # The headless user units (contrib/systemd), each daemon's and their target.
  userUnits = [
    "open-sesame-headless.target"
    "open-sesame-profile.service"
    "open-sesame-secrets.service"
    "open-sesame-launcher.service"
    "open-sesame-snippets.service"
  ];

  # The user preset enables these units. deb, rpm and Arch apply it with
  # `systemctl --global preset`.
  userPreset = "90-open-sesame.preset";

  # The storage helper renders its system units, tmpfiles and polkit actions
  # from the identity it was built with, and the repository tool renders the
  # man pages and completions of this build of the command line: both are
  # run, under the host's emulator when the build is a cross build.
  canRun = stdenv.hostPlatform.emulatorAvailable buildPackages;
  run = stdenv.hostPlatform.emulator buildPackages;
in
assert lib.assertMsg canRun
  "open-sesame: the storage helper renders its system units at build time and cannot run on this build platform";
common.rustPlatform.buildRustPackage {
  pname = "open-sesame";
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
    libseccomp
  ];

  # A given identity is a production identity: the build refuses to fall
  # back to the development one.
  env = lib.optionalAttrs (productIdentity != null) {
    OPEN_SESAME_TEAM_ID = productIdentity.teamId;
    OPEN_SESAME_DOMAIN = productIdentity.domain;
    OPEN_SESAME_REQUIRE_PRODUCTION_IDENTITY = "1";
  };

  # Built with desktop features disabled; the repository tool beside them,
  # so the pages describe this build's commands.
  cargoBuildFlags = common.packageFlags (binaryCrates ++ [ "xtask" ]) ++ [ "--no-default-features" ];
  # The package's own crates' tests, less those the sandbox cannot run
  # (`common.testsOutsideTheSandbox`).
  cargoTestFlags = common.packageTestFlags binaryCrates ++ [ "--no-default-features" ];

  preCheck = ''
    export HOME=$(mktemp -d)
  '';

  dontCargoInstall = true;

  installPhase = ''
    runHook preInstall

    releaseDir=target/${stdenv.hostPlatform.rust.cargoShortTarget}/release
    for bin in ${lib.concatStringsSep " " expectedBinaries}; do
      install -Dm755 "$releaseDir/$bin" "$out/bin/$bin"
    done

    install -Dm644 config.example.toml $out/share/doc/open-sesame/config.example.toml

    for unit in ${lib.concatStringsSep " " userUnits}; do
      install -Dm644 "contrib/systemd/$unit" "$out/lib/systemd/user/$unit"
    done
    install -Dm644 "contrib/systemd/user-preset/${userPreset}" "$out/lib/systemd/user-preset/${userPreset}"

    # The storage helper's artifacts: system units (systemd.packages),
    # tmpfiles (systemd.tmpfiles.packages), polkit actions (share/polkit-1,
    # linked into the system profile), the identity manifest.
    helperDir=$(mktemp -d)
    ${run} "$releaseDir/sesame-storage-helper" render-linux-units "$helperDir" >/dev/null
    install -Dm644 -t $out/lib/systemd/system "$helperDir"/*.socket "$helperDir"/*.service
    install -Dm644 -t $out/lib/tmpfiles.d "$helperDir"/*.conf
    install -Dm644 -t $out/share/polkit-1/actions "$helperDir"/*.policy
    install -Dm644 -t $out/share/open-sesame "$helperDir"/product-identity.json
    if [ ! -f "$out/lib/systemd/system/${helperSocketUnit}" ]; then
      echo "the helper rendered no ${helperSocketUnit}: $(ls "$helperDir")" >&2
      exit 1
    fi
    for action in ${lib.concatStringsSep " " grantedActions}; do
      if ! grep -qF "<action id=\"$action\">" $out/share/polkit-1/actions/*.policy; then
        echo "the helper rendered no polkit action $action" >&2
        exit 1
      fi
    done

    # Every unit's ExecStart names the FHS /usr/bin/; the store's is $out/bin.
    for unit in $out/lib/systemd/user/*.service $out/lib/systemd/system/*.service; do
      substituteInPlace "$unit" --replace-fail "/usr/bin/" "$out/bin/"
    done

    # The man page of the command and of each subcommand, and the completions.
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

    runHook postInstall
  '';

  passthru = {
    inherit
      helperSocketUnit
      auditEnrollmentAction
      serviceRunAction
      grantedActions
      userUnits
      userPreset
      ;
  };

  meta = lib.recursiveUpdate common.meta {
    description = "Open Sesame — secrets, profiles, launcher, snippets and the storage helper (headless)";
  };
}
