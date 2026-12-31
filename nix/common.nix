# Build inputs shared by the open-sesame nix packages and the devshell: the
# toolchain that rust-toolchain.toml pins, the cargo source set, the
# workspace version and license, and the hashes of the git dependencies
# Cargo.lock pins.
{
  lib,
  makeRustPlatform,
  rust-bin,
}:

let
  rootDir = ./..;
  workspace = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).workspace.package;
  # rust-toolchain.toml's [toolchain] table: the one toolchain pin.
  toolchainSpec = (builtins.fromTOML (builtins.readFile ../rust-toolchain.toml)).toolchain;
  toolchain = rust-bin.fromRustupToolchain toolchainSpec;
  matrix = builtins.fromTOML (builtins.readFile ./packages.toml);

  # The build and test flags naming each crate of a list.
  packageFlags = lib.concatMap (crate: [
    "--package"
    crate
  ]);

  # The crates whose tests the build sandbox cannot run, each with why. The
  # workspace gates run them. A test that cannot run here fails naming the
  # condition it lacks, so a crate missing from this list fails the check.
  repositoryFiles = "reads docs/, scripts/, aur/ and .github/, which the package's source holds none of";
  testsOutsideTheSandbox = {
    sesame-arch-tests = repositoryFiles;
    xtask = repositoryFiles;
  };
  outside = lib.attrNames testsOutsideTheSandbox;

in
{
  rustPlatform = makeRustPlatform {
    cargo = toolchain;
    rustc = toolchain;
  };

  # The toolchain itself, for the flake's `ci` package.
  inherit toolchain;

  # The same toolchain plus the editor components, for the devshell.
  devToolchain = rust-bin.fromRustupToolchain (
    lib.recursiveUpdate toolchainSpec {
      components = toolchainSpec.components ++ [ "rust-analyzer" ];
    }
  );

  inherit (workspace) version;

  # Every workspace member is under crates/: Cargo.lock names them all, and
  # cargo resolves the lock from their manifests even when a package builds
  # only some of them.
  src = lib.fileset.toSource {
    root = rootDir;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../rust-toolchain.toml
      ./packages.toml
      ../config.example.toml
      ../.cargo
      ../contrib
      ../crates
    ];
  };

  # One sha256 per git source in Cargo.lock (importCargoLock: a fixed-output
  # fetchgit; a hash with no git dependency behind it, or a git dependency
  # with no hash, fails evaluation). A pinned rev change in Cargo.toml changes
  # its hash here.
  cargoLock = {
    lockFile = ../Cargo.lock;
    outputHashes = {
      "atomicwrites-0.4.2" = "sha256-QZSuGPrJXh+svMeFWqAXoqZQxLq/WfIiamqvjJNVhxA=";
      "cosmic-text-0.19.0" = "sha256-1CA6i1HCk403aDe8afNa0mbp21a4SVkj8RdeOlXAIvY=";
      "cosmic-theme-1.0.0" = "sha256-QgZqsfHpg7+JwV7IT1Fa/nBanm2JVI4ohN0yBFGt6/E=";
      # The governed codec (one revision serves dcbor and dcbor-derive).
      "dcbor-0.25.2" = "sha256-kgGwGj+dmGlvskPemtjHTcAydBGhcNekccq2XGQQQsA=";
      "smithay-clipboard-0.8.0" = "sha256-GojAFRbhJcP0Rpr+v9WOivgW9x38PZdeBWTbMhkDB3A=";
      "window_clipboard-0.4.1" = "sha256-WO3JFbE+6ESRAfkxrnEFeZyGuhUHLOKOVHcGQyHwoK0=";
      # The bus transport (one revision of the Rekindle repository serves
      # rekindle-aead, rekindle-transport-buff and rekindle-transport-ipc)
      # and its io_uring binding.
      "rekindle-transport-ipc-0.1.0" = "sha256-dpYLttwGa6Dq+KixeBmF/9CqASXk8g0vAltYlL4AIr8=";
      "io-uring-0.7.12" = "sha256-TFchTfdvuF+PWfHrGHgwe2Q9d9ibvaF8zOvov+YoIJM=";
    };
  };

  inherit matrix packageFlags testsOutsideTheSandbox;
  buildFlags = selection: packageFlags selection.packages ++ selection.flags;

  # The test flags of a package's own crates, less those the sandbox cannot
  # run; every failure reported, not the first. Refused when none is left:
  # cargo would then test the whole workspace.
  packageTestFlags =
    crates:
    let
      tested = lib.subtractLists outside crates;
    in
    assert lib.assertMsg (tested != [ ]) "none of ${toString crates} is tested in the build sandbox";
    [ "--no-fail-fast" ] ++ packageFlags tested;

  # The test flags of the whole workspace, less the crates the sandbox
  # cannot run.
  workspaceTestFlags = [
    "--workspace"
    "--no-fail-fast"
  ]
  ++ lib.concatMap (crate: [
    "--exclude"
    crate
  ]) outside;

  meta = {
    homepage = workspace.repository;
    license = lib.getLicenseFromSpdxId workspace.license;
    maintainers = [ ];
    platforms = lib.platforms.linux;
    mainProgram = "sesame";
  };
}
