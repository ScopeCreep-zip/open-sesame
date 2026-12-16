# Runs the lifecycle validation, tests/protocol_validation.sh, in NixOS
# machines against the packages' own executables: first-run `sesame init`,
# every daemon's request, vault lock and unlock, profile activation,
# recovery from a rejected configuration, sandbox containment and shutdown.
#
# The lifecycle starts daemons in a user's service manager and writes to
# the system journal, so it runs here and on a CI runner, which are made
# for the run and discarded after it. On a developer's machine
# `mise run test:lifecycle:vm` builds this check.
#
# Machines, neither with the storage helper: the account keeps its own
# audit checkpoints, and the system journal witnesses them.
#   - headless: the headless package's executables, in headless mode.
#   - desktop: both packages' executables, in desktop mode with clipboard
#     capture, against sway on its headless backend in the user's session.
#
# nixos-module-test.nix covers the storage helper: the daemons it runs as
# system services and the audit history it enrolls.
{
  lib,
  testers,
  runCommand,
  writeShellApplication,
  bash,
  coreutils,
  findutils,
  gawk,
  getent,
  gnugrep,
  gnused,
  jq,
  systemd,
  util-linux,
  wl-clipboard,
  headlessPkg,
  desktopPkg,
}:

let
  user = "alice";
  uid = 1000;

  # The harness beside the units it reads: it starts each daemon under the
  # [Service] settings of ../contrib/systemd, relative to itself.
  harness = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [
      ../tests/protocol_validation.sh
      ../contrib/systemd
    ];
  };

  # One directory holding every executable of both packages, as the
  # harness's --bin takes them. The command line is the desktop package's:
  # it has the desktop commands.
  desktopBinaries = runCommand "open-sesame-lifecycle-binaries" { } ''
    mkdir -p $out
    ln -s ${desktopPkg}/bin/* $out/
    for binary in ${headlessPkg}/bin/*; do
      name=$(basename "$binary")
      [ -e "$out/$name" ] || ln -s "$binary" "$out/$name"
    done
  '';

  # The harness with every tool it calls: a transient unit of the user's
  # service manager carries no PATH of a login shell.
  lifecycle = writeShellApplication {
    name = "open-sesame-lifecycle";
    runtimeInputs = [
      bash
      coreutils
      findutils
      gawk
      getent
      gnugrep
      gnused
      jq
      systemd
      util-linux
      wl-clipboard
    ];
    text = ''
      exec bash ${harness}/tests/protocol_validation.sh "$@"
    '';
  };

  account = {
    users.users.${user} = {
      isNormalUser = true;
      inherit uid;
      linger = true;
      # The harness reads a seccomp kill from the kernel's audit record:
      # journalctl -k.
      extraGroups = [ "systemd-journal" ];
    };
    # Each daemon's unit states LimitMEMLOCK=64M, and the user's manager
    # grants a unit no more than its own limit.
    systemd.services."user@".serviceConfig.LimitMEMLOCK = "64M";
  };
in
testers.runNixOSTest {
  name = "open-sesame-lifecycle";

  nodes = {
    headless = account;
    desktop =
      { pkgs, ... }:
      {
        imports = [ account ];
        # The overlay shapes text with the system's fonts.
        fonts.fontconfig.enable = true;
        fonts.packages = [ pkgs.dejavu_fonts ];
        # The compositor the window manager and the clipboard daemon
        # connect to, as the setup-wayland-compositor action starts it on a
        # CI runner.
        systemd.user.services.sway-headless = {
          description = "sway on its headless backend";
          wantedBy = [ "default.target" ];
          environment = {
            WLR_BACKENDS = "headless";
            WLR_RENDERER = "pixman";
            WLR_LIBINPUT_NO_DEVICES = "1";
          };
          serviceConfig.ExecStart = "${lib.getExe pkgs.sway} --config ${pkgs.writeText "sway-headless.conf" ''
            xwayland disable
          ''}";
        };
      };
  };

  testScript = ''
    user = "${user}"
    runtime = "/run/user/${toString uid}"

    # Run the lifecycle in the user's service manager and print all it
    # printed, whether it passes or not. A failed run ends with every
    # daemon's journal. `truncate:` empties the output file as the unit
    # opens it, where `file:` keeps what a run before it wrote
    # (systemd.exec(5)).
    def lifecycle(machine, arguments):
        output = "/tmp/lifecycle.out"
        status, _ = machine.execute(
            f"systemd-run --user --machine={user}@ --wait --collect --quiet "
            f"--property=StandardOutput=truncate:{output} --property=StandardError=truncate:{output} "
            f"${lib.getExe lifecycle} {arguments}"
        )
        said = machine.succeed(f"cat {output}")
        print(f"{machine.name}: lifecycle {arguments} exited {status}\n{said}")
        assert status == 0, f"{machine.name}: the lifecycle exited {status}"
        assert "FAIL=0" in said, said
        return said

    headless.wait_for_unit("multi-user.target")
    headless.wait_for_unit("user@${toString uid}.service")
    with subtest("headless: the lifecycle of the headless package's executables passes"):
        said = lifecycle(headless, "--bin ${headlessPkg}/bin --mode headless")
        assert "Lifecycle mode: headless (headless daemons: 4, desktop daemons: 0)" in said, said
    headless.shutdown()

    desktop.wait_for_unit("multi-user.target")
    desktop.wait_for_unit("user@${toString uid}.service")
    desktop.wait_until_succeeds(f"ls {runtime}/wayland-* | grep -v lock", timeout=120)
    with subtest("desktop: the lifecycle of both packages' executables passes against a compositor"):
        said = lifecycle(desktop, "--bin ${desktopBinaries} --mode desktop --clipboard")
        assert "Lifecycle mode: desktop (headless daemons: 4, desktop daemons: 3)" in said, said
  '';
}
