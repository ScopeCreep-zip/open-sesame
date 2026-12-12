# Boots NixOS machines with the storage helper and the user daemons enabled
# and checks each running system for a lingering user.
#
# Machines:
#   - baseline: the kernel's defaults.
#   - noUserNamespaces: user.max_user_namespaces = 0.
#   - noIoUring: kernel.io_uring_disabled = 2.
#
# On every machine:
#   - The helper's socket listens.
#   - The user manager of the lingering user starts the target and every
#     service of the package's user units, each service at its first start.
#   - Each service runs with the environment its own unit states. The test
#     compares the manager's Environment= of each service with the unit file.
#   - The directories the user units grant exist, belong to the user and have
#     mode 0700.
#   - `sesame status --output json`, run in the user's manager, reports every
#     service's daemon in session with the process posture the machine sets:
#     the user namespace, the transport's I/O, and the custody home.
#   - `sesame status --doctor sandbox,platform --output json` reports the
#     process checks and `platform.user_namespaces` with the verdicts the
#     machine sets.
{
  lib,
  testers,
  module,
  headlessPkg,
}:

let
  user = "alice";
  uid = 1000;
  shipped = import ./user-units.nix { inherit lib; } headlessPkg;
  pyList = values: "[${lib.concatMapStringsSep ", " (value: "\"${value}\"") values}]";
  sesame = lib.getExe headlessPkg;

  common = {
    imports = [ module ];
    services.open-sesame = {
      enable = true;
      package = headlessPkg;
      userDaemons.enable = true;
    };
    users.users.${user} = {
      isNormalUser = true;
      inherit uid;
      linger = true;
    };
  };
in
testers.runNixOSTest {
  name = "open-sesame-nixos-module";

  nodes = {
    baseline = common;
    noUserNamespaces = {
      imports = [ common ];
      boot.kernel.sysctl."user.max_user_namespaces" = 0;
    };
    noIoUring = {
      imports = [ common ];
      boot.kernel.sysctl."kernel.io_uring_disabled" = 2;
    };
  };

  testScript = ''
    import json

    user = "${user}"
    units = ${pyList ([ shipped.target ] ++ shipped.services)}
    services = ${pyList shipped.services}
    directories = [
        "/run/user/${toString uid}/pds",
        "/home/${user}/.config/pds",
        "/home/${user}/.cache/open-sesame",
    ]

    # The posture each machine sets, and the doctor's verdicts on it.
    expected = {
        baseline: {
            "user_namespace": {"Private": {"mapped": 1}},
            "transport_io": "Ring",
            "process_check": "pass",
            "user_namespaces_check": "pass",
        },
        noUserNamespaces: {
            "user_namespace": "Initial",
            "transport_io": "Ring",
            "process_check": "warn",
            "user_namespaces_check": "warn",
        },
        noIoUring: {
            "user_namespace": {"Private": {"mapped": 1}},
            "transport_io": "Blocking",
            "process_check": "pass",
            "user_namespaces_check": "pass",
        },
    }

    def as_user(command):
        return f"systemctl --user --machine={user}@ {command}"

    def sesame(machine, arguments, output):
        machine.succeed(
            f"systemd-run --user --machine={user}@ --wait --collect --quiet "
            f"--property=StandardOutput=file:{output} "
            f"${sesame} {arguments}"
        )
        return json.loads(machine.succeed(f"cat {output}"))

    start_all()

    for machine, posture in expected.items():
        machine.wait_for_unit("multi-user.target")
        machine.wait_for_unit("${headlessPkg.passthru.helperSocketUnit}")
        machine.wait_for_unit("user@${toString uid}.service")

        with subtest(f"{machine.name}: the user manager starts every user unit of the package"):
            for unit in units:
                machine.wait_until_succeeds(as_user(f"is-active {unit}"), timeout=60)
            for service in services:
                restarts = machine.succeed(as_user(f"show -P NRestarts {service}")).strip()
                assert restarts == "0", f"{service} restarted {restarts} times before it ran"

        with subtest(f"{machine.name}: each service runs with the environment its unit states"):
            for service in services:
                stated = machine.succeed(
                    f"sed -n 's/^Environment=//p' ${headlessPkg}/lib/systemd/user/{service}"
                ).split()
                running = machine.succeed(as_user(f"show -P Environment {service}")).split()
                assert sorted(running) == sorted(stated), f"{service} runs with {running}, its unit states {stated}"

        with subtest(f"{machine.name}: the granted directories belong to the user with mode 0700"):
            for directory in directories:
                owner_mode = machine.succeed(f"stat -c '%U %a' {directory}").strip()
                assert owner_mode == f"{user} 700", f"{directory} is {owner_mode}"

        with subtest(f"{machine.name}: every daemon reports the process posture the machine sets"):
            status = sesame(machine, "status --output json", "/tmp/status.json")
            connected = [d for d in status["daemons"] if d["connected"]]
            assert len(connected) == len(services), f"in session: {[d['daemon'] for d in connected]}, services: {services}"
            for daemon in connected:
                process = daemon["process"]
                name = daemon["daemon"]
                assert process["user_namespace"] == posture["user_namespace"], f"{name}: {process}"
                io = process["transport_io"]
                kind = io if isinstance(io, str) else next(iter(io))
                assert kind == posture["transport_io"], f"{name}: {process}"
                assert process["custody_home"] == f"/home/{user}", f"{name}: {process}"

        with subtest(f"{machine.name}: the doctor's verdicts match the machine's posture"):
            doctor = sesame(machine, "status --doctor sandbox,platform --output json", "/tmp/doctor.json")
            verdicts = {check["id"]: check["status"] for check in doctor["checks"]}
            assert verdicts["platform.user_namespaces"] == posture["user_namespaces_check"], verdicts
            processes = {i: s for i, s in verdicts.items() if i.startswith("sandbox.") and i.endswith(".process")}
            assert len(processes) == len(services), processes
            for check, verdict in processes.items():
                assert verdict == posture["process_check"], f"{check}: {verdict}"
  '';
}
