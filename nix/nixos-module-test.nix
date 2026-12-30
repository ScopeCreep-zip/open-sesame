# Boots NixOS machines with the user daemons enabled and checks each running
# system for a lingering user.
#
# Machines:
#   - baseline: the kernel's defaults, the storage helper.
#   - noUserNamespaces: user.max_user_namespaces = 0. Neither the user
#     units nor the services the system's manager runs ask for a user
#     namespace, so every daemon starts and reports what baseline reports.
#   - noIoUring: kernel.io_uring_disabled = 2.
#   - floored: a system policy whose floors name the `system` and `home`
#     unit protections and `untraceable`, which the services the system's
#     manager runs meet together.
#   - helperless: no storage helper. The account keeps its own audit
#     checkpoints and the system journal witnesses them.
#   - keyring: gnome-keyring in the user's session, its login keyring
#     unlocked. `sesame init` enrolls the audit history in the storage
#     helper's custody under the package's polkit actions and no rule of
#     the host's, `platform.credential_store` reports the store, and the
#     platform keyring factor is enrolled and reported ready.
#   - restricted: the storage helper, and a polkit rule of the host's that
#     requires an administrator for the audit enrollment action and for
#     the service action. The helper runs no daemon: the user's manager
#     does.
#   - helperlessRequire: no storage helper, and a system policy whose audit
#     custody floor is `require`.
#   - unitFloor: no storage helper, and a system policy whose unit floor
#     names `system`, which no unit of a user's service manager has. No
#     daemon starts.
#
# On every machine but unitFloor:
#   - The helper's socket listens where the helper is enabled, and is not
#     bound where it is not.
#   - The user manager of the lingering user starts the target and every
#     service of the package's user units, each service at its first start.
#   - Each service runs with the environment its own unit states. The test
#     compares the manager's Environment= of each service with the unit file.
#   - Each service's process holds the hard locked-memory limit its unit
#     states. The user's manager grants a unit no more than its own limit,
#     which the module raises on user@.service.
#   - The directories the user units grant exist, belong to the user and have
#     mode 0700.
#   - `sesame status --output json`, run in the user's manager, reports every
#     service's daemon in session with the process state the machine sets:
#     the initial user namespace, the transport's I/O, the custody home,
#     no process protection missing (no process of the user attaches to a
#     daemon), and the namespace protections not in effect: every one
#     where the user's manager runs the daemon (no unit asks it for one),
#     and only those its service does not state where the storage helper
#     has the system's manager run it.
#   - Where the helper serves it, each daemon is a service of the system's
#     service manager as the user, in the user's slice, in a mount
#     namespace of its own, whose namespace links the user's other
#     processes cannot read, and which stops with the user's unit that
#     stands for it.
#   - No unit of the package states a setting for which a user's service
#     manager makes a user namespace.
#   - `sesame status --doctor sandbox,platform --output json` reports
#     `platform.user_namespaces` as `info`. Each process check warns
#     exactly where neither the daemon's kernel sandbox nor a unit
#     protection of its service is enforced, is `info` where a helper
#     protection alone is not enforced, and passes otherwise.
#   - `sesame status --doctor audit --output json` reports `audit.custody`
#     with the holder, the witness and the floor the machine sets.
#   - `sesame status --doctor --output json`, every category, is printed to
#     the test log whole, each check that does not pass on a line of its own.
#     Its `memory.lock_limit` passes at the locked memory the configuration
#     asks for by default. The user's journal follows it: what each daemon
#     logged from its start.
#
# On helperless, `sesame init` runs: the audit trust is recorded from the
# account's own custody, the profile daemon opens the log inside its sandbox
# and witnesses each checkpoint to journald, and `sesame audit verify` reads
# the witnessed checkpoints back from the journal.
#
# On keyring, `sesame secret set` run under a locked-memory limit of zero
# reports that the limit has no room and exits; under the user manager's
# limit it stores the secret.
#
# On restricted, `sesame init` is refused at the audit step: the host's rule
# requires an administrator, the user is none, the helper enrolls nothing,
# no audit trust is recorded, and the account's own custody is not taken in
# the helper's place.
#
# On helperlessRequire, the policy is root's regular file, every daemon reads
# it, `sesame init` refuses at the audit step naming the policy file, and no
# audit trust is recorded.
#
# On unitFloor, no daemon's root is a read-only mount: the profile daemon
# refuses to start, naming the protection, the setting that gives it and
# the policy file, and no service of the package becomes active.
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
  policyFile = "/etc/pds/policy.toml";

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
  helperless = {
    imports = [ common ];
    services.open-sesame.storageHelper.enable = false;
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
    inherit helperless;
    # A Secret Service in the user's session, its login keyring made and
    # unlocked from a password on stdin: no prompter runs, as on a host
    # whose login unlocked the keyring.
    keyring =
      { pkgs, ... }:
      {
        imports = [ common ];
        systemd.user.services.keyring-unlocked = {
          description = "gnome-keyring with an unlocked login keyring";
          wantedBy = [ "default.target" ];
          serviceConfig.ExecStart = lib.getExe (
            pkgs.writeShellApplication {
              name = "keyring-unlocked";
              runtimeInputs = [ pkgs.gnome-keyring ];
              text = ''
                printf '%s' 'vm-keyring-password' \
                  | gnome-keyring-daemon --foreground --unlock --components=secrets
              '';
            }
          );
        };
      };
    helperlessRequire = {
      imports = [ helperless ];
      services.open-sesame.policy.global.audit.custody = "require";
    };
    unitFloor = {
      imports = [ helperless ];
      services.open-sesame.policy.global.sandbox.require_unit = [ "system" ];
    };
    # The floors only a service of the system's service manager meets.
    floored = {
      imports = [ common ];
      services.open-sesame.policy.global.sandbox = {
        require_unit = [
          "system"
          "home"
        ];
        require_process = [ "untraceable" ];
      };
    };
    # The helper asks polkit for every enrollment and for every service, so
    # a rule of the host's decides each before the package's default does.
    restricted = {
      imports = [ common ];
      security.polkit.extraConfig = ''
        polkit.addRule(function(action, subject) {
          if (${
            lib.concatMapStringsSep " || " (
              action: "action.id == \"${action}\""
            ) headlessPkg.passthru.grantedActions
          }) {
            return polkit.Result.AUTH_ADMIN;
          }
        });
      '';
    };
  };

  testScript = ''
    import base64
    import json
    import re
    import shlex

    user ="${user}"
    units = ${pyList ([ shipped.target ] ++ shipped.services)}
    services = ${pyList shipped.services}
    directories = [
        "/run/user/${toString uid}/pds",
        "/home/${user}/.config/pds",
        "/home/${user}/.cache/open-sesame",
    ]
    helper_socket = "${headlessPkg.passthru.helperSocketUnit}"
    policy_file = "${policyFile}"

    # Settings for which a user's service manager makes a user namespace:
    # no shipped user unit states one.
    namespace_settings = [
        "ProtectSystem", "ProtectHome", "ReadWritePaths", "ReadOnlyPaths",
        "InaccessiblePaths", "PrivateNetwork", "PrivateTmp", "PrivateDevices",
        "PrivateUsers", "ProtectKernelTunables", "ProtectControlGroups",
    ]
    every_protection = ["system", "home", "session-bus", "network"]

    # The namespace protections each daemon's service does not state where
    # the system's service manager runs it (Daemon::unit_protections).
    not_stated = {
        "sesame-daemon-profile": ["network"],
        "sesame-daemon-secrets": [],
        "sesame-daemon-launcher": ["session-bus", "network"],
        "sesame-daemon-snippets": ["network"],
    }

    domain = helper_socket.removesuffix(".workspace-helper.socket")

    def account_unit(daemon):
        return f"{domain}.{daemon}.${toString uid}.service"

    # The unit protections of a daemon's service that cover a kernel
    # protection which is not enforced for it, as the doctor's covers states
    # them from Condition::covered_by and Daemon::unit_protections.
    def covers(daemon):
        stated = set(every_protection) - set(not_stated[daemon["daemon"]])
        sandbox = daemon["sandbox"]
        if sandbox is None:
            return {"system", "home", "session-bus", "network"} & stated
        open_in_kernel = set(sandbox["kernel"]["unenforced"])
        sole = set()
        if "filesystem" in open_in_kernel:
            sole |= {"system", "home"}
        if "pathname-sockets" in open_in_kernel:
            sole.add("session-bus")
        if "io-uring-operations" in open_in_kernel and daemon["process"]["transport_io"] == "ring":
            sole.add("network")
        return sole & stated

    # The doctor's status of a daemon's process check: a warning where
    # neither layer is enforced, `info` where a helper protection alone is
    # not enforced, a pass otherwise.
    def process_status(daemon):
        process = daemon["process"]
        if covers(daemon) & set(process["unit_unenforced"]):
            return "warn"
        return "info" if process["helper_unenforced"] else "pass"

    defaults = {
        "transport_io": "ring",
        "helper": True,
        # The system's service manager runs each daemon.
        "service": True,
        "floor": "prefer",
        # The session's credential store is a measurement, with or without
        # a Secret Service.
        "credential_store": ("info", "store=none"),
    }

    # What each machine sets, and the doctor's verdicts on it.
    expected = {
        baseline: defaults,
        noUserNamespaces: defaults,
        noIoUring: defaults | {
            "transport_io": {"blocking": {"cause": "io_uring is forbidden by host policy"}},
        },
        floored: defaults,
        helperless: defaults | {"helper": False, "service": False},
        keyring: defaults | {
            "credential_store": ("info", 'store="freedesktop Secret Service (oo7)" persistence=until-delete'),
        },
        helperlessRequire: defaults | {
            "helper": False,
            "service": False,
            "floor": "require",
        },
        # The host's rule refuses the service: the user's manager runs it.
        restricted: defaults | {"service": False},
    }

    def as_user(command):
        return f"systemctl --user --machine={user}@ {command}"

    # `truncate:` empties the output file as the unit opens it. `file:`
    # opens it without truncating (systemd.exec(5)): a run that prints less
    # than the run before it to the same path leaves the earlier run's
    # tail after its own output.
    def run(arguments, output, stdin=None, properties=()):
        source = f"--property=StandardInput=file:{stdin} " if stdin else ""
        source += "".join(f"--property={each} " for each in properties)
        return (
            f"systemd-run --user --machine={user}@ --wait --collect --quiet {source}"
            f"--property=StandardOutput=truncate:{output} --property=StandardError=truncate:{output} "
            f"${sesame} {arguments}"
        )

    # What `sesame {arguments}` printed.
    def text(machine, arguments, output):
        machine.succeed(run(arguments, output))
        return machine.succeed(f"cat {output}")

    def sesame(machine, arguments, output):
        return json.loads(text(machine, arguments, output))

    # What the machine's installation runs under, between the two markers
    # scripts/common/status-summary.sh reads from a log: the kernel, the
    # service manager, `sesame status`, and the whole doctor report in
    # text, as scripts/docker/post-install.sh prints it for a package.
    def print_status(machine):
        kernel = machine.succeed("uname -r").strip()
        manager = machine.succeed("systemctl --version | sed -n 1p").strip()
        status = text(machine, "status", "/tmp/status.txt")
        report = text(machine, "status --doctor", "/tmp/doctor.txt")
        print(
            f"=== Status: NixOS, machine {machine.name} ===\n"
            f"kernel: {kernel}\nservice manager: {manager}\n\n{status}\n{report}"
            "=== End status ==="
        )

    # Run `sesame {arguments}` and return what it printed, which is in the
    # test log whether the command ends as `succeeds` states or not.
    def said_by(machine, arguments, output, stdin=None, properties=(), succeeds=True):
        status, _ = machine.execute(run(arguments, output, stdin, properties))
        said = machine.succeed(f"cat {output}")
        print(f"{machine.name}: sesame {arguments} exited {status}\n{said}")
        assert (status == 0) == succeeds, f"sesame {arguments} exited {status}: {said}"
        return said

    # The vault password as the user's own 0600 file, for a command's
    # standard input. Its content is written as the file is made: root may
    # not open another account's file in a sticky directory to write it
    # afterwards (fs.protected_regular).
    def password_file(machine):
        machine.succeed("echo 'vm-test-password' | install -m 0600 -o ${user} /dev/stdin /tmp/password")

    def custody(machine):
        doctor = sesame(machine, "status --doctor audit --output json", "/tmp/audit.json")
        checks = [check for check in doctor["checks"] if check["id"] == "audit.custody"]
        assert len(checks) == 1, doctor
        return checks[0]

    # Where the last record of a file of the audit log's stored records
    # begins. A record is one little-endian word, its low 56 bits the
    # payload's length and its top byte the count of zero bytes after the
    # payload, then both (sesame_types::v1::log_frame).
    def last_record(machine, path):
        stored = base64.b64decode(machine.succeed(f"base64 --wrap=0 {path}"))
        assert stored, f"{path} holds no record"
        begins = at = 0
        while at < len(stored):
            header = int.from_bytes(stored[at:at + 8], "little")
            begins, at = at, at + 8 + (header & ((1 << 56) - 1)) + (header >> 56)
        assert at == len(stored), f"{path} does not end at a record"
        return begins

    # The doctor's connection checks, by id.
    def connections(machine):
        doctor = sesame(machine, "status --doctor connection --output json", "/tmp/connection.json")
        for check in doctor["checks"]:
            fields = shlex.split(check["value"])
            assert fields and all("=" in field for field in fields), check
            assert check["description"], check
        return {check["id"]: check for check in doctor["checks"]}

    # The machines the subtests after the common ones run on.
    kept = {helperless, restricted, keyring, helperlessRequire}

    # Each machine starts at its first command and boots alone. The driver
    # allows a machine 300 seconds from that command to its root shell,
    # which seven machines booting at once on an emulated processor do not
    # each meet.
    for machine, sets in expected.items():
        machine.wait_for_unit("multi-user.target")
        if sets["helper"]:
            machine.wait_for_unit(helper_socket)
        else:
            machine.fail(f"systemctl is-active {helper_socket}")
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

        with subtest(f"{machine.name}: each service holds the locked-memory limit its unit states"):
            for service in services:
                stated = machine.succeed(as_user(f"show -P LimitMEMLOCK {service}")).strip()
                pid = machine.succeed(as_user(f"show -P MainPID {service}")).strip()
                held = machine.succeed(f"prlimit --memlock --noheadings --output HARD --pid {pid}").strip()
                unlimited = {"infinity", "unlimited"}
                same = held == stated or {held, stated} <= unlimited
                assert same, f"{service} holds a hard limit of {held}, its unit states {stated}"

        with subtest(f"{machine.name}: the granted directories belong to the user with mode 0700"):
            for directory in directories:
                owner_mode = machine.succeed(f"stat -c '%U %a' {directory}").strip()
                assert owner_mode == f"{user} 700", f"{directory} is {owner_mode}"

        with subtest(f"{machine.name}: every daemon reports the process state the machine sets"):
            status = sesame(machine, "status --output json", "/tmp/status.json")
            connected = [d for d in status["daemons"] if d["connected"]]
            assert len(connected) == len(services), f"in session: {[d['daemon'] for d in connected]}, services: {services}"
            for daemon in connected:
                process = daemon["process"]
                name = daemon["daemon"]
                assert process["user_namespace"] == "initial", f"{name}: {process}"
                assert process["process_unenforced"] == [], f"{name}: {process}"
                assert process["transport_io"] == sets["transport_io"], f"{name}: {process}"
                assert process["custody_home"] == {"utf8": f"/home/{user}"}, f"{name}: {process}"
                # The user's session bus is at %t/bus on every machine. No
                # user unit asks for a namespace; the service the system's
                # manager runs has those its daemon states.
                unenforced = not_stated[name] if sets["service"] else every_protection
                assert process["unit_unenforced"] == unenforced, f"{name}: {process}"
                # A daemon the helper started states `serving` in effect,
                # and one the user's manager runs states it off.
                served = "serving" not in process["helper_unenforced"]
                assert served == sets["service"], f"{name}: {process}"
                unit = name.replace("sesame-daemon-", "open-sesame-") + ".service"
                lines = machine.succeed(f"cat ${headlessPkg}/lib/systemd/user/{unit}").splitlines()
                stated = [line for line in lines if line.split("=")[0] in namespace_settings]
                assert not stated, f"{unit} states {stated}"

        # Where the storage helper serves it, each daemon is a service of the
        # system's service manager, as the user and in the user's slice,
        # which holds the limit its unit states and lasts as long as the
        # user's unit that stands for it.
        with subtest(f"{machine.name}: the system's service manager runs each daemon where the helper serves it"):
            for daemon in connected:
                unit = account_unit(daemon["daemon"])
                if not sets["service"]:
                    machine.fail(f"systemctl is-active {unit}")
                    continue
                machine.succeed(f"systemctl is-active {unit}")
                owner = machine.succeed(f"systemctl show -P User {unit}").strip()
                assert owner == "${toString uid}", f"{unit} runs as {owner}"
                unit_slice = machine.succeed(f"systemctl show -P Slice {unit}").strip()
                assert unit_slice == "user-${toString uid}.slice", f"{unit} is in {unit_slice}"
                pid = machine.succeed(f"systemctl show -P MainPID {unit}").strip()
                stated = machine.succeed(f"systemctl show -P LimitMEMLOCK {unit}").strip()
                held = machine.succeed(f"prlimit --memlock --noheadings --output HARD --pid {pid}").strip()
                assert held == stated == "67108864", f"{unit} holds {held}, its unit states {stated}"
                # The daemon's mount namespace is its own, and the user's
                # other processes read none of its namespace links.
                machine.fail(f"test \"$(readlink /proc/{pid}/ns/mnt)\" = \"$(readlink /proc/1/ns/mnt)\"")
                machine.fail(f"runuser -u {user} -- readlink /proc/{pid}/ns/mnt")
            if sets["service"]:
                stopped = "sesame-daemon-snippets"
                machine.succeed(as_user("stop open-sesame-snippets.service"))
                machine.wait_until_fails(f"systemctl is-active {account_unit(stopped)}", timeout=30)
                machine.succeed(as_user("start open-sesame-snippets.service"))
                machine.succeed(f"systemctl is-active {account_unit(stopped)}")
                # A reload of the user's unit is the service's reload: the
                # process that stands for it says so once the helper's
                # reload job is done, and the service runs on.
                reloaded = account_unit("sesame-daemon-profile")
                machine.succeed(as_user("reload open-sesame-profile.service"))
                machine.wait_until_succeeds(
                    "journalctl --no-pager --quiet _UID=${toString uid} | grep -F 'Reloaded service'",
                    timeout=30,
                )
                machine.succeed(f"systemctl is-active {reloaded}")
                machine.succeed(as_user("is-active open-sesame-profile.service"))

        with subtest(f"{machine.name}: the doctor's verdicts match what the machine sets"):
            doctor = sesame(machine, "status --doctor sandbox,platform --output json", "/tmp/doctor.json")
            verdicts = {check["id"]: check["status"] for check in doctor["checks"]}
            # Settings of the host are measurements.
            assert verdicts["platform.user_namespaces"] == "info", verdicts
            assert verdicts["platform.ptrace_scope"] == "info", verdicts
            # No helper installed is the deployment's own state. An installed
            # helper serves: it passes with every helper protection enforced,
            # and is `info` where this kernel or service manager enforces
            # one less.
            helper_states = ("pass", "info") if sets["helper"] else ("info",)
            assert verdicts["platform.storage_helper"] in helper_states, verdicts
            # An installed helper is reported as the one that serves, where
            # the package places its executable in the store and not at the
            # path a distribution's package does.
            helper = [c["value"] for c in doctor["checks"] if c["id"] == "platform.storage_helper"]
            helper_state = "state=serving " if sets["helper"] else "state=not-installed"
            assert len(helper) == 1 and helper[0].startswith(helper_state), helper
            # The launcher applies no in-process sandbox by design, which is
            # no warning.
            assert verdicts["sandbox.launcher.confinement"] == "info", verdicts
            processes = {i: s for i, s in verdicts.items() if i.startswith("sandbox.") and i.endswith(".process")}
            assert len(processes) == len(services), processes
            for daemon in connected:
                short = daemon["daemon"].replace("sesame-daemon-", "")
                verdict = processes[f"sandbox.{short}.process"]
                assert verdict == process_status(daemon), f"{short}: {verdict}, {daemon}"
            # Every value is `key=value` fields, a value that holds a space
            # in quotes, and every check states its description.
            for check in doctor["checks"]:
                fields = shlex.split(check["value"])
                assert fields and all("=" in field for field in fields), check
                assert check["description"], check
            store = [c for c in doctor["checks"] if c["id"] == "platform.credential_store"]
            assert [(c["status"], c["value"]) for c in store] == [sets["credential_store"]], store
            # Every daemon but the hub holds a session with it. No audit log
            # is open before `sesame init`. Only a serving helper measures
            # its listener and its use of the system's service manager.
            links = connections(machine)
            sessions = len(services) - 1
            assert links["connection.bus"]["status"] == "pass", links
            assert f"sessions={sessions}/{sessions} " in links["connection.bus"]["value"], links
            assert links["connection.custody"]["value"] == "state=not-initialized", links
            assert "connection.witness" not in links, links
            assert links["connection.helper"]["status"] == ("pass" if sets["helper"] else "info"), links
            assert ("connection.service_manager" in links) == sets["helper"], links

        with subtest(f"{machine.name}: the whole doctor report is in the log, and every daemon holds the locked memory asked for"):
            print_status(machine)
            report = sesame(machine, "status --doctor --output json", "/tmp/doctor-all.json")
            print(f"{machine.name}: doctor report\n{json.dumps(report, indent=2)}")
            for check in report["checks"]:
                if check["status"] != "pass":
                    print(f"{machine.name}: {check['status']} {check['id']}: {check['value']} ({check['description']})")
            locked = [check for check in report["checks"] if check["id"] == "memory.lock_limit"]
            held = f"asked=64M floor=unset daemons={len(services)}/{len(services)}"
            assert [(c["status"], c["value"]) for c in locked] == [("pass", held)], locked
            # What each daemon logged from its start: its limits, its secure
            # memory, its sandbox, and each connection's setup.
            print(f"{machine.name}: the user's journal\n" + machine.succeed(
                "journalctl --no-pager --quiet --output=short-monotonic _UID=${toString uid}"
            ))

        with subtest(f"{machine.name}: before sesame init no custody is recorded, under the machine's floor"):
            check = custody(machine)
            assert check["status"] == "warn", check
            assert check["value"] == f"holder=none witness=journal floor={sets['floor']}", check

        if machine not in kept:
            machine.shutdown()

    machine = unitFloor
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("user@${toString uid}.service")

    # The profile daemon reads its unit protections and the floor before its sandbox
    # and refuses; every other service requires it.
    with subtest("unitFloor: below the unit floor no daemon starts, naming the protection and the policy"):
        machine.wait_until_succeeds(
            "journalctl --no-pager --quiet _UID=${toString uid} | grep -F 'require_unit'",
            timeout=120,
        )
        said = machine.succeed("journalctl --no-pager --quiet _UID=${toString uid}")
        print(f"unitFloor: the user's journal\n{said}")
        assert f"Policy: [global.sandbox] require_unit includes system. Source: {policy_file}." in said, said
        assert "Cause: The user service manager runs the daemon." in said, said
        assert "Run the daemon as a system service with ProtectSystem=strict." in said, said
        for service in services:
            machine.fail(as_user(f"is-active {service}"))
    machine.shutdown()

    machine = helperless
    password_file(machine)

    with subtest("helperless: sesame init records the trust from the account's own custody"):
        said = said_by(machine, "init --no-keybinding", "/tmp/init.out", stdin="/tmp/password")
        assert "Audit trust recorded. The account holds the checkpoints" in said, said
        assert "Setup complete" in said, said
        check = custody(machine)
        assert check["status"] == "warn", check
        assert check["value"] == "holder=account witness=journal floor=prefer", check
        for file, mode in [("audit.custody.seed", "600"), ("audit.checkpoints", "600")]:
            owner_mode = machine.succeed(f"stat -c '%U %a' /home/{user}/.config/pds/{file}").strip()
            assert owner_mode == f"{user} {mode}", f"{file} is {owner_mode}"

    with subtest("helperless: the journal files the witnessed checkpoints from the user's uid, in root's journal"):
        entries = machine.wait_until_succeeds(
            "journalctl --output=json --all --no-pager --quiet "
            "SYSLOG_IDENTIFIER=sesame-audit _UID=${toString uid} | grep SESAME_AUDIT_CHECKPOINT",
            timeout=30,
        )
        first = json.loads(entries.splitlines()[0])
        assert first["_UID"] == "${toString uid}", first
        assert first["_TRANSPORT"] == "journal", first
        owner = machine.succeed("stat -c '%U' /var/log/journal/*/user-${toString uid}.journal").strip()
        assert owner == "root", f"the user's journal belongs to {owner}"

    with subtest("helperless: audit verify holds the log to its custody and to the journal's witness"):
        machine.wait_until_succeeds(
            run("audit verify", "/tmp/verify.out") + " && grep -E 'witnessed [1-9][0-9]* checkpoints up to sequence [0-9]+' /tmp/verify.out",
            timeout=30,
        )
        said = machine.succeed("cat /tmp/verify.out")
        assert "entries verified against the retained checkpoint" in said, said
        assert "A process of the account rewrites the audit records the system journal has not yet witnessed, undetected." in said, said

    # The account's own files rewritten by the account: the last checkpoint
    # is removed from its journal, which the account's custody alone does
    # not detect. The system journal holds that checkpoint, so the history
    # no longer holds to its witness.
    with subtest("helperless: a history rolled back in the account's own files does not hold to the journal's witness"):
        journal = f"/home/{user}/.config/pds/audit.checkpoints"
        machine.succeed(as_user("stop ${shipped.target} " + " ".join(services)))
        machine.succeed(f"truncate --size={last_record(machine, journal)} {journal}")
        machine.wait_until_fails(run("audit verify", "/tmp/rolled-back.out"), timeout=30)
        said = machine.succeed("cat /tmp/rolled-back.out")
        assert "the history was rolled back" in said, said

    # The log now runs past the checkpoint the account keeps. The profile
    # daemon removes nothing on its own word, and the recovery command
    # refuses a history its witness contradicts.
    with subtest("helperless: neither the daemon nor the recovery command truncates a rolled-back history"):
        audit_log = f"/home/{user}/.config/pds/audit.log"
        before = machine.succeed(f"sha256sum {audit_log}")
        said = said_by(machine, "audit recover", "/tmp/recover.out", succeeds=False)
        assert "the history was rolled back" in said, said
        # The profile daemon does not start over a log it will not truncate:
        # its own start job fails, and its journal names the recovery
        # command. It is never reported started, so no unit ordered after it
        # is spawned into the runtime directory its end removes.
        machine.fail(as_user("start open-sesame-profile.service"))
        machine.fail(as_user("start ${shipped.target} " + " ".join(services)))
        machine.wait_until_succeeds(
            "journalctl --no-pager --quiet _UID=${toString uid} | grep 'sesame audit recover'",
            timeout=60,
        )
        machine.fail("journalctl --no-pager --quiet _UID=${toString uid} | grep -F 'status=226/NAMESPACE'")
        assert machine.succeed(f"sha256sum {audit_log}") == before, "the log was changed"

    helper_service = helper_socket.removesuffix(".socket") + ".service"

    machine = restricted
    password_file(machine)

    # The host's rule requires an administrator for the audit enrollment.
    # The user is none, and the command has no terminal to ask one on. The
    # helper enrolls nothing and `sesame init` takes no other custodian in
    # its place.
    with subtest("restricted: under the host's rule the storage helper enrolls no audit history"):
        said = said_by(machine, "init --no-keybinding", "/tmp/init.out", stdin="/tmp/password", succeeds=False)
        print("restricted: the helper's journal\n" + machine.succeed(
            f"journalctl --no-pager --quiet --unit={helper_service}"
        ))
        assert "the storage helper did not enroll this installation's audit history" in said, said
        assert "Audit trust recorded" not in said, said
        machine.fail(f"test -e /home/{user}/.config/pds/audit.installation")
        machine.fail(f"test -e /home/{user}/.config/pds/audit.custody.seed")
        check = custody(machine)
        assert check["status"] == "warn", check

    machine = keyring
    password_file(machine)

    # `sesame init` on a machine with the storage helper and no rule of the
    # host's: the audit history is enrolled in the helper's custody over
    # its socket, under the unit and the polkit actions the package ships.
    # The user is no administrator and holds no password. The helper's
    # journal is in the test log.
    with subtest("keyring: sesame init enrolls the audit history in the storage helper's custody"):
        status, _ = machine.execute(run("init --no-keybinding", "/tmp/init.out", stdin="/tmp/password"))
        said = machine.succeed("cat /tmp/init.out")
        print(f"keyring: sesame init exited {status}\n{said}")
        print("keyring: the helper's journal\n" + machine.succeed(
            f"journalctl --no-pager --quiet --unit={helper_service}"
        ))
        assert status == 0, said
        assert "Audit history enrolled with the storage helper" in said, said
        assert "Setup complete" in said, said
        check = custody(machine)
        assert (check["status"], check["value"]) == (
            "pass", "holder=helper witness=journal floor=prefer"
        ), check

    # The whole factor against a real Secret Service: the key-encryption
    # key stored in it, the vault's master key wrapped under it, and the
    # enrollment proved by unlocking with it before it is recorded.
    with subtest("keyring: the platform keyring factor is enrolled in the session's Secret Service and is ready"):
        said = said_by(machine, "keyring enroll", "/tmp/enroll.out", stdin="/tmp/password")
        assert "Platform keyring enrollment created and verified for vault 'default'" in said, said
        report = sesame(machine, "keyring status --json", "/tmp/keyring.json")
        assert report["store"] == {
            "vendor": "freedesktop Secret Service (oo7)",
            "persistence": "until-delete",
        }, report
        vault = report["vaults"][0]
        assert vault["ready"] and vault["kek"] == {"state": "present"}, vault

    # The same command under a locked-memory limit of zero and under the
    # user manager's own. However this kernel holds a secret mapping to the
    # limit, the refusal is an error the command reports before it exits,
    # which a process killed by a signal does not.
    with subtest("keyring: a secure allocation the locked-memory limit refuses is an error the command reports"):
        machine.succeed("echo 'vm-secret-value' | install -m 0600 -o ${user} /dev/stdin /tmp/value")
        said = said_by(
            machine, "secret set -p default vm-probe", "/tmp/refused.out",
            stdin="/tmp/value", properties=["LimitMEMLOCK=0"], succeeds=False,
        )
        assert "the locked-memory limit has no room" in said, said
        assert "RLIMIT_MEMLOCK is 0 bytes" in said, said
        said = said_by(machine, "secret set -p default vm-probe", "/tmp/stored.out", stdin="/tmp/value")
        assert "Secret 'vm-probe' stored in profile 'default'." in said, said

    # The profile daemon keeps one audit custody connection for its life.
    # The helper closes a connection that asks nothing for at least its
    # idle bound: the close is the helper's to state, and it has been seen
    # tens of seconds past the bound. The machine records nothing until
    # the helper counts the close. The daemon's end still states the
    # connection held, which is all it knows. Its next audit record finds
    # the connection closed, is committed over a new one, and the daemon
    # runs on as the same process. A daemon that took the closed
    # connection for a failed commit would exit and end every session of
    # the bus.
    with subtest("keyring: an audit record is committed after the helper closed the idle custody connection"):
        served = account_unit("sesame-daemon-profile")
        state = f"systemctl show --property=MainPID --property=NRestarts {served}"
        before = machine.succeed(state)
        links = connections(machine)
        assert "holder=helper state=held " in links["connection.custody"]["value"], links
        assert " idle-closed=0 " in links["connection.helper"]["value"], links
        stated = re.search(r" idle-bound=(\d+)s", links["connection.helper"]["value"])
        assert stated is not None, links
        bound = int(stated.group(1))
        machine.sleep(bound)
        machine.wait_until_succeeds(
            run("status --doctor connection --output json", "/tmp/idle.json")
            + " && grep -E 'idle-closed=[1-9]' /tmp/idle.json",
            timeout=bound,
        )
        links = connections(machine)
        assert links["connection.custody"]["status"] == "pass", links
        assert "holder=helper state=held " in links["connection.custody"]["value"], links
        assert "its idle bound or longer" in links["connection.custody"]["description"], links
        said = said_by(machine, "secret set -p default vm-reconnect", "/tmp/reconnect.out", stdin="/tmp/value")
        assert "Secret 'vm-reconnect' stored in profile 'default'." in said, said
        machine.wait_until_succeeds(
            f"journalctl --no-pager --quiet --unit={served}"
            " | grep -F 'the storage helper closed the audit custody connection'",
            timeout=30,
        )
        assert machine.succeed(state) == before, "the profile daemon did not run on"
        machine.succeed(f"systemctl is-active {served}")
        # The daemon states the connection it found closed and the one it
        # holds now.
        links = connections(machine)
        held = links["connection.custody"]
        assert held["status"] == "pass", held
        assert "holder=helper state=held " in held["value"], held
        assert re.search(r" reopened=[1-9]", held["value"]), held
        assert " failed=0 " in held["value"], held
        assert links["connection.witness"]["status"] == "pass", links
        assert links["connection.helper"]["status"] == "pass", links
        assert links["connection.service_manager"]["status"] == "pass", links

    # The profile daemon does not start without its audit trust. Its start
    # as a service of the system's manager fails, and the unit of that
    # failed start is not left loaded: with the trust back, the next start
    # of the same unit name is accepted and the daemon runs. A reference
    # the helper kept on the failed unit would have the manager refuse that
    # start with UnitExists until the helper was restarted.
    with subtest("keyring: a daemon whose start failed starts again once its cause is gone"):
        trust = f"/home/{user}/.config/pds/audit.installation"
        served = account_unit("sesame-daemon-profile")
        machine.succeed(as_user("stop ${shipped.target} " + " ".join(services)))
        machine.wait_until_fails(f"systemctl is-active {served}", timeout=30)
        machine.succeed(f"mv {trust} {trust}.aside")
        machine.fail(as_user("start open-sesame-profile.service"))
        machine.wait_until_succeeds(
            f"journalctl --no-pager --quiet --unit={served} | grep -F 'the audit installation trust is not provisioned'",
            timeout=30,
        )
        machine.succeed(f"mv {trust}.aside {trust}")
        machine.succeed(as_user("stop open-sesame-profile.service"))
        machine.succeed(as_user("reset-failed open-sesame-profile.service"))
        status, _ = machine.execute(as_user("start ${shipped.target} " + " ".join(services)))
        print("keyring: the helper's journal after the failed start\n" + machine.succeed(
            f"journalctl --no-pager --quiet --unit={helper_service}"
        ))
        assert status == 0, "the daemons did not start after a failed start"
        machine.succeed(f"systemctl is-active {served}")
        machine.fail(f"journalctl --no-pager --quiet --unit={helper_service} | grep -F 'UnitExists'")

    machine = helperlessRequire
    password_file(machine)

    with subtest("helperlessRequire: the policy is root's regular file, which every daemon reads"):
        kind = machine.succeed(f"stat -c '%U %a %F' {policy_file}").strip()
        assert kind == "root 644 regular file", kind
        directory = machine.succeed("stat -c '%U %a %F' /etc/pds").strip()
        assert directory == "root 755 directory", directory

    with subtest("helperlessRequire: the floor refuses the account's custody, naming the policy and the remedy"):
        check = custody(machine)
        assert check["status"] == "warn", check
        said = said_by(machine, "init --no-keybinding", "/tmp/init.out", stdin="/tmp/password", succeeds=False)
        assert f"Policy: [global.audit] custody=require. Source: {policy_file}." in said, said
        assert "sesame audit adopt-helper" in said, said
        machine.fail(f"test -e /home/{user}/.config/pds/audit.installation")
        machine.fail(f"test -e /home/{user}/.config/pds/audit.custody.seed")
  '';
}
