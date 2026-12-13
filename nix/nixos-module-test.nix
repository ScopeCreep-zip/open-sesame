# Boots NixOS machines with the user daemons enabled and checks each running
# system for a lingering user.
#
# Machines:
#   - baseline: the kernel's defaults, the storage helper.
#   - noUserNamespaces: user.max_user_namespaces = 0.
#   - noIoUring: kernel.io_uring_disabled = 2.
#   - helperless: no storage helper. The account keeps its own audit
#     checkpoints and the system journal witnesses them.
#   - keyring: gnome-keyring in the user's session, its login keyring
#     unlocked. `sesame init` enrolls the audit history in the storage
#     helper's custody under the package's polkit actions and no rule of
#     the host's, `platform.credential_store` passes, and the platform
#     keyring factor is enrolled and reported ready.
#   - restricted: the storage helper, and a polkit rule of the host's that
#     requires an administrator for the audit enrollment action.
#   - helperlessRequire: no storage helper, and a system policy whose audit
#     custody floor is `require`.
#
# On every machine:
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
#     service's daemon in session with the process posture the machine sets:
#     the user namespace, the transport's I/O, and the custody home.
#   - `sesame status --doctor sandbox,platform --output json` reports the
#     process checks and `platform.user_namespaces` with the verdicts the
#     machine sets.
#   - `sesame status --doctor audit --output json` reports `audit.custody`
#     with the holder, the witness and the floor the machine sets.
#   - `sesame status --doctor --output json`, every category, is printed to
#     the test log whole, each check that does not pass on a line of its own.
#     Its `mem.lock_limit` passes at the locked memory the configuration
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
# it from inside its user namespace, `sesame init` refuses at the audit step
# naming the policy file, and no audit trust is recorded.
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
    # The helper asks polkit for every enrollment, so a rule of the host's
    # decides it before the package's default does.
    restricted = {
      imports = [ common ];
      security.polkit.extraConfig = ''
        polkit.addRule(function(action, subject) {
          if (action.id == "${headlessPkg.passthru.auditEnrollmentAction}") {
            return polkit.Result.AUTH_ADMIN;
          }
        });
      '';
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
    helper_socket = "${headlessPkg.passthru.helperSocketUnit}"
    policy_file = "${policyFile}"

    private = {"Private": {"mapped": 1}}
    defaults = {
        "user_namespace": private,
        "transport_io": "Ring",
        "process_check": "pass",
        "user_namespaces_check": "pass",
        "helper": True,
        "floor": "prefer (the default)",
        "credential_store": ("warn", "none reachable"),
    }

    # The posture each machine sets, and the doctor's verdicts on it.
    expected = {
        baseline: defaults,
        noUserNamespaces: defaults | {
            "user_namespace": "Initial",
            "process_check": "warn",
            "user_namespaces_check": "warn",
        },
        noIoUring: defaults | {"transport_io": "Blocking"},
        helperless: defaults | {"helper": False},
        keyring: defaults | {
            "credential_store": ("pass", "freedesktop Secret Service (oo7) (credentials last until-delete)"),
        },
        helperlessRequire: defaults | {
            "helper": False,
            "floor": f"require (set by {policy_file})",
        },
        restricted: defaults,
    }

    def as_user(command):
        return f"systemctl --user --machine={user}@ {command}"

    def run(arguments, output, stdin=None, properties=()):
        source = f"--property=StandardInput=file:{stdin} " if stdin else ""
        source += "".join(f"--property={each} " for each in properties)
        return (
            f"systemd-run --user --machine={user}@ --wait --collect --quiet {source}"
            f"--property=StandardOutput=file:{output} --property=StandardError=file:{output} "
            f"${sesame} {arguments}"
        )

    def sesame(machine, arguments, output):
        machine.succeed(run(arguments, output))
        return json.loads(machine.succeed(f"cat {output}"))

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

    # The machines the subtests after the common ones run on.
    kept = {helperless, restricted, keyring, helperlessRequire}

    # Each machine starts at its first command and boots alone. The driver
    # allows a machine 300 seconds from that command to its root shell,
    # which seven machines booting at once on an emulated processor do not
    # each meet.
    for machine, posture in expected.items():
        machine.wait_for_unit("multi-user.target")
        if posture["helper"]:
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
            store = [c for c in doctor["checks"] if c["id"] == "platform.credential_store"]
            assert [(c["status"], c["value"]) for c in store] == [posture["credential_store"]], store

        with subtest(f"{machine.name}: the whole doctor report is in the log, and every daemon holds the locked memory asked for"):
            report = sesame(machine, "status --doctor --output json", "/tmp/doctor-all.json")
            print(f"{machine.name}: doctor report\n{json.dumps(report, indent=2)}")
            for check in report["checks"]:
                if check["status"] != "pass":
                    print(f"{machine.name}: {check['status']} {check['id']}: {check['value']} ({check['description']})")
            locked = [check for check in report["checks"] if check["id"] == "mem.lock_limit"]
            assert [(c["status"], c["value"]) for c in locked] == [("pass", "at least 67108864 bytes")], locked
            # What each daemon logged from its start: its limits, its secure
            # memory, its sandbox, and each connection's setup.
            print(f"{machine.name}: the user's journal\n" + machine.succeed(
                "journalctl --no-pager --quiet --output=short-monotonic _UID=${toString uid}"
            ))

        with subtest(f"{machine.name}: before sesame init no custody is recorded, under the machine's floor"):
            check = custody(machine)
            assert check["status"] == "warn", check
            assert check["value"] == f"holder=none witness=journal floor={posture['floor']}", check

        if machine not in kept:
            machine.shutdown()

    machine = helperless
    password_file(machine)

    with subtest("helperless: sesame init records the trust from the account's own custody"):
        said = said_by(machine, "init --no-keybinding", "/tmp/init.out", stdin="/tmp/password")
        assert "Audit trust recorded from this account's own custody" in said, said
        assert "Setup complete" in said, said
        check = custody(machine)
        assert check["status"] == "warn", check
        assert check["value"] == "holder=account witness=journal floor=prefer (the default)", check
        for file, mode in [("audit.custody.seed", "600"), ("audit.checkpoints.jsonl", "600")]:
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
        assert "not detected" in said, said

    # The account's own files rewritten by the account: the last checkpoint
    # is removed from its journal, which the account's custody alone does
    # not detect. The system journal holds that checkpoint, so the history
    # no longer holds to its witness.
    with subtest("helperless: a history rolled back in the account's own files does not hold to the journal's witness"):
        journal = f"/home/{user}/.config/pds/audit.checkpoints.jsonl"
        machine.succeed(as_user("stop ${shipped.target} " + " ".join(services)))
        machine.succeed(f"sed -i '$ d' {journal}")
        machine.wait_until_fails(run("audit verify", "/tmp/rolled-back.out"), timeout=30)
        said = machine.succeed("cat /tmp/rolled-back.out")
        assert "the history was rolled back" in said, said

    # The log now runs past the checkpoint the account keeps. The profile
    # daemon removes nothing on its own word, and the recovery command
    # refuses a history its witness contradicts.
    with subtest("helperless: neither the daemon nor the recovery command truncates a rolled-back history"):
        audit_log = f"/home/{user}/.config/pds/audit.jsonl"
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
        machine.fail(f"test -e /home/{user}/.config/pds/audit.installation.json")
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
        assert "Audit history enrolled in the storage helper's custody" in said, said
        assert "Setup complete" in said, said
        check = custody(machine)
        assert (check["status"], check["value"]) == (
            "pass", "holder=helper witness=journal floor=prefer (the default)"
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
        assert f"custody = \"require\" (set by {policy_file})" in said, said
        assert "sesame audit adopt-helper" in said, said
        machine.fail(f"test -e /home/{user}/.config/pds/audit.installation.json")
        machine.fail(f"test -e /home/{user}/.config/pds/audit.custody.seed")
  '';
}
