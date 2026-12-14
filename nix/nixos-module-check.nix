# Evaluates the NixOS module in a minimal system with the storage helper and
# the user daemons enabled, and checks the result against the package.
#
# The system checks:
#   - sockets.target wants the package's socket unit.
#   - The package's one system service starts the package's helper from the
#     store.
#   - The package is a systemd package and a tmpfiles package of the system.
#   - The package ships its tmpfiles configuration and its polkit actions.
#   - Polkit is enabled.
#   - A policy that is set is root's 0644 file, copied and not linked; an
#     empty policy writes no file.
#   - With the storage helper disabled, the package's units are still
#     installed, and the helper's socket is not wanted and its tmpfiles not
#     applied.
#   - The module writes no polkit rule for the package: a rule is the
#     host's.
#   - The package's polkit actions grant the audit enrollment action and
#     the service action for every session class, and grant no other action
#     of the package without an administrator.
#
# The user-unit checks, against the generated /etc/systemd/user:
#   - Each user unit is the package's file.
#   - The module's drop-in for each user unit is empty.
#   - Each user unit is wanted by exactly the targets its [Install] section
#     names in WantedBy=.
#   - The enabled user units are the units the package's user preset enables.
#   - The user tmpfiles rules create the directories the user units grant.
{
  lib,
  runCommand,
  nixpkgs,
  module,
  headlessPkg,
  system,
}:

let
  evaluate =
    settings:
    (nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        module
        {
          boot.isContainer = true;
          system.stateVersion = "26.11";
          services.open-sesame = lib.recursiveUpdate {
            enable = true;
            package = headlessPkg;
            userDaemons.enable = true;
          } settings;
        }
      ];
    }).config;
  evaluated = evaluate { policy.global.audit.custody = "require"; };
  helperless = evaluate { storageHelper.enable = false; };
  grantedActions = headlessPkg.passthru.grantedActions;
  grantedCount = toString (lib.length grantedActions);
  # The helper's domain: its socket unit is `<domain>.workspace-helper.socket`.
  domain = lib.removeSuffix ".workspace-helper.socket" socket;
  policy = evaluated.environment.etc."pds/policy.toml";
  socket = headlessPkg.passthru.helperSocketUnit;
  socketName = lib.removeSuffix ".socket" socket;
  userUnitsDir = evaluated.environment.etc."systemd/user".source;
  userPreset = "${headlessPkg}/lib/systemd/user-preset/${headlessPkg.passthru.userPreset}";
  shippedCount = toString (lib.length headlessPkg.passthru.userUnits);
  grantedDirectories = [
    "d %t/pds 0700 - - -"
    "d %h/.config/pds 0700 - - -"
    "d %C/open-sesame 0700 - - -"
  ];
in
assert lib.assertMsg (builtins.elem "sockets.target"
  evaluated.systemd.sockets.${socketName}.wantedBy
) "the module does not want ${socket} from sockets.target";
assert lib.assertMsg (builtins.elem headlessPkg evaluated.systemd.packages)
  "the package is not a systemd package of the system";
assert lib.assertMsg (builtins.elem headlessPkg evaluated.systemd.tmpfiles.packages)
  "the package is not a tmpfiles package of the system";
assert lib.assertMsg evaluated.security.polkit.enable "polkit is not enabled";
assert lib.assertMsg (policy.mode == "0644" && policy.uid == 0)
  "the system policy is not root's regular 0644 file: environment.etc links an entry without a mode";
assert lib.assertMsg (
  !(helperless.environment.etc ? "pds/policy.toml")
) "an empty policy writes a policy file";
assert lib.assertMsg (builtins.elem headlessPkg helperless.systemd.packages)
  "without the storage helper the package's user units are not installed";
assert lib.assertMsg (
  !(builtins.elem "sockets.target" helperless.systemd.sockets.${socketName}.wantedBy or [ ])
  && !(builtins.elem headlessPkg helperless.systemd.tmpfiles.packages)
) "with the storage helper disabled its socket is still wanted or its tmpfiles still applied";
assert lib.assertMsg (lib.all (
  rule: builtins.elem rule evaluated.systemd.user.tmpfiles.rules
) grantedDirectories) "the user tmpfiles rules do not create the directories the user units grant";
assert lib.assertMsg (
  !(lib.hasInfix domain evaluated.security.polkit.extraConfig)
) "the module writes a polkit rule for the package";
runCommand "open-sesame-nixos-module-check" { } ''
  set -euo pipefail
  fail() { echo "nixos module: $*" >&2; exit 1; }
  units=${headlessPkg}/lib/systemd/system
  [ -f "$units/${socket}" ] || fail "${socket} is not a file of the package"
  service=$(ls "$units"/*.service)
  [ "$(wc -l <<<"$service")" -eq 1 ] || fail "the package ships $(wc -l <<<"$service") system services"
  grep -q "^ExecStart=${headlessPkg}/bin/sesame-storage-helper$" "$service" \
    || fail "$service does not start the package's helper"
  ls ${headlessPkg}/lib/tmpfiles.d/*.conf >/dev/null || fail "no tmpfiles configuration"
  ls ${headlessPkg}/share/polkit-1/actions/*.policy >/dev/null || fail "no polkit actions"
  for action in ${lib.concatStringsSep " " grantedActions}; do
    granted=$(sed -n "/<action id=\"$action\">/,/<\/action>/p" ${headlessPkg}/share/polkit-1/actions/*.policy)
    [ -n "$granted" ] || fail "the polkit actions hold no $action"
    for class in allow_any allow_inactive allow_active; do
      grep -q "<$class>yes</$class>" <<<"$granted" \
        || fail "$action is not granted for $class"
    done
  done
  for class in allow_any allow_inactive allow_active; do
    [ "$(grep -c "<$class>yes</$class>" ${headlessPkg}/share/polkit-1/actions/*.policy)" -eq ${grantedCount} ] \
      || fail "an action other than ${lib.concatStringsSep ", " grantedActions} is granted for $class without an administrator"
  done

  generated=${userUnitsDir}
  shipped=0
  enabled=""
  for unit_file in ${headlessPkg}/lib/systemd/user/*; do
    unit=''${unit_file##*/}
    shipped=$((shipped + 1))
    [ "$(readlink -f "$generated/$unit")" = "$(readlink -f "$unit_file")" ] \
      || fail "/etc/systemd/user/$unit is not the package's $unit"
    dropin="$generated/$unit.d/overrides.conf"
    [ -e "$dropin" ] || fail "$unit has no drop-in from the module"
    [ ! -s "$dropin" ] || fail "the module's drop-in for $unit states directives: $(cat "$dropin")"
    wanted_by=$(sed -n '/^\[Install\]/,/^\[/{s/^WantedBy=//p}' "$unit_file" | tr ' ' '\n' | sed '/^$/d' | sort)
    [ -n "$wanted_by" ] || fail "$unit names no WantedBy= in its [Install] section"
    linked=$(cd "$generated" && for link in *.wants/"$unit"; do
      if [ -L "$link" ]; then echo "''${link%%.wants/*}"; fi
    done | sort)
    [ "$linked" = "$wanted_by" ] \
      || fail "$unit is wanted by [$linked] but its [Install] section names [$wanted_by]"
    enabled="$enabled$unit"$'\n'
  done
  [ "$shipped" -eq ${shippedCount} ] \
    || fail "the package ships $shipped user units but passthru.userUnits names ${shippedCount}"

  preset_enabled=$(sed -n 's/^enable[[:space:]]\+//p' ${userPreset} | sort)
  module_enabled=$(sed '/^$/d' <<<"$enabled" | sort)
  [ "$module_enabled" = "$preset_enabled" ] \
    || fail "the module enables [$module_enabled] but ${userPreset} enables [$preset_enabled]"

  grep -q '^custody = "require"$' ${policy.source} \
    || fail "the policy file does not state the configured floor: $(cat ${policy.source})"

  echo "user units: $shipped held to their [Install] sections and to ${userPreset}"
  touch "$out"
''
