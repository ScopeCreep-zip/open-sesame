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
  evaluated =
    (nixpkgs.lib.nixosSystem {
      inherit system;
      modules = [
        module
        {
          boot.isContainer = true;
          system.stateVersion = "26.11";
          services.open-sesame = {
            enable = true;
            package = headlessPkg;
            userDaemons.enable = true;
          };
        }
      ];
    }).config;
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
assert lib.assertMsg (lib.all (
  rule: builtins.elem rule evaluated.systemd.user.tmpfiles.rules
) grantedDirectories) "the user tmpfiles rules do not create the directories the user units grant";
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

  echo "user units: $shipped held to their [Install] sections and to ${userPreset}"
  touch "$out"
''
