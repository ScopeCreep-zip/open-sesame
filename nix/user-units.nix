# Returns the one target and the services of a package's passthru.userUnits.
# Each service's [Install] section names that target in WantedBy=. The module
# checks compare the generated links against each unit's [Install] section.
{ lib }:
pkg:
let
  targets = lib.filter (lib.hasSuffix ".target") pkg.passthru.userUnits;
in
assert lib.assertMsg (lib.length targets == 1) "${pkg.name} ships one user target";
{
  target = lib.head targets;
  services = lib.filter (lib.hasSuffix ".service") pkg.passthru.userUnits;
}
