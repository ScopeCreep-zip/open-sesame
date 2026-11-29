# The user configuration layer the Home Manager module writes to
# ~/.config/pds/config.toml, from its `settings` and `profiles` options.
#
# Only what the user set is emitted: the compiled defaults and the
# system policy are the daemons' lower layers, merged at load time
# (core-config's loader), so a default changed in a release reaches every
# user whose configuration does not set it.
#
# `profiles.default.wm` and `settings` (the default profile's wm table) are
# deep-merged, `settings` winning per key: a key binding set in either
# survives, and the same key in both takes `settings`. Lists replace whole.
{ lib }:
{
  settings,
  profiles,
}:
let
  defaultProfile = lib.recursiveUpdate (lib.recursiveUpdate { name = "default"; } (
    profiles.default or { }
  )) { wm = settings; };
  otherProfiles = lib.mapAttrs (name: value: lib.recursiveUpdate { inherit name; } value) (
    lib.filterAttrs (name: _: name != "default") profiles
  );
in
{
  config_version = 3;
  global = {
    default_profile = "default";
    ipc = { };
    logging = { };
  };
  profiles = otherProfiles // {
    default = defaultProfile;
  };
  crypto = { };
  agents = { };
  extensions = { };
}
