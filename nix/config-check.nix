# The user configuration layer (nix/config.nix), asserted at evaluation:
#
#   - `settings` and `profiles.default.wm` deep-merge, `settings` winning
#     per key, so a key binding from either survives;
#   - the default profile keeps its other tables (launch_profiles);
#   - every profile carries its name;
#   - nothing the user did not set is emitted (no compiled defaults).
{
  lib,
  runCommand,
}:

let
  userConfig = import ./config.nix { inherit lib; };
  generated = userConfig {
    settings = {
      show_title = false;
      key_bindings.v = {
        apps = [ "vivaldi" ];
        launch = "vivaldi";
      };
    };
    profiles = {
      default = {
        launch_profiles.dev.env.RUST_LOG = "debug";
        wm = {
          show_title = true;
          hint_keys = "qwer";
          key_bindings.t.apps = [ "foot" ];
        };
      };
      work.launch_profiles.corp.env.CORP_ENV = "production";
    };
  };
  default = generated.profiles.default;
  expect =
    what: actual: expected:
    lib.assertMsg (
      actual == expected
    ) "user config: ${what}: ${builtins.toJSON actual}, expected ${builtins.toJSON expected}";
in
assert expect "settings win per key" default.wm.show_title false;
assert expect "profiles.default.wm keys settings lack survive" default.wm.hint_keys "qwer";
assert expect "key bindings from both survive" (lib.attrNames default.wm.key_bindings) [
  "t"
  "v"
];
assert expect "the default profile keeps launch_profiles" default.launch_profiles.dev.env.RUST_LOG
  "debug";
assert expect "the default profile is named" default.name "default";
assert expect "other profiles are named" generated.profiles.work.name "work";
assert expect "only user-set wm keys are emitted" (lib.attrNames default.wm) [
  "hint_keys"
  "key_bindings"
  "show_title"
];
runCommand "open-sesame-user-config-check" { } "touch $out"
