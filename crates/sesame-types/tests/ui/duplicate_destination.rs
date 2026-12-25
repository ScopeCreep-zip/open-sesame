#[macro_use]
#[path = "../../src/v1/events/served_by.rs"]
mod served_by;
use sesame_types::v1::Daemon;

served_by!(@destinations Profile, Secrets, Wm, Launcher, Clipboard, Input, Snippets, Wm);

fn main() {}
