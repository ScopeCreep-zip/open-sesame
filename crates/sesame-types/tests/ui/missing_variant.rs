#[macro_use]
#[path = "../../src/v1/events/named_and_redacted.rs"]
mod named_and_redacted;

pub enum Message {
    Read,
    Write,
}
named_and_redacted!(@describe Message as Operation {} { Read });

fn main() {}
