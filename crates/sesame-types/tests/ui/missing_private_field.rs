#[macro_use]
#[path = "../../src/v1/events/named_and_redacted.rs"]
mod named_and_redacted;

pub enum Message {
    Write { key: String, value: String },
}
named_and_redacted!(@describe Message { Write { key } } {});

fn main() {}
