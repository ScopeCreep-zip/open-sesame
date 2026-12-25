#[derive(Debug, thiserror::Error)]
#[error("nil identifier")]
pub struct Nil;
sesame_types::v1_uuid_identifier!(Observed, reject(Nil), observed, bare);

fn main() {
    let _: Observed = uuid::Uuid::nil().into();
}
