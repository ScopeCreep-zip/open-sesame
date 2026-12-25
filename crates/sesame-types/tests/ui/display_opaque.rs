sesame_types::v1_uuid_identifier!(Opaque, allow, random_v4, opaque);

fn main() {
    let _ = Opaque::from_random_bytes([1; 16]).to_string();
}
