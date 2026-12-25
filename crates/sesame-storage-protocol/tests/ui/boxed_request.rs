use sesame_storage_protocol::v1::{AuditCustodyRequest, HelperCall};

fn main() {
    fn request<T: HelperCall>() {}
    request::<Box<AuditCustodyRequest>>();
}
