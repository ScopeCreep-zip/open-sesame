use sesame_storage_protocol::v1::{HelperCall, InspectRequest, StatusResponse};

fn main() {
    fn accepts_status<T: HelperCall<Response = StatusResponse>>() {}
    accepts_status::<InspectRequest>();
}
