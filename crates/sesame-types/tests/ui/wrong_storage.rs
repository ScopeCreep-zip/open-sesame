use sesame_types::v1::{BorrowedRequest, SecretsRequest, Serves};

fn acquire(request: &BorrowedRequest<'_>) -> SecretsRequest {
    SecretsRequest::of(request).unwrap()
}

fn main() {}
