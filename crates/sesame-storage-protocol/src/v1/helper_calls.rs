macro_rules! helper_calls {
    (@gate Negotiate []) => { None };
    (@gate Negotiate [$cap:ident]) => { compile_error!("negotiation cannot require a capability") };
    (@gate $operation:ident []) => { compile_error!("only negotiation may omit a capability") };
    (@gate $operation:ident [$cap:ident]) => { Some(HelperCapability::$cap) };
    ($($calls:tt)+) => { paired_calls! { $($calls)+ } };
}
