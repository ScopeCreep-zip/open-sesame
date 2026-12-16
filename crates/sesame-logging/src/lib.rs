//! The tracing subscriber of every Open Sesame process: the daemons, the
//! command line, the storage helper and the mounter install the one this
//! crate builds.
#![forbid(unsafe_code)]

pub mod v1;
