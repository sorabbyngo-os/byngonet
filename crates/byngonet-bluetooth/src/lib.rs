#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(target_os = "linux"))]
compile_error!("byngonet-bluetooth currently supports Linux only");

pub mod l2cap;

pub mod hci;
