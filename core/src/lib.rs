//! Chain’s shared end-to-end encryption core.
//!
//! Every Chain client (iOS, Android, Mac, Windows) links this crate, so all of
//! them run the same encryption code. The relay server never sees plaintext.
//!
//! Three layers:
//! - [`account`]: a long-lived *account key* per person. It signs a
//!   certificate for each of that person’s devices, so other clients can tell a
//!   real new device from one the server slipped in.
//! - [`mls`]: MLS (RFC 9420) groups via OpenMLS. One group per conversation;
//!   every device of every member is a leaf.
//! - [`recovery`]: the 24-word recovery key, and sealing/opening of the
//!   encrypted backup that restores an account on a new device.

uniffi::setup_scaffolding!();

pub mod account;
pub mod error;
pub mod mls;
pub mod recovery;
pub mod store;

pub use account::{AccountKey, DeviceCertificate};
pub use error::ChainError;
pub use mls::{ChainDevice, CommitBundle, ProcessedEvent};
