//! What every sandbar program agrees on. Nothing here does I/O, so all of it is tested without a cluster.

pub mod egress;
pub mod identity;
pub mod record;
pub mod template;

pub use egress::{Egress, Exit, NetworkConfig};
pub use identity::{Keyring, SandboxId};
pub use record::{Labels, OnTimeout, Record};
pub use template::Context;
