//! Architecture only. Opaque representations + sealed operation signatures.
mod cli;
mod types;
pub use cli::{Action, Args};
mod sealed;
mod traits;
pub use traits::*;
pub use types::*;
// The implementation subtree is the trusted constructor boundary. Its files live
// separately; ordinary application modules cannot access contract representations.
#[path = "../implementation/mod.rs"]
mod implementation;
