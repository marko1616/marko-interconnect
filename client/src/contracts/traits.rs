//! Restrictive operation contracts only: no default methods, I/O or impl blocks.
use super::{sealed, *};

/// Fixed contract -> canonical representation -> integrity stages.
/// Sealed: arbitrary external implementations cannot manufacture evidence.
pub trait BundleVerification: sealed::Algorithm {
    type Canonical;
    fn check_contract(
        input: Bundle<Received>,
        settings: &Settings,
    ) -> Result<Bundle<ContractChecked>>;
    fn canonicalize(input: Bundle<ContractChecked>) -> Result<Self::Canonical>;
    fn verify_digest(input: Self::Canonical) -> Result<Bundle<Verified>>;
}
pub trait BundleSource: sealed::Source {
    fn fetch(&self) -> Result<Bundle<Received>>;
}
pub trait Prepare: sealed::Store {
    fn stage<'a>(
        &'a self,
        core: &'a CheckedCore,
        bundle: Bundle<Verified>,
    ) -> Result<Revision<'a, Staged>>;
}
pub trait Arm<'a>: sealed::Phase {
    fn arm(self) -> Result<Revision<'a, Pending>>;
}
pub trait Start<'a>: sealed::Phase {
    fn start(self) -> Result<Revision<'a, Running>>;
}
pub trait Confirm<'a>: sealed::Phase {
    fn confirm(self) -> Result<Revision<'a, Active>>;
}
/// Sync selects validated bytes but intentionally does not claim a running process.
pub trait SelectWithoutStart: sealed::Phase {
    fn select_without_start(self) -> Result<SelectedRevision>;
}
