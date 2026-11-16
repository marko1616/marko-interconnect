use marko_interconnect_dispatcher_client::contracts::*;
struct Fake;
impl BundleVerification for Fake {
    type Canonical = ();
    fn check_contract(_: Bundle<Received>, _: &Settings) -> Result<Bundle<ContractChecked>> { todo!() }
    fn canonicalize(_: Bundle<ContractChecked>) -> Result<()> { todo!() }
    fn verify_digest(_: ()) -> Result<Bundle<Verified>> { todo!() }
}
