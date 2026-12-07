use marko_interconnect_dispatcher_client::v1::desktop::{Preferences,Mode,VerifiedPreferences};
fn main(){let _=VerifiedPreferences(Preferences{profile:"anything".into(),mode:Mode::Capture,uplink:"tun0".into()});}
