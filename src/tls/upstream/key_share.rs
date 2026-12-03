use rustls::{
    Error, NamedGroup, ProtocolVersion, SupportedProtocolVersion,
    crypto::{
        ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
        aws_lc_rs::kx_group,
    },
    ffdhe_groups::FfdheGroup,
};

/// Send the AWS-LC hybrid share as a single offer. Some origins prefer any
/// ready key share to requesting a mutually supported hybrid in a second flight.
pub(super) static INITIAL_GROUP: &dyn SupportedKxGroup =
    &SingleShareGroup(kx_group::X25519MLKEM768);

#[derive(Debug)]
struct SingleShareGroup(&'static dyn SupportedKxGroup);

impl SupportedKxGroup for SingleShareGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(SingleShare(self.0.start()?)))
    }

    fn start_and_complete(&self, peer_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        self.0.start_and_complete(peer_key)
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.0.usable_for_version(version)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }
}

struct SingleShare(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for SingleShare {
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        None
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }

    fn complete(self: Box<Self>, peer_key: &[u8]) -> Result<SharedSecret, Error> {
        self.0.complete(peer_key)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_key: &[u8],
        version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        self.0.complete_for_tls_version(peer_key, version)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }
}
