pub(crate) mod hash;
mod session;

pub use hash::{PasswordAlgorithm, PasswordHash, generate_hash};
pub(crate) use session::challenges;
#[cfg(feature = "fuzzing")]
pub use session::fuzz_basic_header;
pub(crate) use session::{AuthenticationError, ConnectionSession, PasswordVerifier};

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthenticationSettings {
    pub max_pending_connections: usize,
    pub max_concurrent_verifications: usize,
}

impl Default for AuthenticationSettings {
    fn default() -> Self {
        Self {
            max_pending_connections: 128,
            max_concurrent_verifications: 4,
        }
    }
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_lease(mut bytes: &[u8]) {
    use crate::authorization::AuthorizationToken;

    let _ = AuthorizationToken::parse(bytes, 1024);
    let frame = bytes;
    if let Ok(lease) = futures::executor::block_on(AuthorizationToken::read_lease(&mut bytes, 1024))
    {
        let len = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
        assert_eq!(lease.token().as_bytes(), &frame[2..2 + len]);
        assert_eq!(bytes, &frame[2 + len..]);
    }
}
