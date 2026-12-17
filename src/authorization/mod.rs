pub(crate) mod config;
mod credentials;
mod finalized;
pub(crate) mod policy;
mod service;

pub(crate) const AUTHORIZATION_SCHEME: &str = "ExfilGuard";

pub(crate) use crate::config::BodyAccess;

pub(crate) use finalized::{
    BufferedBody, FinalizationRejection, FinalizedProtocol, FinalizedRequestV1,
};
pub(crate) use policy::DelegatedAuthorization;
pub(crate) use service::{
    AuthorizationError, AuthorizationService, AuthorizationServices, AuthorizationToken,
    ResolvedAuthorizationPolicy,
};
