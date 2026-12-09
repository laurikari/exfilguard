use std::net::IpAddr;
use std::sync::Arc;

use http::{Method, StatusCode};
use ipnet::IpNet;

pub const DEFAULT_CLIENT_MAX_CONNECTIONS: usize = 1024;

#[derive(Debug, Clone)]
pub struct Config {
    pub clients: Vec<Client>,
    pub policies: Vec<Policy>,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub name: Arc<str>,
    pub selector: ClientSelector,
    pub policies: Arc<[Arc<str>]>,
    pub authorization_service: Option<Arc<str>>,
    pub password_hash: Option<crate::authentication::PasswordHash>,
    pub credential_limits: Arc<[CredentialLimit]>,
    pub max_connections: usize,
}

#[derive(Debug, Clone)]
pub struct CredentialLimit {
    pub credential_reference: Arc<str>,
    pub origin_scope: UrlPattern,
    pub query_present: Option<bool>,
    pub protected_headers: Arc<[Arc<str>]>,
    pub body_access: BodyAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyAccess {
    #[default]
    None,
    BoundedPayload,
}

#[derive(Debug, Clone)]
pub enum ClientSelector {
    Ip(IpAddr),
    Cidr(IpNet),
    Fallback,
}

impl ClientSelector {
    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        let addr = crate::util::normalize_mapped_ip(addr);
        match self {
            Self::Ip(ip) => *ip == addr,
            Self::Cidr(net) => net.contains(&addr),
            Self::Fallback => true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub name: Arc<str>,
    pub rules: Arc<[Rule]>,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: Arc<str>,
    pub action: RuleAction,
    pub methods: MethodMatch,
    pub url_pattern: Option<UrlPattern>,
    pub query_present: Option<bool>,
    pub https_mode: HttpsMode,
    pub allow_websocket: bool,
    pub cache: Option<CacheConfig>,
}

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub force_cache_duration: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum RuleAction {
    Allow,
    Deny {
        status: StatusCode,
        reason: Option<Arc<str>>,
        body: Option<Arc<str>>,
    },
}

#[derive(Debug, Clone)]
pub enum MethodMatch {
    Any,
    List(Vec<Method>),
}

#[derive(Debug, Clone)]
pub struct UrlPattern {
    pub scheme: Scheme,
    pub host: Arc<str>,
    pub port: Option<u16>,
    pub path: Option<Arc<str>>,
    /// Literal query suffix; None and Some("") are distinct.
    pub query: Option<Arc<str>>,
    pub original: Arc<str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub const fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HttpsMode {
    #[default]
    Inspect,
    Tunnel,
}

impl HttpsMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Tunnel => "tunnel",
        }
    }
}
