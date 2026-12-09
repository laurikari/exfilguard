pub(crate) mod admission;
pub mod allow_log;
pub mod cache;
pub mod connect;
pub mod forward_error;
pub mod forward_limits;
pub mod headers;
pub mod http;
pub mod http2;
pub mod listener;
pub mod policy_eval;
pub mod policy_response;
pub mod request;
pub(crate) mod request_audit;
pub mod request_pipeline;
mod resolver;
pub mod upstream;

use anyhow::Result;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

pub(crate) use self::resolver::{
    UpstreamResolver, configured_upstream_resolver, permissive_test_upstream_resolver,
};
use crate::authorization::AuthorizationServices;
use crate::{policy::matcher::PolicySnapshot, settings::Settings, tls::issuer::TlsIssuer};
use rustls::client::ClientConfig;

#[derive(Clone)]
pub struct PolicyStore {
    rx: watch::Receiver<PolicySnapshot>,
}

impl PolicyStore {
    pub fn new(rx: watch::Receiver<PolicySnapshot>) -> Self {
        Self { rx }
    }

    pub fn snapshot(&self) -> PolicySnapshot {
        self.rx.borrow().clone()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<PolicySnapshot> {
        self.rx.clone()
    }
}

#[derive(Clone)]
pub struct AppContext {
    pub settings: Arc<Settings>,
    pub policies: PolicyStore,
    pub tls: Arc<TlsContext>,
    pub cache: Option<Arc<cache::HttpCache>>,
    pub(crate) authorization: Option<Arc<AuthorizationServices>>,
    pub(crate) request_audit: Option<Arc<request_audit::RequestAudit>>,
    pub(crate) proxy_tls: Option<Arc<crate::tls::proxy::ProxyTls>>,
    pub(crate) password_verifier: Arc<crate::authentication::PasswordVerifier>,
    client_connections: Arc<admission::ClientConnectionLimiter>,
    pub(crate) http2_windows: Arc<http2::window::Budget>,
    proxy_protocol_pending_connections: Arc<Semaphore>,
    upstream_resolver: Arc<dyn UpstreamResolver>,
}

impl AppContext {
    pub async fn new(
        settings: Arc<Settings>,
        policies: PolicyStore,
        tls: Arc<TlsContext>,
        cache: Option<Arc<cache::HttpCache>>,
    ) -> Result<Self> {
        settings.validate()?;
        settings.load_runtime_config()?;
        let vault = crate::build_vault_client(settings.vault.as_ref())?;
        let proxy_tls = match &settings.proxy_tls {
            Some(source) => Some(crate::tls::proxy::ProxyTls::new(source, vault.clone()).await?),
            None => None,
        };
        let authorization = if let Some(authorization) = &settings.authorization {
            Some(Arc::new(
                AuthorizationServices::new(authorization, vault).await?,
            ))
        } else {
            None
        };
        Ok(Self::from_preflight(
            settings,
            policies,
            tls,
            cache,
            authorization,
            proxy_tls,
        ))
    }

    pub(crate) fn from_preflight(
        settings: Arc<Settings>,
        policies: PolicyStore,
        tls: Arc<TlsContext>,
        cache: Option<Arc<cache::HttpCache>>,
        authorization: Option<Arc<AuthorizationServices>>,
        proxy_tls: Option<Arc<crate::tls::proxy::ProxyTls>>,
    ) -> Self {
        let proxy_protocol_pending_connections = Arc::new(Semaphore::new(
            settings.proxy_protocol_max_pending_connections,
        ));
        let upstream_resolver =
            configured_upstream_resolver(&settings.allow_private_upstream_cidrs);
        Self {
            password_verifier: Arc::new(crate::authentication::PasswordVerifier::new(
                &settings.authentication,
            )),
            http2_windows: http2::window::Budget::new(&settings),
            request_audit: settings
                .request_audit
                .as_ref()
                .map(|config| Arc::new(request_audit::RequestAudit::new(config.clone()))),
            settings,
            policies,
            tls,
            cache,
            authorization,
            proxy_tls,
            client_connections: Arc::new(admission::ClientConnectionLimiter::default()),
            proxy_protocol_pending_connections,
            upstream_resolver,
        }
    }

    pub(crate) fn with_upstream_resolver(
        mut self,
        upstream_resolver: Arc<dyn UpstreamResolver>,
    ) -> Self {
        self.upstream_resolver = upstream_resolver;
        self
    }

    #[doc(hidden)]
    pub fn with_permissive_test_upstream_resolver(self) -> Self {
        self.with_upstream_resolver(permissive_test_upstream_resolver())
    }

    pub(crate) fn upstream_resolver(&self) -> &dyn UpstreamResolver {
        self.upstream_resolver.as_ref()
    }

    pub(crate) fn client_connections(&self) -> &Arc<admission::ClientConnectionLimiter> {
        &self.client_connections
    }

    pub(crate) fn try_acquire_proxy_protocol_pending(&self) -> Option<OwnedSemaphorePermit> {
        self.proxy_protocol_pending_connections
            .clone()
            .try_acquire_owned()
            .ok()
    }
}

#[derive(Clone)]
pub struct TlsContext {
    pub issuer: Arc<TlsIssuer>,
    pub client_http1: Arc<ClientConfig>,
    pub client_http2: Arc<ClientConfig>,
}

impl TlsContext {
    pub fn new(
        issuer: Arc<TlsIssuer>,
        client_http1: Arc<ClientConfig>,
        client_http2: Arc<ClientConfig>,
    ) -> Self {
        Self {
            issuer,
            client_http1,
            client_http2,
        }
    }
}

pub async fn run(app: AppContext) -> Result<()> {
    listener::start_listener(app).await
}
