use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use anyhow::Result;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use exfilguard::{
    cli::LogFormat,
    config,
    policy::{self, matcher::PolicySnapshot},
    proxy::{self, AppContext, PolicyStore},
    settings::{CaSettings, ProxyProtocolMode, Settings},
    tls::{ca::CertificateAuthority, cache::CertificateCache, issuer::TlsIssuer},
};

use rustls::RootCertStore;

use super::dirs::{TestDirs, write_clients_and_policies};
use super::net::{find_free_port, wait_for_listener};
use super::tls::build_proxy_tls_configs;

fn default_test_settings(listen: SocketAddr, dirs: &TestDirs) -> Settings {
    Settings {
        listen,
        proxy_tls: None,
        relay: None,
        authentication: Default::default(),
        proxy_protocol: ProxyProtocolMode::Off,
        proxy_protocol_allowed_cidrs: None,
        allow_private_upstream_cidrs: Vec::new(),
        proxy_protocol_max_pending_connections: 1024,
        vault: None,
        ca: CaSettings::Builtin {
            dir: dirs.ca_dir.clone(),
        },
        clients: dirs.clients_path.clone(),
        clients_dir: None,
        policies: dirs.policies_path.clone(),
        policies_dir: None,
        authorization: None,
        log: LogFormat::Text,
        leaf_ttl: 3_600,
        leaf_cache_capacity: 512,
        leaf_mint_concurrency: 4,
        log_queries: false,
        dns_resolve_timeout: 2,
        upstream_connect_timeout: 5,
        tls_handshake_timeout: 10,
        request_header_timeout: 10,
        request_body_idle_timeout: 30,
        response_header_timeout: 30,
        response_body_idle_timeout: 60,
        request_total_timeout: 0,
        client_keepalive_idle_timeout: 30,
        connect_tunnel_idle_timeout: 60,
        connect_tunnel_max_lifetime: 0,
        upstream_pool_capacity: 32,
        http2_max_concurrent_streams: 100,
        http2_stream_window_size: 32 * 1024 * 1024,
        http2_connection_window_size: 64 * 1024 * 1024,
        http2_receive_window_budget: None,
        max_request_header_size: 32 * 1024,
        max_response_header_size: 4096,
        max_request_body_size: 0,
        cache_dir: dirs.cache_dir.clone(),
        cache_max_entry_size: 10 * 1024 * 1024,
        cache_max_entries: 10_000,
        cache_total_capacity: 1024 * 1024 * 1024,
        cache_sweeper_interval: 300,
        cache_sweeper_batch_size: 1000,
        metrics_listen: None,
        metrics_tls_cert: None,
        metrics_tls_key: None,
    }
}

pub struct ProxyHarness {
    pub dirs: TestDirs,
    pub addr: SocketAddr,
    pub settings: Arc<Settings>,
    pub ca: Arc<CertificateAuthority>,
    pub cache: Option<Arc<proxy::cache::HttpCache>>,
    pub proxy_tls_roots: RootCertStore,
    policy_tx: watch::Sender<PolicySnapshot>,
    handle: JoinHandle<()>,
}

impl ProxyHarness {
    pub fn reload(
        &self,
        clients: &str,
        policies: &str,
    ) -> Result<std::sync::Weak<policy::model::CompiledConfig>> {
        write_clients_and_policies(&self.dirs, clients, policies)?;
        let config = self.settings.load_runtime_config()?;
        let compiled = Arc::new(policy::compile::compile_config(&config)?);
        let snapshot = Arc::downgrade(&compiled);
        self.policy_tx
            .send(PolicySnapshot::new(compiled))
            .map_err(|_| anyhow::anyhow!("proxy policy receiver closed"))?;
        Ok(snapshot)
    }

    pub async fn connect(&self) -> Result<TcpStream> {
        Ok(TcpStream::connect(self.addr).await?)
    }

    pub async fn connect_tls(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        self.connect_tls_with_proxy_header(&[]).await
    }

    pub async fn connect_tls_with_proxy_header(
        &self,
        header: &[u8],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let connector = tokio_rustls::TlsConnector::from(super::tls::build_client_tls(
            self.proxy_tls_roots.clone(),
        )?);
        let mut stream = self.connect().await?;
        tokio::io::AsyncWriteExt::write_all(&mut stream, header).await?;
        Ok(connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost")?,
                stream,
            )
            .await?)
    }

    pub async fn shutdown(self) {
        self.handle.abort();
        let _ = self.handle.await;
    }
}

pub struct ProxyHarnessBuilder {
    dirs: TestDirs,
    clients: String,
    policies: String,
    proxy_root_store: RootCertStore,
    cache: Option<Arc<proxy::cache::HttpCache>>,
    settings_override: Option<Box<dyn FnOnce(&mut Settings) + Send>>,
    allow_private_test_upstreams: bool,
    tls_proxy: bool,
    resolver: Option<Arc<dyn proxy::UpstreamResolver>>,
}

impl ProxyHarnessBuilder {
    pub fn new(clients: &str, policies: &str) -> Result<Self> {
        Ok(Self::with_dirs(TestDirs::new()?, clients, policies))
    }

    pub fn with_dirs(dirs: TestDirs, clients: &str, policies: &str) -> Self {
        Self {
            dirs,
            clients: clients.to_string(),
            policies: policies.to_string(),
            proxy_root_store: RootCertStore::empty(),
            cache: None,
            settings_override: None,
            allow_private_test_upstreams: true,
            tls_proxy: false,
            resolver: None,
        }
    }

    pub fn with_cache_dir(mut self) -> Result<Self> {
        self.dirs.enable_cache_dir()?;
        Ok(self)
    }

    pub fn with_cache(mut self, cache: Arc<proxy::cache::HttpCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    pub fn with_proxy_root_store(mut self, root_store: RootCertStore) -> Self {
        self.proxy_root_store = root_store;
        self
    }

    pub fn with_settings<F>(mut self, func: F) -> Self
    where
        F: FnOnce(&mut Settings) + Send + 'static,
    {
        self.settings_override = Some(Box::new(func));
        self
    }

    pub fn with_private_test_upstreams(mut self, allow: bool) -> Self {
        self.allow_private_test_upstreams = allow;
        self
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn proxy::UpstreamResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub fn with_tls_proxy(mut self) -> Self {
        self.tls_proxy = true;
        self
    }

    pub async fn spawn(mut self) -> Result<ProxyHarness> {
        write_clients_and_policies(&self.dirs, &self.clients, &self.policies)?;

        let ca = Arc::new(CertificateAuthority::load_builtin(&self.dirs.ca_dir)?);
        let config_doc = config::load_config(&self.dirs.clients_path, &self.dirs.policies_path)?;
        let compiled = Arc::new(policy::compile::compile_config(&config_doc)?);
        let snapshot = PolicySnapshot::new(compiled);
        let (policy_tx, policy_rx) = watch::channel(snapshot);
        let policy_store = PolicyStore::new(policy_rx);

        let proxy_port = find_free_port()?;
        let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}")
            .parse()
            .expect("valid listen address");

        let mut settings = default_test_settings(proxy_addr, &self.dirs);
        if let Some(override_fn) = self.settings_override.take() {
            override_fn(&mut settings);
        }
        let mut proxy_tls_roots = RootCertStore::empty();
        if self.tls_proxy {
            let certificate =
                rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])?;
            let cert = self.dirs.config_dir.join("proxy.pem");
            let key = self.dirs.config_dir.join("proxy.key");
            std::fs::write(&cert, certificate.cert.pem())?;
            std::fs::set_permissions(&cert, std::fs::Permissions::from_mode(0o644))?;
            std::fs::write(&key, certificate.signing_key.serialize_pem())?;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
            proxy_tls_roots.add(certificate.cert.der().clone())?;
            settings.proxy_tls = Some(exfilguard::settings::ProxyTlsSettings::Files { cert, key });
        }
        let proxy_addr = settings.listen;
        let settings = Arc::new(settings);

        let cert_cache = Arc::new(CertificateCache::new(settings.leaf_cache_capacity)?);
        let tls_issuer = Arc::new(TlsIssuer::new(
            ca.clone(),
            cert_cache,
            settings.leaf_ttl(),
            settings.leaf_mint_concurrency,
        )?);

        let (proxy_client_config, proxy_client_h2_config) =
            build_proxy_tls_configs(self.proxy_root_store)?;

        let cache = if let Some(cache) = self.cache.take() {
            Some(cache)
        } else if let Some(cache_dir) = self.dirs.cache_dir.clone() {
            Some(Arc::new(
                proxy::cache::HttpCache::new(
                    settings.cache_max_entries,
                    cache_dir,
                    settings.cache_max_entry_size,
                    settings.cache_total_capacity,
                    StdDuration::from_secs(settings.cache_sweeper_interval),
                    settings.cache_sweeper_batch_size,
                )
                .await?,
            ))
        } else {
            None
        };

        let tls = Arc::new(proxy::TlsContext::new(
            tls_issuer,
            proxy_client_config,
            proxy_client_h2_config,
        ));
        let app = AppContext::new(settings.clone(), policy_store, tls, cache.clone()).await?;
        let app = if let Some(resolver) = self.resolver {
            app.with_upstream_resolver(resolver)
        } else if self.allow_private_test_upstreams {
            app.with_permissive_test_upstream_resolver()
        } else {
            app
        };

        let handle = tokio::spawn(async move {
            if let Err(err) = proxy::run(app).await {
                tracing::error!(error = ?err, "proxy run failed");
            }
        });

        wait_for_listener(proxy_addr).await?;

        Ok(ProxyHarness {
            dirs: self.dirs,
            addr: proxy_addr,
            settings,
            ca,
            cache,
            proxy_tls_roots,
            policy_tx,
            handle,
        })
    }
}
