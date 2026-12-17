use std::ffi::OsStr;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use config::{Config, ConfigError, Environment, File};
use ipnet::IpNet;
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};

pub use crate::authorization::config::{
    AuthorizationClientCertificateSettings, AuthorizationServiceSettings, AuthorizationSettings,
    PolicyMode,
};

use crate::cli::{Cli, LogFormat};
use crate::config as runtime_config;
use crate::util::normalize_mapped_ip;

struct SettingsDefaults;

const CONFIG_FRAGMENT_DIR: &str = "config.d";

impl SettingsDefaults {
    fn vault_pki_mount() -> String {
        "pki".to_string()
    }

    const fn vault_intermediate_ttl() -> u64 {
        2_592_000
    }

    const fn vault_renewal_threshold() -> u64 {
        1_296_000
    }

    const fn vault_request_timeout() -> u64 {
        10
    }

    fn vault_approle_mount() -> String {
        "approle".to_string()
    }

    const fn leaf_ttl() -> u64 {
        86_400
    }

    const fn leaf_cache_capacity() -> usize {
        4096
    }

    const fn leaf_mint_concurrency() -> usize {
        4
    }

    const fn log_queries() -> bool {
        false
    }

    const fn dns_resolve_timeout() -> u64 {
        2
    }

    const fn upstream_connect_timeout() -> u64 {
        5
    }

    const fn tls_handshake_timeout() -> u64 {
        10
    }

    const fn request_header_timeout() -> u64 {
        10
    }

    const fn proxy_protocol_max_pending_connections() -> usize {
        1024
    }

    const fn request_body_idle_timeout() -> u64 {
        30
    }

    const fn response_header_timeout() -> u64 {
        60
    }

    const fn response_body_idle_timeout() -> u64 {
        60
    }

    const fn request_total_timeout() -> u64 {
        0
    }

    const fn client_keepalive_idle_timeout() -> u64 {
        30
    }

    const fn connect_tunnel_idle_timeout() -> u64 {
        60
    }

    const fn connect_tunnel_max_lifetime() -> u64 {
        0
    }

    const fn upstream_pool_capacity() -> usize {
        32
    }

    const fn http2_max_concurrent_streams() -> u32 {
        100
    }

    const fn http2_stream_window_size() -> u32 {
        32 * 1024 * 1024
    }

    const fn http2_connection_window_size() -> u32 {
        64 * 1024 * 1024
    }

    const fn max_request_header_size() -> usize {
        32 * 1024
    }

    const fn max_response_header_size() -> usize {
        32 * 1024
    }

    const fn max_request_body_size() -> usize {
        0
    }

    const fn log_format() -> LogFormat {
        LogFormat::Json
    }

    const fn cache_max_entry_size() -> u64 {
        100 * 1024 * 1024
    }

    const fn cache_max_entries() -> usize {
        10_000
    }

    const fn cache_total_capacity() -> u64 {
        1024 * 1024 * 1024
    }

    const fn cache_sweeper_interval() -> u64 {
        300
    }

    const fn cache_sweeper_batch_size() -> usize {
        1000
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaSettings {
    Builtin { dir: PathBuf },
    Files { dir: PathBuf },
    Vault(Box<VaultCaSettings>),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProxyTlsSettings {
    Files { cert: PathBuf, key: PathBuf },
    Vault { role: String, server_name: String },
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultCaSettings {
    pub issuer: String,
    #[serde(default = "SettingsDefaults::vault_intermediate_ttl")]
    pub intermediate_ttl: u64,
    #[serde(default = "SettingsDefaults::vault_renewal_threshold")]
    pub renewal_threshold: u64,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultSettings {
    pub address: String,
    #[serde(default)]
    pub tls_ca_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default = "SettingsDefaults::vault_request_timeout")]
    pub request_timeout: u64,
    #[serde(default)]
    pub tls_client_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_client_key: Option<PathBuf>,
    pub pki: VaultPkiSettings,
    pub auth: VaultAuth,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultPkiSettings {
    #[serde(default = "SettingsDefaults::vault_pki_mount")]
    pub mount: String,
    pub expected_root_certs: PathBuf,
}

impl VaultCaSettings {
    pub(crate) fn intermediate_ttl(&self) -> Duration {
        Duration::from_secs(self.intermediate_ttl)
    }

    pub(crate) fn renewal_threshold(&self) -> Duration {
        Duration::from_secs(self.renewal_threshold)
    }
}

impl CaSettings {
    fn apply_base_dir(&mut self, base_dir: &Path) {
        match self {
            Self::Builtin { dir } | Self::Files { dir } => {
                *dir = absolutize(dir, base_dir);
            }
            Self::Vault(_) => {}
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::Builtin { .. } | Self::Files { .. } => Ok(()),
            Self::Vault(settings) => settings.validate(),
        }
    }
}

impl VaultSettings {
    pub(crate) fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout)
    }

    fn apply_base_dir(&mut self, base_dir: &Path) {
        self.tls_ca_cert = self
            .tls_ca_cert
            .as_ref()
            .map(|path| absolutize(path, base_dir));
        self.pki.expected_root_certs = absolutize(&self.pki.expected_root_certs, base_dir);
        self.tls_client_cert = self
            .tls_client_cert
            .as_ref()
            .map(|path| absolutize(path, base_dir));
        self.tls_client_key = self
            .tls_client_key
            .as_ref()
            .map(|path| absolutize(path, base_dir));
        self.auth.apply_base_dir(base_dir);
    }

    fn validate(&self) -> Result<()> {
        ensure_nonempty("vault.address", &self.address)?;
        if let Some(server_name) = self.tls_server_name.as_deref() {
            ensure_nonempty("vault.tls_server_name", server_name)?;
        }
        if let Some(namespace) = self.namespace.as_deref() {
            ensure_nonempty("vault.namespace", namespace)?;
        }
        ensure_nonempty("vault.pki.mount", &self.pki.mount)?;
        ensure!(
            self.request_timeout > 0,
            "vault.request_timeout must be greater than 0 seconds (got {})",
            self.request_timeout
        );
        ensure!(
            self.tls_client_cert.is_some() == self.tls_client_key.is_some(),
            "vault.tls_client_cert and vault.tls_client_key must both be set or both be absent"
        );
        self.auth.validate()
    }
}

impl VaultCaSettings {
    fn validate(&self) -> Result<()> {
        ensure_nonempty("ca.issuer", &self.issuer)?;
        ensure!(
            self.intermediate_ttl > 0,
            "ca.intermediate_ttl must be greater than 0 seconds (got {})",
            self.intermediate_ttl
        );
        ensure!(
            self.renewal_threshold > 0,
            "ca.renewal_threshold must be greater than 0 seconds (got {})",
            self.renewal_threshold
        );
        ensure!(
            self.renewal_threshold < self.intermediate_ttl,
            "ca.renewal_threshold must be less than ca.intermediate_ttl"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum VaultAuth {
    #[serde(rename = "approle")]
    AppRole {
        #[serde(default = "SettingsDefaults::vault_approle_mount")]
        mount: String,
        role_id: String,
        secret_id_file: PathBuf,
    },
    TokenFile {
        token_file: PathBuf,
    },
    Proxy {},
}

impl VaultAuth {
    fn apply_base_dir(&mut self, base_dir: &Path) {
        match self {
            Self::AppRole { secret_id_file, .. } => {
                *secret_id_file = absolutize(secret_id_file, base_dir);
            }
            Self::TokenFile { token_file } => {
                *token_file = absolutize(token_file, base_dir);
            }
            Self::Proxy {} => {}
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::AppRole { mount, role_id, .. } => {
                ensure_nonempty("vault.auth.mount", mount)?;
                ensure_nonempty("vault.auth.role_id", role_id)
            }
            Self::TokenFile { .. } | Self::Proxy {} => Ok(()),
        }
    }
}

fn ensure_nonempty(field: &str, value: &str) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{field} must not be empty");
    Ok(())
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocolMode {
    #[default]
    Off,
    Optional,
    Required,
}

fn deserialize_proxy_protocol_mode<'de, D>(deserializer: D) -> Result<ProxyProtocolMode, D::Error>
where
    D: Deserializer<'de>,
{
    struct ModeVisitor;

    impl<'de> Visitor<'de> for ModeVisitor {
        type Value = ProxyProtocolMode;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("off, optional, required, or a boolean")
        }

        fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(if value {
                ProxyProtocolMode::Required
            } else {
                ProxyProtocolMode::Off
            })
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            match value.to_ascii_lowercase().as_str() {
                "off" => Ok(ProxyProtocolMode::Off),
                "optional" => Ok(ProxyProtocolMode::Optional),
                "required" => Ok(ProxyProtocolMode::Required),
                _ => Err(de::Error::custom(format!(
                    "unsupported proxy_protocol value '{value}'"
                ))),
            }
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_str(&value)
        }
    }

    deserializer.deserialize_any(ModeVisitor)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelaySettings {
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub client_ca_cert: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub listen: SocketAddr,
    #[serde(default)]
    pub authentication: crate::authentication::AuthenticationSettings,
    #[serde(default)]
    pub proxy_tls: Option<ProxyTlsSettings>,
    pub relay: Option<RelaySettings>,
    #[serde(default, deserialize_with = "deserialize_proxy_protocol_mode")]
    pub proxy_protocol: ProxyProtocolMode,
    #[serde(default)]
    pub proxy_protocol_allowed_cidrs: Option<Vec<IpNet>>,
    #[serde(default)]
    pub allow_private_upstream_cidrs: Vec<IpNet>,
    #[serde(default = "SettingsDefaults::proxy_protocol_max_pending_connections")]
    pub proxy_protocol_max_pending_connections: usize,
    #[serde(default)]
    pub vault: Option<VaultSettings>,
    pub ca: CaSettings,
    pub clients: PathBuf,
    pub policies: PathBuf,
    #[serde(default)]
    pub clients_dir: Option<PathBuf>,
    #[serde(default)]
    pub policies_dir: Option<PathBuf>,
    #[serde(default)]
    pub authorization: Option<AuthorizationSettings>,
    #[serde(default = "SettingsDefaults::log_format")]
    pub log: LogFormat,
    #[serde(default = "SettingsDefaults::leaf_ttl")]
    pub leaf_ttl: u64,
    #[serde(default = "SettingsDefaults::leaf_cache_capacity")]
    pub leaf_cache_capacity: usize,
    #[serde(default = "SettingsDefaults::leaf_mint_concurrency")]
    pub leaf_mint_concurrency: usize,
    #[serde(default = "SettingsDefaults::log_queries")]
    pub log_queries: bool,
    #[serde(default = "SettingsDefaults::dns_resolve_timeout")]
    pub dns_resolve_timeout: u64,
    #[serde(default = "SettingsDefaults::upstream_connect_timeout")]
    pub upstream_connect_timeout: u64,
    #[serde(default = "SettingsDefaults::tls_handshake_timeout")]
    pub tls_handshake_timeout: u64,
    #[serde(default = "SettingsDefaults::request_header_timeout")]
    pub request_header_timeout: u64,
    #[serde(default = "SettingsDefaults::request_body_idle_timeout")]
    pub request_body_idle_timeout: u64,
    #[serde(default = "SettingsDefaults::response_header_timeout")]
    pub response_header_timeout: u64,
    #[serde(default = "SettingsDefaults::response_body_idle_timeout")]
    pub response_body_idle_timeout: u64,
    #[serde(default = "SettingsDefaults::request_total_timeout")]
    pub request_total_timeout: u64,
    #[serde(default = "SettingsDefaults::client_keepalive_idle_timeout")]
    pub client_keepalive_idle_timeout: u64,
    #[serde(default = "SettingsDefaults::connect_tunnel_idle_timeout")]
    pub connect_tunnel_idle_timeout: u64,
    #[serde(default = "SettingsDefaults::connect_tunnel_max_lifetime")]
    pub connect_tunnel_max_lifetime: u64,
    #[serde(default = "SettingsDefaults::upstream_pool_capacity")]
    pub upstream_pool_capacity: usize,
    #[serde(default = "SettingsDefaults::http2_max_concurrent_streams")]
    pub http2_max_concurrent_streams: u32,
    #[serde(default = "SettingsDefaults::http2_stream_window_size")]
    pub http2_stream_window_size: u32,
    #[serde(default = "SettingsDefaults::http2_connection_window_size")]
    pub http2_connection_window_size: u32,
    #[serde(default)]
    pub http2_receive_window_budget: Option<u64>,
    #[serde(default = "SettingsDefaults::max_request_header_size")]
    pub max_request_header_size: usize,
    #[serde(default = "SettingsDefaults::max_response_header_size")]
    pub max_response_header_size: usize,
    #[serde(default = "SettingsDefaults::max_request_body_size")]
    pub max_request_body_size: usize,
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default = "SettingsDefaults::cache_max_entry_size")]
    pub cache_max_entry_size: u64,
    #[serde(default = "SettingsDefaults::cache_max_entries")]
    pub cache_max_entries: usize,
    #[serde(default = "SettingsDefaults::cache_total_capacity")]
    pub cache_total_capacity: u64,
    #[serde(default = "SettingsDefaults::cache_sweeper_interval")]
    pub cache_sweeper_interval: u64,
    #[serde(default = "SettingsDefaults::cache_sweeper_batch_size")]
    pub cache_sweeper_batch_size: usize,
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    #[serde(default)]
    pub metrics_tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub metrics_tls_key: Option<PathBuf>,
}

impl Settings {
    pub fn load(cli: &Cli) -> Result<Self> {
        let mut builder = Config::builder();
        let config_path = resolve_config_path(cli)?;

        builder = builder.add_source(File::from(config_path.clone()).required(true));
        for fragment in collect_config_fragments(&config_path)? {
            builder = builder.add_source(File::from(fragment).required(true));
        }

        builder = builder.add_source(
            Environment::with_prefix("EXFILGUARD")
                .separator("__")
                .try_parsing(true),
        );

        let cfg = builder.build().map_err(to_anyhow)?;
        let mut settings: Settings = cfg.try_deserialize().map_err(to_anyhow)?;
        settings.apply_base_dir(&config_path);
        settings.validate()?;
        Ok(settings)
    }

    /// Load settings and return them alongside a validated runtime config
    /// (clients + policies). Useful for preflight checks that should fail fast
    /// before the proxy binds a listener.
    pub fn load_with_config(cli: &Cli) -> Result<(Self, runtime_config::ValidatedConfig)> {
        let settings = Self::load(cli)?;
        let runtime = settings.load_runtime_config()?;
        Ok((settings, runtime))
    }

    /// Load and validate the client/policy configuration using the resolved
    /// paths from these settings.
    pub fn load_runtime_config(&self) -> Result<runtime_config::ValidatedConfig> {
        let config = runtime_config::load_config_with_dirs(
            &self.clients,
            self.clients_dir.as_deref(),
            &self.policies,
            self.policies_dir.as_deref(),
        )?;
        ensure!(
            self.proxy_tls.is_some()
                || config
                    .clients
                    .iter()
                    .all(|client| client.password_hash.is_none()),
            "password clients require [proxy_tls]; use an https:// proxy URL"
        );
        if let Some(authorization) = &self.authorization {
            authorization.validate_clients(&config.clients)?;
        } else if let Some(client) = config
            .clients
            .iter()
            .find(|client| client.authorization_service.is_some())
        {
            bail!(
                "client '{}' references an authorization_service, but [authorization] is not configured",
                client.name
            );
        }
        Ok(config)
    }

    pub fn leaf_ttl(&self) -> Duration {
        Duration::from_secs(self.leaf_ttl)
    }

    pub fn dns_resolve_timeout(&self) -> Duration {
        Duration::from_secs(self.dns_resolve_timeout)
    }

    pub fn upstream_connect_timeout(&self) -> Duration {
        Duration::from_secs(self.upstream_connect_timeout)
    }

    pub fn tls_handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.tls_handshake_timeout)
    }

    pub fn request_header_timeout(&self) -> Duration {
        Duration::from_secs(self.request_header_timeout)
    }

    pub fn request_body_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.request_body_idle_timeout)
    }

    pub fn response_header_timeout(&self) -> Duration {
        Duration::from_secs(self.response_header_timeout)
    }

    pub fn response_body_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.response_body_idle_timeout)
    }

    pub fn request_total_timeout(&self) -> Option<Duration> {
        if self.request_total_timeout == 0 {
            None
        } else {
            Some(Duration::from_secs(self.request_total_timeout))
        }
    }

    pub fn client_keepalive_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.client_keepalive_idle_timeout)
    }

    pub fn connect_tunnel_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_tunnel_idle_timeout)
    }

    pub fn connect_tunnel_max_lifetime(&self) -> Option<Duration> {
        if self.connect_tunnel_max_lifetime == 0 {
            None
        } else {
            Some(Duration::from_secs(self.connect_tunnel_max_lifetime))
        }
    }

    pub fn max_request_body_size_limit(&self) -> Option<usize> {
        if self.max_request_body_size == 0 {
            None
        } else {
            Some(self.max_request_body_size)
        }
    }

    pub fn proxy_protocol_allows_peer(&self, peer: IpAddr) -> bool {
        let normalized_peer = normalize_mapped_ip(peer);
        match &self.proxy_protocol_allowed_cidrs {
            None => true,
            Some(cidrs) => cidrs
                .iter()
                .any(|cidr| cidr.contains(&peer) || cidr.contains(&normalized_peer)),
        }
    }

    pub fn cache_sweeper_interval(&self) -> Duration {
        Duration::from_secs(self.cache_sweeper_interval)
    }

    pub fn upstream_pool_capacity_nonzero(&self) -> std::num::NonZeroUsize {
        std::num::NonZeroUsize::new(self.upstream_pool_capacity)
            .expect("upstream_pool_capacity must be at least 1")
    }

    pub fn http2_max_concurrent_streams_usize(&self) -> usize {
        self.http2_max_concurrent_streams as usize
    }
}

fn collect_config_fragments(config_path: &Path) -> Result<Vec<PathBuf>> {
    let base_dir = config_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fragment_dir = base_dir.join(CONFIG_FRAGMENT_DIR);
    if !fragment_dir.exists() {
        return Ok(Vec::new());
    }
    if !fragment_dir.is_dir() {
        bail!(
            "global config fragment path {} is not a directory",
            fragment_dir.display()
        );
    }

    let mut fragments = Vec::new();
    let entries = fs::read_dir(&fragment_dir).with_context(|| {
        format!(
            "failed to read global config fragment directory {}",
            fragment_dir.display()
        )
    })?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read entry in global config fragment directory {}",
                fragment_dir.display()
            )
        })?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to stat global config fragment {}", path.display()))?;
        if file_type.is_file()
            && path
                .extension()
                .and_then(OsStr::to_str)
                .is_some_and(|extension| extension.eq_ignore_ascii_case("toml"))
        {
            fragments.push(path);
        }
    }
    fragments.sort();
    Ok(fragments)
}

fn to_anyhow(err: ConfigError) -> anyhow::Error {
    anyhow::anyhow!(err)
}

impl Cli {
    pub fn config_path(&self) -> Option<&Path> {
        self.config.as_deref()
    }
}

fn resolve_config_path(cli: &Cli) -> Result<PathBuf> {
    if let Some(path) = cli.config_path() {
        return Ok(path.to_path_buf());
    }

    for candidate in default_config_candidates() {
        if candidate.exists() {
            return Ok(candidate);
        }
    }

    bail!(
        "no configuration file provided via --config and none found in default locations: {}",
        default_config_candidates()
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
}

fn default_config_candidates() -> [PathBuf; 2] {
    [
        PathBuf::from("/etc/exfilguard/exfilguard.toml"),
        PathBuf::from("exfilguard.toml"),
    ]
}

impl Settings {
    fn apply_base_dir(&mut self, config_path: &Path) {
        let base_dir = config_path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        self.ca.apply_base_dir(base_dir);
        if let Some(relay) = &mut self.relay {
            relay.cert = absolutize(&relay.cert, base_dir);
            relay.key = absolutize(&relay.key, base_dir);
            relay.client_ca_cert = absolutize(&relay.client_ca_cert, base_dir);
        }
        if let Some(ProxyTlsSettings::Files { cert, key }) = &mut self.proxy_tls {
            *cert = absolutize(cert, base_dir);
            *key = absolutize(key, base_dir);
        }
        if let Some(vault) = &mut self.vault {
            vault.apply_base_dir(base_dir);
        }
        if let Some(cache_dir) = self.cache_dir.clone() {
            self.cache_dir = Some(absolutize(&cache_dir, base_dir));
        }
        self.clients = absolutize(&self.clients, base_dir);
        self.clients_dir = self
            .clients_dir
            .as_ref()
            .map(|path| absolutize(path, base_dir));
        self.policies = absolutize(&self.policies, base_dir);
        self.policies_dir = self
            .policies_dir
            .as_ref()
            .map(|path| absolutize(path, base_dir));
        if let Some(authorization) = &mut self.authorization {
            authorization.apply_base_dir(base_dir);
        }
        if let Some(cert) = self.metrics_tls_cert.clone() {
            self.metrics_tls_cert = Some(absolutize(&cert, base_dir));
        }
        if let Some(key) = self.metrics_tls_key.clone() {
            self.metrics_tls_key = Some(absolutize(&key, base_dir));
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.authentication.max_pending_connections > 0
                && self.authentication.max_concurrent_verifications > 0,
            "authentication limits must be greater than zero"
        );
        ensure!(
            self.authentication.max_pending_connections <= tokio::sync::Semaphore::MAX_PERMITS
                && self.authentication.max_concurrent_verifications
                    <= tokio::sync::Semaphore::MAX_PERMITS,
            "authentication limits exceed supported semaphore capacity"
        );
        self.ca.validate()?;
        if let Some(relay) = &self.relay {
            ensure!(
                relay.listen != self.listen,
                "relay.listen must be separate from listen"
            );
            ensure!(
                self.authorization.is_some(),
                "[relay] requires [authorization]"
            );
            ensure!(
                relay.key != relay.cert && relay.key != relay.client_ca_cert,
                "relay.key must be separate from public certificates"
            );
        }
        match &self.proxy_tls {
            Some(ProxyTlsSettings::Files { cert, key }) => {
                ensure!(
                    cert != key,
                    "proxy_tls.cert and proxy_tls.key must be different files"
                );
            }
            Some(ProxyTlsSettings::Vault { role, server_name }) => {
                ensure_nonempty("proxy_tls.role", role)?;
                ensure_nonempty("proxy_tls.server_name", server_name)?;
                rustls::pki_types::ServerName::try_from(server_name.clone())
                    .context("invalid proxy_tls.server_name")?;
            }
            None => {}
        }
        if let Some(vault) = &self.vault {
            vault.validate()?;
        }
        if let Some(authorization) = &self.authorization {
            authorization.validate()?;
        }
        let vault_required = matches!(self.ca, CaSettings::Vault(_))
            || matches!(self.proxy_tls, Some(ProxyTlsSettings::Vault { .. }))
            || self
                .authorization
                .as_ref()
                .is_some_and(AuthorizationSettings::uses_vault);
        ensure!(
            !vault_required || self.vault.is_some(),
            "[vault] must be configured when a Vault-backed certificate source is used"
        );
        if self.proxy_protocol != ProxyProtocolMode::Off {
            ensure!(
                matches!(
                    self.proxy_protocol_allowed_cidrs.as_ref(),
                    Some(cidrs) if !cidrs.is_empty()
                ),
                "proxy_protocol_allowed_cidrs must be set when proxy_protocol is enabled"
            );
        }
        ensure!(
            (1..=tokio::sync::Semaphore::MAX_PERMITS)
                .contains(&self.proxy_protocol_max_pending_connections),
            "proxy_protocol_max_pending_connections must be between 1 and {} (got {})",
            tokio::sync::Semaphore::MAX_PERMITS,
            self.proxy_protocol_max_pending_connections
        );
        ensure!(
            self.upstream_pool_capacity > 0,
            "upstream_pool_capacity must be at least 1 (got {})",
            self.upstream_pool_capacity
        );
        ensure!(
            self.http2_max_concurrent_streams > 0,
            "http2_max_concurrent_streams must be at least 1 (got {})",
            self.http2_max_concurrent_streams
        );
        ensure!(
            self.http2_receive_window_budget != Some(0),
            "http2_receive_window_budget must be positive"
        );
        for (name, value) in [
            ("http2_stream_window_size", self.http2_stream_window_size),
            (
                "http2_connection_window_size",
                self.http2_connection_window_size,
            ),
        ] {
            ensure!(
                (65_535..=0x7fff_ffff).contains(&value),
                "{name} must be between 65535 and 2147483647 bytes (got {value})"
            );
        }
        ensure!(
            self.max_request_header_size > 0,
            "max_request_header_size must be greater than 0 (got {})",
            self.max_request_header_size
        );
        ensure!(
            self.max_response_header_size > 0,
            "max_response_header_size must be greater than 0 (got {})",
            self.max_response_header_size
        );
        ensure!(
            self.dns_resolve_timeout > 0,
            "dns_resolve_timeout must be greater than 0 seconds (got {})",
            self.dns_resolve_timeout
        );
        ensure!(
            self.upstream_connect_timeout > 0,
            "upstream_connect_timeout must be greater than 0 seconds (got {})",
            self.upstream_connect_timeout
        );
        ensure!(
            self.tls_handshake_timeout > 0,
            "tls_handshake_timeout must be greater than 0 seconds (got {})",
            self.tls_handshake_timeout
        );
        ensure!(
            self.request_header_timeout > 0,
            "request_header_timeout must be greater than 0 seconds (got {})",
            self.request_header_timeout
        );
        ensure!(
            self.request_body_idle_timeout > 0,
            "request_body_idle_timeout must be greater than 0 seconds (got {})",
            self.request_body_idle_timeout
        );
        ensure!(
            self.response_header_timeout > 0,
            "response_header_timeout must be greater than 0 seconds (got {})",
            self.response_header_timeout
        );
        ensure!(
            self.response_body_idle_timeout > 0,
            "response_body_idle_timeout must be greater than 0 seconds (got {})",
            self.response_body_idle_timeout
        );
        ensure!(
            self.client_keepalive_idle_timeout > 0,
            "client_keepalive_idle_timeout must be greater than 0 seconds (got {})",
            self.client_keepalive_idle_timeout
        );
        ensure!(
            self.connect_tunnel_idle_timeout > 0,
            "connect_tunnel_idle_timeout must be greater than 0 seconds (got {})",
            self.connect_tunnel_idle_timeout
        );
        ensure!(
            self.leaf_ttl > 0,
            "leaf_ttl must be greater than 0 seconds (got {})",
            self.leaf_ttl
        );
        ensure!(
            self.leaf_cache_capacity > 0,
            "leaf_cache_capacity must be greater than 0 (got {})",
            self.leaf_cache_capacity
        );
        ensure!(
            self.leaf_mint_concurrency > 0,
            "leaf_mint_concurrency must be greater than 0 (got {})",
            self.leaf_mint_concurrency
        );
        if self.cache_dir.is_some() {
            ensure!(
                self.cache_max_entry_size > 0,
                "cache_max_entry_size must be greater than 0 (got {})",
                self.cache_max_entry_size
            );
            ensure!(
                self.cache_max_entries > 0,
                "cache_max_entries must be greater than 0 (got {})",
                self.cache_max_entries
            );
            ensure!(
                self.cache_total_capacity > 0,
                "cache_total_capacity must be greater than 0 (got {})",
                self.cache_total_capacity
            );
            ensure!(
                self.cache_max_entry_size <= self.cache_total_capacity,
                "cache_max_entry_size ({}) must not exceed cache_total_capacity ({})",
                self.cache_max_entry_size,
                self.cache_total_capacity
            );
            ensure!(
                self.cache_sweeper_interval > 0,
                "cache_sweeper_interval must be greater than 0 seconds (got {})",
                self.cache_sweeper_interval
            );
            ensure!(
                self.cache_sweeper_batch_size > 0,
                "cache_sweeper_batch_size must be greater than 0 (got {})",
                self.cache_sweeper_batch_size
            );
        }
        let tls_cert_set = self.metrics_tls_cert.is_some();
        let tls_key_set = self.metrics_tls_key.is_some();
        ensure!(
            tls_cert_set == tls_key_set,
            "metrics_tls_cert and metrics_tls_key must both be set or both be absent"
        );
        if tls_cert_set && self.metrics_listen.is_none() {
            bail!("metrics_tls_cert/metrics_tls_key provided but metrics_listen is not set");
        }
        Ok(())
    }
}

fn absolutize(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::{Cli, LogFormat};
    use crate::settings::{
        CaSettings, ProxyProtocolMode, ProxyTlsSettings, Settings, VaultAuth, VaultCaSettings,
        VaultPkiSettings, VaultSettings,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;
    use tempfile::TempDir;

    fn write_settings_config(dir: &TempDir, ca_config: &str) -> PathBuf {
        let config_path = dir.path().join("exfilguard.toml");
        fs::write(
            &config_path,
            format!(
                r#"
listen = "127.0.0.1:3128"
clients = "clients.toml"
policies = "policies.toml"

{ca_config}
"#
            ),
        )
        .unwrap();
        config_path
    }

    fn valid_vault_settings(auth: VaultAuth) -> VaultSettings {
        VaultSettings {
            address: "https://vault.example.com".to_string(),
            tls_ca_cert: Some(PathBuf::from("vault-ca.pem")),
            tls_server_name: Some("vault.example.com".to_string()),
            namespace: Some("team-a".to_string()),
            request_timeout: 10,
            tls_client_cert: Some(PathBuf::from("client.pem")),
            tls_client_key: Some(PathBuf::from("client.key")),
            pki: VaultPkiSettings {
                mount: "pki".to_string(),
                expected_root_certs: PathBuf::from("expected-roots.pem"),
            },
            auth,
        }
    }

    #[test]
    fn http2_receive_window_defaults_and_bounds() {
        let dir = TempDir::new().unwrap();
        let config = write_settings_config(&dir, "[ca]\nsource='builtin'\ndir='ca'");
        let defaults = Settings::load(&Cli {
            command: None,
            config: Some(config),
        })
        .unwrap();
        assert_eq!(defaults.http2_stream_window_size, 32 * 1024 * 1024);
        assert_eq!(defaults.http2_connection_window_size, 64 * 1024 * 1024);
        for name in ["http2_stream_window_size", "http2_connection_window_size"] {
            for value in [
                0,
                65_534,
                65_535,
                1_048_576,
                2_147_483_647,
                2_147_483_648,
                u32::MAX,
            ] {
                let mut settings = defaults.clone();
                if name == "http2_stream_window_size" {
                    settings.http2_stream_window_size = value;
                } else {
                    settings.http2_connection_window_size = value;
                }
                let result = settings.validate();
                if (65_535..=2_147_483_647).contains(&value) {
                    result.unwrap();
                } else {
                    assert!(result.unwrap_err().to_string().contains(name));
                }
            }
        }
        // The connection window may be smaller than the stream window.
        let config = write_settings_config(
            &dir,
            "http2_stream_window_size=2097152\nhttp2_connection_window_size=1048576\n[ca]\nsource='builtin'\ndir='ca'",
        );
        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config),
        })
        .unwrap();
        assert_eq!(settings.http2_stream_window_size, 2_097_152);
        assert_eq!(settings.http2_connection_window_size, 1_048_576);
    }

    #[test]
    fn private_upstream_cidr_settings() {
        let dir = TempDir::new().unwrap();
        for (setting, expected) in [
            ("", 0),
            ("allow_private_upstream_cidrs=[]\n", 0),
            (
                "allow_private_upstream_cidrs=['10.0.201.6/32', 'fd00::/48']\n",
                2,
            ),
        ] {
            let config =
                write_settings_config(&dir, &format!("{setting}[ca]\nsource='builtin'\ndir='ca'"));
            let settings = Settings::load(&Cli {
                command: None,
                config: Some(config),
            })
            .unwrap();
            assert_eq!(settings.allow_private_upstream_cidrs.len(), expected);
            if expected == 2 {
                assert_eq!(
                    settings.allow_private_upstream_cidrs,
                    vec![
                        "10.0.201.6/32".parse::<ipnet::IpNet>().unwrap(),
                        "fd00::/48".parse().unwrap()
                    ]
                );
            }
        }
        for entry in [
            "10.0.0.1",
            "::1",
            "10.0.0.0/33",
            "::/129",
            "localhost/32",
            "garbage",
        ] {
            let config = write_settings_config(
                &dir,
                &format!(
                    "allow_private_upstream_cidrs=['{entry}']\n[ca]\nsource='builtin'\ndir='ca'"
                ),
            );
            let error = Settings::load(&Cli {
                command: None,
                config: Some(config),
            })
            .unwrap_err();
            assert!(
                error.to_string().contains("allow_private_upstream_cidrs"),
                "{error}"
            );
        }
    }

    fn valid_vault_ca_settings() -> VaultCaSettings {
        VaultCaSettings {
            issuer: "exfilguard".to_string(),
            intermediate_ttl: 2_592_000,
            renewal_threshold: 1_296_000,
        }
    }

    #[test]
    fn load_resolves_builtin_and_files_ca_directories() {
        for source in ["builtin", "files"] {
            let dir = TempDir::new().unwrap();
            let config_path = write_settings_config(
                &dir,
                &format!(
                    r#"[ca]
source = "{source}"
dir = "ca-material""#
                ),
            );

            let settings = Settings::load(&Cli {
                command: None,
                config: Some(config_path),
            })
            .unwrap();

            let ca_dir = match settings.ca {
                CaSettings::Builtin { dir } | CaSettings::Files { dir } => dir,
                CaSettings::Vault(_) => panic!("unexpected Vault CA settings"),
            };
            assert_eq!(ca_dir, dir.path().join("ca-material"));
        }
    }

    #[test]
    fn load_authorization_services_resolves_tls_paths() {
        let dir = TempDir::new().unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"[ca]
source = "builtin"
dir = "ca-material"

[relay]
listen = "127.0.0.1:8443"
cert = "relay.pem"
key = "relay.key"
client_ca_cert = "relay-client-ca.pem"

[authorization]
max_policy_cache_duration = 15

[[authorization.service]]
name = "central"
audience = "integration"
policy_url = "https://authorization.example.test/policy"
credential_url = "https://authorization.example.test/credential"
server_ca_cert = "authorization-ca.pem"

[authorization.service.client_certificate]
source = "files"
cert = "authorization-client.pem"
key = "authorization-client.key""#,
        );

        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap();
        let relay = settings.relay.as_ref().unwrap();
        assert_eq!(relay.cert, dir.path().join("relay.pem"));
        assert_eq!(relay.key, dir.path().join("relay.key"));
        assert_eq!(relay.client_ca_cert, dir.path().join("relay-client-ca.pem"));
        let mut invalid = settings.clone();
        invalid.relay.as_mut().unwrap().listen = invalid.listen;
        assert!(invalid.validate().is_err());
        let mut invalid = settings.clone();
        invalid.authorization = None;
        assert!(invalid.validate().is_err());
        let authorization = settings.authorization.expect("authorization settings");
        assert_eq!(authorization.max_policy_cache_duration, 15);
        assert_eq!(authorization.services[0].name, "central");
        assert_eq!(
            authorization.services[0].server_ca_cert,
            dir.path().join("authorization-ca.pem")
        );
        let crate::settings::AuthorizationClientCertificateSettings::Files { key, .. } =
            &authorization.services[0].client_certificate
        else {
            panic!("expected file-backed client certificate");
        };
        assert_eq!(key, &dir.path().join("authorization-client.key"));
    }

    #[test]
    fn vault_backed_authorization_service_uses_global_vault_configuration() {
        let dir = TempDir::new().unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"[vault]
address = "https://vault.example.test"

[vault.pki]
expected_root_certs = "roots.pem"

[vault.auth]
method = "approle"
role_id = "role-id"
secret_id_file = "secret-id"

[ca]
source = "builtin"
dir = "ca-material"

[authorization]

[[authorization.service]]
name = "central"
audience = "integration"
policy_url = "https://authorization.example.test/policy"
credential_url = "https://authorization.example.test/credential"
server_ca_cert = "roots.pem"

[authorization.service.client_certificate]
source = "vault"
role = "authorization-client"
common_name = "exfilguard-integration""#,
        );

        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap();
        assert!(matches!(settings.ca, CaSettings::Builtin { .. }));
        assert_eq!(
            settings
                .vault
                .as_ref()
                .expect("Vault settings")
                .pki
                .expected_root_certs,
            dir.path().join("roots.pem")
        );
        let certificate = &settings
            .authorization
            .expect("authorization settings")
            .services[0]
            .client_certificate;
        assert!(matches!(
            certificate,
            crate::settings::AuthorizationClientCertificateSettings::Vault {
                role,
                common_name,
            } if role == "authorization-client" && common_name == "exfilguard-integration"
        ));
    }

    #[test]
    fn vault_backed_certificate_source_requires_global_vault_configuration() {
        let dir = TempDir::new().unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"[ca]
source = "builtin"
dir = "ca-material"

[authorization]

[[authorization.service]]
name = "central"
audience = "integration"
policy_url = "https://authorization.example.test/policy"
credential_url = "https://authorization.example.test/credential"
server_ca_cert = "roots.pem"

[authorization.service.client_certificate]
source = "vault"
role = "authorization-client"
common_name = "exfilguard-integration""#,
        );

        let error = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap_err();
        assert!(error.to_string().contains("[vault] must be configured"));
    }

    #[test]
    fn runtime_clients_must_reference_a_configured_authorization_service() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("clients.toml"),
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
authorization_service = "missing"
"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("policies.toml"),
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        )
        .unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"[ca]
source = "builtin"
dir = "ca-material"

[authorization]

[[authorization.service]]
name = "central"
audience = "integration"
policy_url = "https://authorization.example.test/policy"
credential_url = "https://authorization.example.test/credential"
server_ca_cert = "authorization-ca.pem"

[authorization.service.client_certificate]
source = "files"
cert = "authorization-client.pem"
key = "authorization-client.key""#,
        );
        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap();

        let error = settings.load_runtime_config().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("references unknown authorization service 'missing'")
        );
        let clients_path = dir.path().join("clients.toml");
        fs::write(
            &clients_path,
            fs::read_to_string(&clients_path)
                .unwrap()
                .replace("missing", "central"),
        )
        .unwrap();
        assert!(settings.proxy_tls.is_none());
        assert!(settings.load_runtime_config().is_ok());
        let mut settings = settings;
        settings.proxy_tls = Some(ProxyTlsSettings::Files {
            cert: "proxy.pem".into(),
            key: "proxy.key".into(),
        });
        assert!(settings.load_runtime_config().is_ok());
    }

    #[test]
    fn proxy_tls_settings_resolve_paths_and_require_vault() {
        let dir = TempDir::new().unwrap();
        let path = write_settings_config(
            &dir,
            "[ca]\nsource='builtin'\ndir='ca'\n[proxy_tls]\nsource='files'\ncert='proxy.pem'\nkey='proxy.key'\n",
        );
        let settings = Settings::load(&Cli {
            command: None,
            config: Some(path.clone()),
        })
        .unwrap();
        assert_eq!(
            settings.proxy_tls,
            Some(ProxyTlsSettings::Files {
                cert: dir.path().join("proxy.pem"),
                key: dir.path().join("proxy.key"),
            })
        );
        fs::write(&path, "listen='127.0.0.1:3128'\nclients='clients.toml'\npolicies='policies.toml'\n[ca]\nsource='builtin'\ndir='ca'\n[proxy_tls]\nsource='vault'\nrole='proxy-server'\nserver_name='proxy.example'\n").unwrap();
        assert!(
            Settings::load(&Cli {
                command: None,
                config: Some(path)
            })
            .unwrap_err()
            .to_string()
            .contains("[vault] must be configured")
        );
    }

    #[test]
    fn load_vault_ca_applies_defaults_and_resolves_paths() {
        let dir = TempDir::new().unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"[vault]
address = "https://vault.example.com"
tls_ca_cert = "vault-ca.pem"
tls_server_name = "vault.internal"
namespace = "team-a"
tls_client_cert = "client.pem"
tls_client_key = "client.key"

[vault.pki]
expected_root_certs = "expected-roots.pem"

[vault.auth]
method = "approle"
role_id = "role-id"
secret_id_file = "secret-id"

[ca]
source = "vault"
issuer = "exfilguard""#,
        );

        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap();
        let CaSettings::Vault(ca) = settings.ca else {
            panic!("expected Vault CA settings");
        };
        let vault = settings.vault.expect("Vault settings");

        assert_eq!(vault.pki.mount, "pki");
        assert_eq!(ca.intermediate_ttl(), Duration::from_secs(2_592_000));
        assert_eq!(ca.renewal_threshold(), Duration::from_secs(1_296_000));
        assert_eq!(vault.request_timeout(), Duration::from_secs(10));
        assert_eq!(vault.tls_ca_cert, Some(dir.path().join("vault-ca.pem")));
        assert_eq!(
            vault.pki.expected_root_certs,
            dir.path().join("expected-roots.pem")
        );
        assert_eq!(vault.tls_client_cert, Some(dir.path().join("client.pem")));
        assert_eq!(vault.tls_client_key, Some(dir.path().join("client.key")));
        assert_eq!(
            vault.auth,
            VaultAuth::AppRole {
                mount: "approle".to_string(),
                role_id: "role-id".to_string(),
                secret_id_file: dir.path().join("secret-id"),
            }
        );
    }

    #[test]
    fn load_vault_token_file_and_proxy_auth() {
        let token_dir = TempDir::new().unwrap();
        let token_config = write_settings_config(
            &token_dir,
            r#"[vault]
address = "https://vault.example.com"

[vault.pki]
expected_root_certs = "roots.pem"

[vault.auth]
method = "token_file"
token_file = "vault-token"

[ca]
source = "vault"
issuer = "exfilguard""#,
        );
        let token_settings = Settings::load(&Cli {
            command: None,
            config: Some(token_config),
        })
        .unwrap();
        let CaSettings::Vault(_) = token_settings.ca else {
            panic!("expected Vault CA settings");
        };
        let token_vault = token_settings.vault.expect("Vault settings");
        assert_eq!(
            token_vault.auth,
            VaultAuth::TokenFile {
                token_file: token_dir.path().join("vault-token")
            }
        );

        let proxy_dir = TempDir::new().unwrap();
        let proxy_config = write_settings_config(
            &proxy_dir,
            r#"[vault]
address = "https://vault.example.com"

[vault.pki]
expected_root_certs = "roots.pem"

[vault.auth]
method = "proxy"

[ca]
source = "vault"
issuer = "exfilguard""#,
        );
        let proxy_settings = Settings::load(&Cli {
            command: None,
            config: Some(proxy_config),
        })
        .unwrap();
        let CaSettings::Vault(_) = proxy_settings.ca else {
            panic!("expected Vault CA settings");
        };
        let proxy_vault = proxy_settings.vault.expect("Vault settings");
        assert_eq!(proxy_vault.auth, VaultAuth::Proxy {});
    }

    #[test]
    fn vault_configuration_validation_rejects_invalid_values() {
        let auth = VaultAuth::AppRole {
            mount: "approle".to_string(),
            role_id: "role-id".to_string(),
            secret_id_file: PathBuf::from("secret-id"),
        };

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.address = " ".to_string();
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.tls_server_name = Some(String::new());
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.namespace = Some(String::new());
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.pki.mount = String::new();
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_ca_settings();
        invalid.issuer = String::new();
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_ca_settings();
        invalid.intermediate_ttl = 0;
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_ca_settings();
        invalid.renewal_threshold = 0;
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_ca_settings();
        invalid.renewal_threshold = invalid.intermediate_ttl;
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.request_timeout = 0;
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.tls_client_key = None;
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth.clone());
        invalid.auth = VaultAuth::AppRole {
            mount: String::new(),
            role_id: "role-id".to_string(),
            secret_id_file: PathBuf::from("secret-id"),
        };
        assert!(invalid.validate().is_err());

        let mut invalid = valid_vault_settings(auth);
        invalid.auth = VaultAuth::AppRole {
            mount: "approle".to_string(),
            role_id: String::new(),
            secret_id_file: PathBuf::from("secret-id"),
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn load_rejects_removed_ca_dir_setting() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("exfilguard.toml");
        fs::write(
            &config_path,
            r#"
listen = "127.0.0.1:3128"
ca_dir = "ca"
clients = "clients.toml"
policies = "policies.toml"
"#,
        )
        .unwrap();

        let error = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("ca_dir") && error.to_string().contains("unknown field"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn load_merges_config_fragments_in_filename_order() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("exfilguard.toml");
        fs::write(
            &config_path,
            r#"
	listen = "127.0.0.1:3128"
	clients = "clients.toml"
	policies = "policies.toml"
	response_header_timeout = 30

	[ca]
	source = "builtin"
	dir = "ca"
"#,
        )
        .unwrap();
        let fragment_dir = dir.path().join("config.d");
        fs::create_dir(&fragment_dir).unwrap();
        fs::write(
            fragment_dir.join("10-long-polls.toml"),
            "response_header_timeout = 45\n",
        )
        .unwrap();
        fs::write(
            fragment_dir.join("20-local.toml"),
            "response_header_timeout = 60\n",
        )
        .unwrap();
        fs::write(fragment_dir.join("README"), "ignored").unwrap();

        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap();

        assert_eq!(settings.response_header_timeout, 60);
        assert_eq!(
            settings.ca,
            CaSettings::Builtin {
                dir: dir.path().join("ca")
            }
        );
        assert_eq!(settings.clients, dir.path().join("clients.toml"));
    }

    #[test]
    fn load_rejects_config_fragment_path_that_is_not_directory() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("exfilguard.toml");
        fs::write(&config_path, "").unwrap();
        fs::write(dir.path().join("config.d"), "not a directory").unwrap();

        let error = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap_err();

        assert!(
            error.to_string().contains("is not a directory"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn load_rejects_removed_persistent_leaf_cache_setting() {
        let dir = TempDir::new().unwrap();
        let config_path = dir.path().join("exfilguard.toml");
        fs::write(
            &config_path,
            r#"
	listen = "127.0.0.1:3128"
	clients = "clients.toml"
	policies = "policies.toml"
	cert_cache_dir = "leaf-cache"

	[ca]
	source = "builtin"
	dir = "ca"
"#,
        )
        .unwrap();

        let error = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("cert_cache_dir")
                && error.to_string().contains("unknown field"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_settings_validation_cache_enabled() {
        let settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            proxy_tls: None,
            relay: None,
            authentication: Default::default(),
            proxy_protocol: ProxyProtocolMode::Off,
            proxy_protocol_allowed_cidrs: None,
            allow_private_upstream_cidrs: Vec::new(),
            proxy_protocol_max_pending_connections: 1024,
            vault: None,
            ca: CaSettings::Builtin {
                dir: PathBuf::from("ca"),
            },
            clients: PathBuf::from("clients.toml"),
            policies: PathBuf::from("policies.toml"),
            clients_dir: None,
            policies_dir: None,
            authorization: None,
            log: LogFormat::Text,
            leaf_ttl: 3600,
            leaf_cache_capacity: 4096,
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
            max_request_header_size: 1024,
            max_response_header_size: 1024,
            max_request_body_size: 1024,
            // Cache enabled
            cache_dir: Some(PathBuf::from("cache")),
            cache_max_entry_size: 1024,
            cache_max_entries: 1024,
            cache_total_capacity: 1024,
            cache_sweeper_interval: 300,
            cache_sweeper_batch_size: 1000,
            metrics_listen: None,
            metrics_tls_cert: None,
            metrics_tls_key: None,
        };
        assert!(settings.validate().is_ok());

        let mut unlimited = settings.clone();
        unlimited.max_request_body_size = 0;
        assert!(unlimited.validate().is_ok());

        let mut invalid_ca = settings.clone();
        let mut vault = valid_vault_settings(VaultAuth::Proxy {});
        vault.request_timeout = 0;
        invalid_ca.vault = Some(vault);
        invalid_ca.ca = CaSettings::Vault(Box::new(valid_vault_ca_settings()));
        assert!(invalid_ca.validate().is_err());

        let mut invalid_leaf_cache = settings.clone();
        invalid_leaf_cache.leaf_cache_capacity = 0;
        assert!(invalid_leaf_cache.validate().is_err());

        let mut invalid_mint_concurrency = settings;
        invalid_mint_concurrency.leaf_mint_concurrency = 0;
        assert!(invalid_mint_concurrency.validate().is_err());
    }

    #[test]
    fn test_settings_validation_cache_invalid_sizes() {
        let mut settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            proxy_tls: None,
            relay: None,
            authentication: Default::default(),
            proxy_protocol: ProxyProtocolMode::Off,
            proxy_protocol_allowed_cidrs: None,
            allow_private_upstream_cidrs: Vec::new(),
            proxy_protocol_max_pending_connections: 1024,
            vault: None,
            ca: CaSettings::Builtin {
                dir: PathBuf::from("ca"),
            },
            clients: PathBuf::from("clients.toml"),
            policies: PathBuf::from("policies.toml"),
            clients_dir: None,
            policies_dir: None,
            authorization: None,
            log: LogFormat::Text,
            leaf_ttl: 3600,
            leaf_cache_capacity: 4096,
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
            max_request_header_size: 1024,
            max_response_header_size: 1024,
            max_request_body_size: 1024,
            // Cache enabled but invalid
            cache_dir: Some(PathBuf::from("cache")),
            cache_max_entry_size: 0,
            cache_max_entries: 1024,
            cache_total_capacity: 1024,
            cache_sweeper_interval: 300,
            cache_sweeper_batch_size: 1000,
            metrics_listen: None,
            metrics_tls_cert: None,
            metrics_tls_key: None,
        };
        assert!(settings.validate().is_err());

        settings.cache_max_entry_size = 1024;
        settings.cache_total_capacity = 0;
        assert!(settings.validate().is_err());

        settings.cache_total_capacity = 1024;
        settings.cache_max_entry_size = 1025;
        assert!(settings.validate().is_err());
    }

    #[test]
    fn test_settings_validation_cache_disabled_sizes_ignored() {
        let settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            proxy_tls: None,
            relay: None,
            authentication: Default::default(),
            proxy_protocol: ProxyProtocolMode::Off,
            proxy_protocol_allowed_cidrs: None,
            allow_private_upstream_cidrs: Vec::new(),
            proxy_protocol_max_pending_connections: 1024,
            vault: None,
            ca: CaSettings::Builtin {
                dir: PathBuf::from("ca"),
            },
            clients: PathBuf::from("clients.toml"),
            policies: PathBuf::from("policies.toml"),
            clients_dir: None,
            policies_dir: None,
            authorization: None,
            log: LogFormat::Text,
            leaf_ttl: 3600,
            leaf_cache_capacity: 4096,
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
            max_request_header_size: 1024,
            max_response_header_size: 1024,
            max_request_body_size: 1024,
            // Cache disabled (None), sizes should be ignored even if 0 (though defaults are non-zero)
            cache_dir: None,
            cache_max_entry_size: 0,
            cache_max_entries: 0,
            cache_total_capacity: 0,
            cache_sweeper_interval: 0,
            cache_sweeper_batch_size: 0,
            metrics_listen: None,
            metrics_tls_cert: None,
            metrics_tls_key: None,
        };
        // Should be OK because cache_dir is None
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn test_settings_validation_proxy_protocol_requires_allowlist() {
        let settings = Settings {
            listen: "127.0.0.1:0".parse().unwrap(),
            proxy_tls: None,
            relay: None,
            authentication: Default::default(),
            proxy_protocol: ProxyProtocolMode::Required,
            proxy_protocol_allowed_cidrs: None,
            allow_private_upstream_cidrs: Vec::new(),
            proxy_protocol_max_pending_connections: 1024,
            vault: None,
            ca: CaSettings::Builtin {
                dir: PathBuf::from("ca"),
            },
            clients: PathBuf::from("clients.toml"),
            policies: PathBuf::from("policies.toml"),
            clients_dir: None,
            policies_dir: None,
            authorization: None,
            log: LogFormat::Text,
            leaf_ttl: 3600,
            leaf_cache_capacity: 4096,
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
            max_request_header_size: 1024,
            max_response_header_size: 1024,
            max_request_body_size: 1024,
            cache_dir: None,
            cache_max_entry_size: 0,
            cache_max_entries: 0,
            cache_total_capacity: 0,
            cache_sweeper_interval: 0,
            cache_sweeper_batch_size: 0,
            metrics_listen: None,
            metrics_tls_cert: None,
            metrics_tls_key: None,
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn proxy_protocol_allowlist_matches_ipv4_mapped_peer() {
        let dir = TempDir::new().unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"proxy_protocol = "required"
proxy_protocol_allowed_cidrs = ["127.0.0.0/8"]

[ca]
source = "builtin"
dir = "ca-material""#,
        );
        let settings = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap();

        let mapped = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(settings.proxy_protocol_max_pending_connections, 1024);
        assert!(settings.proxy_protocol_allows_peer(mapped));
        assert!(!settings.proxy_protocol_allows_peer("::1".parse().unwrap()));
    }

    #[test]
    fn proxy_protocol_pending_limit_must_be_positive() {
        let dir = TempDir::new().unwrap();
        let config_path = write_settings_config(
            &dir,
            r#"proxy_protocol = "required"
proxy_protocol_allowed_cidrs = ["127.0.0.0/8"]
proxy_protocol_max_pending_connections = 0

[ca]
source = "builtin"
dir = "ca-material""#,
        );
        let error = Settings::load(&Cli {
            command: None,
            config: Some(config_path),
        })
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("proxy_protocol_max_pending_connections must be between 1"),
            "unexpected error: {error:#}"
        );
    }
}
