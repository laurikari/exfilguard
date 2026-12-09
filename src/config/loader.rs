use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use http::{Method, StatusCode};
use serde::Deserialize;

use super::{
    ValidatedConfig,
    model::{
        CacheConfig, Client, ClientSelector, Config, HttpsMode, MethodMatch, Policy, Rule,
        RuleAction, Scheme, UrlPattern,
    },
};
use crate::util::{IpOrCidr, canonicalize_ip_literal, parse_ip_or_cidr};

pub fn load_config<P: AsRef<Path>, Q: AsRef<Path>>(
    clients_path: P,
    policies_path: Q,
) -> Result<ValidatedConfig> {
    load_config_with_dirs(clients_path, None, policies_path, None)
}

pub fn load_config_with_dirs<P: AsRef<Path>, Q: AsRef<Path>>(
    clients_path: P,
    clients_dir: Option<&Path>,
    policies_path: Q,
    policies_dir: Option<&Path>,
) -> Result<ValidatedConfig> {
    let policies = load_policies(policies_path.as_ref(), policies_dir)?;
    let clients = load_clients(clients_path.as_ref(), clients_dir)?;
    let config = Config { clients, policies };
    super::ValidatedConfig::new(config)
}

fn load_clients(path: &Path, dir: Option<&Path>) -> Result<Vec<Client>> {
    let mut raw_clients = parse_clients_file(path)?;
    if let Some(dir) = dir {
        let files = collect_toml_files(dir, "clients")?;
        for file in files {
            raw_clients.extend(parse_clients_file(&file)?);
        }
    }

    let mut clients = Vec::with_capacity(raw_clients.len());
    for client in raw_clients {
        let RawClient {
            name,
            ip,
            cidr,
            policies: policy_names,
            authorization_service,
            password_hash,
            credential_limits,
            fallback,
            max_connections,
        } = client;

        let selector = parse_client_selector(&name, ip, cidr, fallback)?;

        let mut policy_refs = Vec::with_capacity(policy_names.len());
        for policy_name in policy_names {
            policy_refs.push(Arc::<str>::from(policy_name.as_str()));
        }

        let arc_name = Arc::<str>::from(name.as_str());
        let credential_limits = credential_limits
            .into_iter()
            .map(|limit| {
                Ok(super::CredentialLimit {
                    credential_reference: Arc::from(limit.credential_reference),
                    origin_scope: parse_url_pattern(&limit.origin_scope).with_context(|| {
                        format!("client '{name}' has invalid credential_limit origin_scope")
                    })?,
                    query_present: limit.query_present,
                    protected_headers: Arc::from(
                        limit
                            .protected_headers
                            .into_iter()
                            .map(Arc::<str>::from)
                            .collect::<Vec<_>>()
                            .into_boxed_slice(),
                    ),
                    body_access: limit.body_access,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        clients.push(Client {
            name: arc_name,
            selector,
            policies: Arc::from(policy_refs.into_boxed_slice()),
            authorization_service: authorization_service.map(Arc::from),
            password_hash: password_hash
                .map(|hash| crate::authentication::PasswordHash::parse(&hash))
                .transpose()
                .with_context(|| format!("client '{name}' has an invalid password_hash"))?,
            credential_limits: Arc::from(credential_limits.into_boxed_slice()),
            max_connections,
        });
    }

    Ok(clients)
}

fn parse_client_selector(
    name: &str,
    ip: Option<String>,
    cidr: Option<String>,
    fallback: bool,
) -> Result<ClientSelector> {
    if fallback {
        if ip.is_some() || cidr.is_some() {
            bail!(
                "fallback client '{}' must not specify either ip or cidr",
                name
            );
        }
        return Ok(ClientSelector::Fallback);
    }

    let selector = match (ip, cidr) {
        (Some(ip), None) => match parse_ip_or_cidr(&ip)? {
            IpOrCidr::Ip(addr) => Some(ClientSelector::Ip(addr)),
            IpOrCidr::Cidr(_) => bail!("client '{}' ip must not be a CIDR", name),
        },
        (None, Some(cidr)) => match parse_ip_or_cidr(&cidr)? {
            IpOrCidr::Cidr(net) => Some(ClientSelector::Cidr(net)),
            IpOrCidr::Ip(_) => bail!("client '{}' cidr must include slash notation", name),
        },
        (None, None) => None,
        (Some(_), Some(_)) => bail!("client '{}' must not specify both ip and cidr", name),
    };
    selector.ok_or_else(|| anyhow!("client '{}' must specify either ip or cidr", name))
}

fn load_policies(path: &Path, dir: Option<&Path>) -> Result<Vec<Policy>> {
    let mut raw_policies = parse_policies_file(path)?;
    if let Some(dir) = dir {
        let files = collect_toml_files(dir, "policies")?;
        for file in files {
            raw_policies.extend(parse_policies_file(&file)?);
        }
    }
    let mut policies = Vec::with_capacity(raw_policies.len());
    for policy in raw_policies {
        let RawPolicy { name, rules } = policy;
        let mut compiled_rules = Vec::with_capacity(rules.len());
        let policy_name = Arc::<str>::from(name.as_str());
        for (idx, rule) in rules.into_iter().enumerate() {
            let action = parse_action(&name, &rule)?;
            let methods = parse_methods(&rule)?;
            let url_pattern = match &rule.url_pattern {
                Some(pattern) => Some(parse_url_pattern(pattern).with_context(|| {
                    format!("policy '{}' rule {idx} has invalid url_pattern", name)
                })?),
                None => None,
            };
            let https_mode = parse_https_mode(&name, idx, &rule)?;
            let id = Arc::<str>::from(format!("{}#{}", policy_name, idx));
            compiled_rules.push(Rule {
                id,
                action,
                methods,
                url_pattern,
                query_present: rule.query_present,
                https_mode,
                allow_websocket: rule.allow_websocket,
                cache: rule.cache.map(|c| CacheConfig {
                    force_cache_duration: c.force_cache_duration,
                }),
            });
        }

        policies.push(Policy {
            name: policy_name,
            rules: Arc::from(compiled_rules.into_boxed_slice()),
        });
    }

    Ok(policies)
}

fn parse_clients_file(path: &Path) -> Result<Vec<RawClient>> {
    let data = fs::read_to_string(path)
        .with_context(|| format!("failed to read clients config at {}", path.display()))?;
    let doc: ClientsDoc = toml::from_str(&data)
        .map_err(|mut error: toml::de::Error| {
            // Client source excerpts can contain password hashes.
            error.set_input(None);
            error
        })
        .with_context(|| format!("failed to parse clients config at {}", path.display()))?;
    Ok(doc.clients)
}

fn parse_policies_file(path: &Path) -> Result<Vec<RawPolicy>> {
    let data = fs::read_to_string(path)
        .with_context(|| format!("failed to read policies config at {}", path.display()))?;
    let doc: PoliciesDoc = toml::from_str(&data)
        .map_err(|mut error: toml::de::Error| {
            // Policy source excerpts can contain sensitive URL queries.
            error.set_input(None);
            error
        })
        .with_context(|| format!("failed to parse policies config at {}", path.display()))?;
    Ok(doc.policies)
}

fn collect_toml_files(dir: &Path, kind: &str) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    if !dir.is_dir() {
        bail!(
            "{} config directory {} is not a directory",
            kind,
            dir.display()
        );
    }

    let mut files = Vec::new();
    let entries = fs::read_dir(dir)
        .with_context(|| format!("failed to read {} config directory {}", kind, dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "failed to read entry in {} directory {}",
                kind,
                dir.display()
            )
        })?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to stat {} entry {}", kind, path.display()))?;
        if file_type.is_file() && is_toml_file(&path) {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn is_toml_file(path: &Path) -> bool {
    path.extension()
        .and_then(OsStr::to_str)
        .map(|ext| ext.eq_ignore_ascii_case("toml"))
        .unwrap_or(false)
}

fn parse_action(policy: &str, rule: &RawRule) -> Result<RuleAction> {
    let action = rule
        .action
        .as_deref()
        .ok_or_else(|| anyhow!("policy '{}' rule missing action", policy))?;
    match action {
        "ALLOW" => {
            if rule.status.is_some() {
                bail!("policy '{}' ALLOW rule must not set status", policy);
            }
            if rule.body.is_some() {
                bail!("policy '{}' ALLOW rule must not set body", policy);
            }
            if rule.reason.is_some() {
                bail!("policy '{}' ALLOW rule must not set reason", policy);
            }
            Ok(RuleAction::Allow)
        }
        "DENY" => {
            let raw_status = rule
                .status
                .ok_or_else(|| anyhow!("policy '{}' DENY rule must set status", policy))?;
            let status = StatusCode::from_u16(raw_status).with_context(|| {
                format!(
                    "policy '{}' DENY rule has invalid status code {}",
                    policy, raw_status
                )
            })?;
            let reason = rule
                .reason
                .as_ref()
                .map(|reason| Arc::<str>::from(reason.as_str()));
            let body = rule.body.clone().map(Arc::<str>::from);
            Ok(RuleAction::Deny {
                status,
                reason,
                body,
            })
        }
        other => bail!("policy '{}' has unsupported action '{}'", policy, other),
    }
}

fn parse_methods(rule: &RawRule) -> Result<MethodMatch> {
    match &rule.methods {
        None => Ok(MethodMatch::Any),
        Some(methods) if methods.is_empty() => bail!("methods array must not be empty"),
        Some(methods) => {
            if methods.len() == 1 && methods[0].eq_ignore_ascii_case("ANY") {
                return Ok(MethodMatch::Any);
            }
            let mut seen = HashSet::new();
            let mut parsed = Vec::with_capacity(methods.len());
            for method in methods {
                if method.eq_ignore_ascii_case("ANY") {
                    bail!("methods array must not mix ANY with explicit methods");
                }
                let normalized = method.to_ascii_uppercase();
                let parsed_method: Method = normalized
                    .parse()
                    .with_context(|| format!("invalid HTTP method '{}' in policy rule", method))?;
                if !seen.insert(parsed_method.clone()) {
                    bail!("duplicate HTTP method '{}' in policy rule", method);
                }
                parsed.push(parsed_method);
            }
            Ok(MethodMatch::List(parsed))
        }
    }
}

pub(crate) fn parse_url_pattern(raw: &str) -> Result<UrlPattern> {
    if raw.contains('#') {
        bail!("URL pattern must not contain a URI fragment");
    }
    let (url, query) = match raw.split_once('?') {
        Some((url, query)) => (url, Some(query)),
        None => (raw, None),
    };
    if let Some(query) = query {
        super::validate_query(query)?;
    }
    let (scheme_part, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow!("pattern must include scheme"))?;
    let scheme = match scheme_part {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        other => bail!("unsupported scheme '{}'", other),
    };

    if rest.is_empty() {
        bail!("pattern must include host");
    }

    let mut host_and_path = rest.splitn(2, '/');
    let host_port = host_and_path
        .next()
        .ok_or_else(|| anyhow!("pattern missing host"))?;

    let (raw_host, port) = parse_host_and_port(host_port)?;
    super::validate_host_pattern(raw_host)?;
    let host = canonicalize_ip_literal(raw_host).unwrap_or_else(|| raw_host.to_string());

    let path = host_and_path
        .next()
        .map(|path| format!("/{}", path))
        .or_else(|| query.map(|_| "/".to_string()));
    if let Some(path_ref) = path.as_ref() {
        super::validate_path_pattern(path_ref)?;
    }

    Ok(UrlPattern {
        scheme,
        host: Arc::<str>::from(host),
        port,
        path: path.map(Arc::<str>::from),
        query: query.map(Arc::<str>::from),
        original: Arc::<str>::from(raw.to_string()),
    })
}

fn parse_host_and_port(value: &str) -> Result<(&str, Option<u16>)> {
    if value.starts_with('[') {
        let end = value
            .find(']')
            .ok_or_else(|| anyhow!("invalid IPv6 host pattern"))?;
        let host = &value[1..end];
        host.parse::<std::net::Ipv6Addr>()
            .context("bracketed host pattern must be an IPv6 address")?;
        let rest = &value[end + 1..];
        if rest.is_empty() {
            return Ok((host, None));
        }
        let port = rest
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("invalid port delimiter in host"))?;
        let port_num: u16 = port
            .parse()
            .with_context(|| format!("invalid port '{}'", port))?;
        return Ok((host, Some(port_num)));
    }

    if let Some((host_part, port_part)) = value.rsplit_once(':')
        && !port_part.is_empty()
        && port_part.chars().all(|c| c.is_ascii_digit())
    {
        let port_num: u16 = port_part.parse().context("invalid port")?;
        if host_part.is_empty() {
            bail!("host must not be empty");
        }
        return Ok((host_part, Some(port_num)));
    }

    if value.is_empty() {
        bail!("host must not be empty");
    }

    Ok((value, None))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientsDoc {
    #[serde(default, rename = "client")]
    clients: Vec<RawClient>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    name: String,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    cidr: Option<String>,
    #[serde(default)]
    policies: Vec<String>,
    #[serde(default)]
    authorization_service: Option<String>,
    #[serde(default)]
    password_hash: Option<String>,
    #[serde(default, rename = "credential_limit")]
    credential_limits: Vec<RawCredentialLimit>,
    #[serde(default)]
    fallback: bool,
    #[serde(default = "default_client_max_connections")]
    max_connections: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredentialLimit {
    credential_reference: String,
    origin_scope: String,
    #[serde(default)]
    query_present: Option<bool>,
    protected_headers: Vec<String>,
    #[serde(default)]
    body_access: super::BodyAccess,
}

const fn default_client_max_connections() -> usize {
    super::model::DEFAULT_CLIENT_MAX_CONNECTIONS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoliciesDoc {
    #[serde(default, rename = "policy")]
    policies: Vec<RawPolicy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    name: String,
    #[serde(default, rename = "rule")]
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCacheConfig {
    #[serde(default)]
    force_cache_duration: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(default)]
    url_pattern: Option<String>,
    #[serde(default)]
    query_present: Option<bool>,
    #[serde(default)]
    methods: Option<Vec<String>>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    https_mode: Option<String>,
    #[serde(default)]
    allow_websocket: bool,
    #[serde(default)]
    cache: Option<RawCacheConfig>,
}

fn parse_https_mode(policy: &str, idx: usize, rule: &RawRule) -> Result<HttpsMode> {
    match rule.https_mode.as_deref() {
        Some("inspect" | "INSPECT") | None => Ok(HttpsMode::Inspect),
        Some("tunnel" | "TUNNEL") => Ok(HttpsMode::Tunnel),
        Some(other) => bail!(
            "policy '{}' rule {}: unsupported https_mode '{}'",
            policy,
            idx,
            other
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use tempfile::{NamedTempFile, TempDir};

    fn write_temp(content: &str) -> NamedTempFile {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(content.as_bytes()).unwrap();
        file
    }

    fn write_dir_file(dir: &TempDir, name: &str, content: &str) {
        let path = dir.path().join(name);
        fs::write(path, content).unwrap();
    }

    #[test]
    fn policy_query_errors_do_not_echo_query_contents() {
        const SECRET: &str = "query-secret-sentinel";
        let malformed = write_temp(&format!(
            "[[policy]]\nname = \"p\"\n[[policy.rule]]\naction = \"ALLOW\"\nurl_pattern = \"https://example.com/?{SECRET}\" invalid\n"
        ));
        let error = parse_policies_file(malformed.path()).unwrap_err();
        assert!(!format!("{error:?}").contains(SECRET));

        for suffix in [format!("{SECRET}#fragment"), format!("{SECRET} bad")] {
            let policies = write_temp(&format!(
                "[[policy]]\nname = \"p\"\n[[policy.rule]]\naction = \"ALLOW\"\nurl_pattern = \"https://example.com/?{suffix}\"\n"
            ));
            let error = load_policies(policies.path(), None).unwrap_err();
            assert!(format!("{error:#}").contains("invalid url_pattern"));
            assert!(!format!("{error:?}").contains(SECRET));
        }
    }

    #[test]
    fn load_valid_configs() {
        let clients = write_temp(
            r#"[[client]]
name = "localhost"
ip = "127.0.0.1"
policies = ["allow"]
max_connections = 64

[[client]]
name = "default"
policies = ["deny"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "deny"
  [[policy.rule]]
  action = "DENY"
  status = 403

[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  url_pattern = "http://example.com/api/**"
  methods = ["GET", "POST"]
"#,
        );

        let config = load_config(clients.path(), policies.path()).expect("load config");
        assert_eq!(config.clients.len(), 2);
        assert_eq!(config.policies.len(), 2);
        assert_eq!(config.clients[0].max_connections, 64);
        assert_eq!(
            config.clients[1].max_connections,
            super::super::model::DEFAULT_CLIENT_MAX_CONNECTIONS
        );
    }

    #[test]
    fn reject_zero_client_connection_limit() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["deny"]
fallback = true
max_connections = 0
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "deny"
  [[policy.rule]]
  action = "DENY"
  status = 403
"#,
        );

        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("max_connections must be greater than 0"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn reject_unknown_policy() {
        let clients = write_temp(
            r#"[[client]]
name = "test"
policies = ["missing"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "only"
  [[policy.rule]]
  action = "DENY"
  status = 403
"#,
        );

        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(err.to_string().contains("unknown policy"));
    }

    #[test]
    fn deny_reason_parsed() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["deny"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "deny"
  [[policy.rule]]
  action = "DENY"
  status = 470
  reason = "Policy Blocked"
"#,
        );

        let config = load_config(clients.path(), policies.path()).expect("load config");
        let policy = &config.policies[0];
        match &policy.rules[0].action {
            RuleAction::Deny { reason, .. } => {
                assert_eq!(reason.as_ref().map(|r| r.as_ref()), Some("Policy Blocked"))
            }
            other => panic!("expected deny action, got {:?}", other),
        }
    }

    #[test]
    fn load_literal_asterisk_pattern_from_toml_string_forms() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  url_pattern = 'https://example.com/files/\*'

  [[policy.rule]]
  action = "ALLOW"
  url_pattern = "https://example.com/files/\\*"
"#,
        );

        let config = load_config(clients.path(), policies.path()).expect("load config");
        for rule in config.policies[0].rules.iter() {
            assert_eq!(
                rule.url_pattern.as_ref().unwrap().path.as_deref(),
                Some(r"/files/\*")
            );
        }
    }

    #[test]
    fn reject_duplicate_client_ip() {
        let clients = write_temp(
            r#"[[client]]
name = "a"
ip = "10.0.0.5"
policies = ["allow"]

[[client]]
name = "b"
ip = "10.0.0.5"
policies = ["allow"]

[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(err.to_string().contains("already claimed"));
    }

    #[test]
    fn reject_overlapping_client_cidrs() {
        let clients = write_temp(
            r#"[[client]]
name = "finance"
cidr = "10.10.1.0/24"
policies = ["allow"]
fallback = false

[[client]]
name = "ops"
cidr = "10.10.1.128/25"
policies = ["allow"]

[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(err.to_string().contains("overlaps"));
    }

    #[test]
    fn reject_ip_overlaps_cidr() {
        let clients = write_temp(
            r#"[[client]]
name = "range"
cidr = "10.10.1.0/24"
policies = ["allow"]

[[client]]
name = "pin"
ip = "10.10.1.5"
policies = ["allow"]

[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(err.to_string().contains("overlaps"));
    }

    #[test]
    fn selectorless_fallback_is_order_independent() {
        let fallback_first = r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true

[[client]]
name = "finance"
cidr = "10.10.1.0/24"
policies = ["allow"]
"#;
        let explicit_first = r#"[[client]]
name = "finance"
cidr = "10.10.1.0/24"
policies = ["allow"]

[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#;
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        for input in [fallback_first, explicit_first] {
            let clients = write_temp(input);
            let config = load_config(clients.path(), policies.path()).expect("config should load");
            assert_eq!(config.clients.len(), 2);
            assert!(
                config
                    .clients
                    .iter()
                    .find(|client| client.name.as_ref() == "default")
                    .is_some_and(|client| matches!(client.selector, ClientSelector::Fallback))
            );

            let compiled = Arc::new(
                crate::policy::compile::compile_config(&config).expect("config should compile"),
            );
            let snapshot = crate::policy::matcher::PolicySnapshot::new(compiled);
            let resolved = snapshot
                .resolve_client("10.10.1.200".parse().expect("test IP"))
                .expect("explicit client should resolve");
            assert_eq!(resolved.name.as_ref(), "finance");
        }
    }

    #[test]
    fn reject_selector_on_fallback_client() {
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );

        for selector in [r#"ip = "10.10.1.200""#, r#"cidr = "10.10.1.0/24""#] {
            let clients = write_temp(&format!(
                r#"[[client]]
name = "default"
{selector}
policies = ["allow"]
fallback = true
"#
            ));
            let err = load_config(clients.path(), policies.path()).unwrap_err();
            assert!(
                err.to_string()
                    .contains("fallback client 'default' must not specify either ip or cidr"),
                "unexpected error: {err:#}"
            );
        }
    }

    #[test]
    fn reject_tunnel_mode_without_connect_methods() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["pass"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "pass"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["ANY"]
  url_pattern = "https://example.com/**"
  https_mode = "tunnel"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("https_mode=\"tunnel\" rules must restrict methods to CONNECT")
        );
    }

    #[test]
    fn reject_connect_rule_without_wildcard_path() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["pass"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "pass"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["CONNECT"]
  url_pattern = "https://example.com/strict"
  https_mode = "tunnel"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("CONNECT rules require https:// url_pattern ending with '/**'")
        );
    }

    #[test]
    fn reject_connect_rule_after_non_connect_rule() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["GET"]
  url_pattern = "https://example.com/**"

  [[policy.rule]]
  action = "ALLOW"
  methods = ["CONNECT"]
  url_pattern = "https://example.com/**"
  https_mode = "tunnel"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("CONNECT rules must appear before non-CONNECT rules")
        );
    }

    #[test]
    fn reject_legacy_inspect_payload_field() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["GET"]
  url_pattern = "https://example.com/**"
  inspect_payload = true
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        let err_text = format!("{err:#}");
        assert!(err_text.contains("unknown field `inspect_payload`"));
    }

    #[test]
    fn reject_legacy_splice_field() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["CONNECT"]
  url_pattern = "https://example.com/**"
  splice = true
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        let err_text = format!("{err:#}");
        assert!(err_text.contains("unknown field `splice`"));
    }

    #[test]
    fn allow_explicit_connect_tunnel_rule() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["CONNECT"]
  url_pattern = "https://example.com/**"
  https_mode = "tunnel"
"#,
        );
        let config = load_config(clients.path(), policies.path()).expect("config should load");
        assert_eq!(config.policies.len(), 1);
        assert_eq!(config.policies[0].rules.len(), 1);
    }

    #[test]
    fn reject_unknown_rule_field() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["GET"]
  url_pattern = "http://example.com/**"
  mystery = true
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        let err_text = format!("{err:#}");
        assert!(err_text.contains("unknown field `mystery`"));
    }

    #[test]
    fn reject_connect_combined_with_other_methods() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["CONNECT", "GET"]
  url_pattern = "https://example.com/**"
"#,
        );
        let err = load_config(clients.path(), policies.path()).unwrap_err();
        assert!(
            err.to_string()
                .contains("CONNECT method must not be combined with other methods")
        );
    }

    #[test]
    fn loads_client_authorization_service_and_credential_limits() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
authorization_service = "central"

[[client.credential_limit]]
credential_reference = "customer-api"
origin_scope = "https://api.example.com/v1/**"
protected_headers = ["authorization"]
body_access = "bounded_payload"
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );

        let config = load_config(clients.path(), policies.path()).expect("config should load");
        let client = &config.clients[0];
        assert_eq!(client.authorization_service.as_deref(), Some("central"));
        assert_eq!(client.credential_limits.len(), 1);
        assert_eq!(
            client.credential_limits[0].credential_reference.as_ref(),
            "customer-api"
        );
        assert_eq!(
            client.credential_limits[0].body_access,
            crate::config::BodyAccess::BoundedPayload
        );
    }

    #[test]
    fn clients_directory_is_loaded() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let clients_dir = TempDir::new().unwrap();
        write_dir_file(
            &clients_dir,
            "workers.toml",
            r#"[[client]]
name = "workers"
cidr = "10.0.0.0/25"
policies = ["allow"]
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        let config = load_config_with_dirs(
            clients.path(),
            Some(clients_dir.path()),
            policies.path(),
            None,
        )
        .expect("config should load with clients.d");
        assert_eq!(config.clients.len(), 2);
    }

    #[test]
    fn duplicate_policy_names_across_directory_are_rejected() {
        let clients = write_temp(
            r#"[[client]]
name = "default"
policies = ["allow"]
fallback = true
"#,
        );
        let policies = write_temp(
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        let policies_dir = TempDir::new().unwrap();
        write_dir_file(
            &policies_dir,
            "dup.toml",
            r#"[[policy]]
name = "allow"
  [[policy.rule]]
  action = "ALLOW"
"#,
        );
        let err = load_config_with_dirs(
            clients.path(),
            None,
            policies.path(),
            Some(policies_dir.path()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("duplicate policy name"));
    }
}
