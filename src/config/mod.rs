mod loader;
pub mod model;

use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::Deref;

use anyhow::{Context, Result, bail, ensure};
use http::Method;
use ipnet::IpNet;

pub(crate) use loader::parse_url_pattern;
pub use loader::{load_config, load_config_with_dirs};
pub use model::{
    BodyAccess, Client, ClientSelector, Config, CredentialLimit, HttpsMode, MethodMatch, Policy,
    Rule, RuleAction, Scheme, UrlPattern,
};

use crate::util::{cidrs_overlap, reject_legacy_ipv4};

pub(crate) const MAX_CACHE_TTL_SECONDS: u64 = 1 << 31;

fn methods_include_connect(methods: &MethodMatch) -> bool {
    match methods {
        MethodMatch::Any => false,
        MethodMatch::List(list) => list.contains(&Method::CONNECT),
    }
}

fn methods_connect_only(methods: &MethodMatch) -> bool {
    match methods {
        MethodMatch::Any => false,
        MethodMatch::List(list) => list.len() == 1 && list[0] == Method::CONNECT,
    }
}

fn validate_host_pattern(host: &str) -> Result<()> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }

    if host.contains('/') {
        bail!("host must not contain '/'");
    }

    if host.chars().any(|c| c.is_whitespace()) {
        bail!("host must not contain whitespace");
    }

    for label in host.split('.') {
        if label.is_empty() {
            bail!("host contains empty label");
        }
        if label == "*" || label == "**" {
            continue;
        }
        if label.contains("**") {
            bail!("'**' may only appear as entire host label");
        }
        for ch in label.chars() {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '*' {
                continue;
            }
            bail!("host label '{}' contains invalid character '{}'", label, ch);
        }
    }

    if !host.contains('*') {
        reject_legacy_ipv4(host)?;
    }
    Ok(())
}

fn validate_path_pattern(path: &str) -> Result<()> {
    crate::canonical_path::pattern_regex(path).map(|_| ())
}

/// Query matching is lexical: use transport syntax without decoding or rewriting.
fn validate_query(query: &str) -> Result<()> {
    let target = format!("/?{query}");
    let parsed: http::uri::PathAndQuery = target
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid query syntax in URL pattern"))?;
    ensure!(
        parsed.as_str() == target,
        "invalid query syntax in URL pattern"
    );
    Ok(())
}

fn validate_query_constraint(pattern: Option<&UrlPattern>, present: Option<bool>) -> Result<()> {
    if let Some(query) = pattern.and_then(|pattern| pattern.query.as_deref()) {
        validate_query(query)?;
        ensure!(
            present != Some(false),
            "query suffix contradicts query_present = false"
        );
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<()> {
    if reason.trim().is_empty() {
        bail!("reason must not be empty");
    }
    if let Some(byte) = reason
        .bytes()
        .find(|byte| !matches!(byte, b'\t' | 0x20..=0x7e | 0x80..=0xff))
    {
        bail!("reason contains invalid HTTP status-line byte 0x{byte:02x}");
    }
    Ok(())
}

fn validate_connect_pattern(
    policy: &str,
    idx: usize,
    url_pattern: &Option<UrlPattern>,
) -> Result<()> {
    let pattern = url_pattern.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "policy '{}' rule {}: CONNECT rules require https:// url_pattern ending with '/**'",
            policy,
            idx
        )
    })?;
    if pattern.scheme != Scheme::Https {
        bail!(
            "policy '{}' rule {}: CONNECT rules must use https:// url_pattern",
            policy,
            idx
        );
    }
    match pattern.path.as_ref().map(|path| path.as_ref()) {
        Some("/**") => Ok(()),
        _ => bail!(
            "policy '{}' rule {}: CONNECT rules require https:// url_pattern ending with '/**'",
            policy,
            idx
        ),
    }
}

fn validate_rule_constraints(
    policy: &str,
    idx: usize,
    https_mode: HttpsMode,
    methods: &MethodMatch,
    url_pattern: &Option<UrlPattern>,
) -> Result<()> {
    let connect_only = methods_connect_only(methods);
    match https_mode {
        HttpsMode::Inspect => {
            if connect_only {
                bail!(
                    "policy '{}' rule {}: CONNECT rules must set https_mode = \"tunnel\"",
                    policy,
                    idx
                );
            }
            Ok(())
        }
        HttpsMode::Tunnel => {
            if !connect_only {
                bail!(
                    "policy '{}' rule {}: https_mode=\"tunnel\" rules must restrict methods to CONNECT",
                    policy,
                    idx
                );
            }
            validate_connect_pattern(policy, idx, url_pattern)
        }
    }
}

pub(crate) fn validate_policy_rules(policy: &Policy) -> Result<()> {
    if policy.rules.is_empty() {
        bail!("policy '{}' must contain at least one rule", policy.name);
    }

    let mut seen_non_connect_rule = false;
    for (idx, rule) in policy.rules.iter().enumerate() {
        if rule.allow_websocket {
            ensure!(
                matches!(rule.action, RuleAction::Allow)
                    && rule.https_mode == HttpsMode::Inspect
                    && matches!(&rule.methods, MethodMatch::List(methods) if methods == &[Method::GET])
                    && rule
                        .url_pattern
                        .as_ref()
                        .is_some_and(|url| url.scheme == Scheme::Https),
                "policy '{}' rule {idx}: allow_websocket requires an HTTPS inspection ALLOW restricted to GET",
                policy.name
            );
        }
        let has_connect = methods_include_connect(&rule.methods);
        let is_connect_only = methods_connect_only(&rule.methods);
        if has_connect && !is_connect_only {
            bail!(
                "policy '{}' rule {}: CONNECT method must not be combined with other methods",
                policy.name,
                idx
            );
        }
        if is_connect_only {
            if seen_non_connect_rule {
                bail!(
                    "policy '{}' rule {}: CONNECT rules must appear before non-CONNECT rules",
                    policy.name,
                    idx
                );
            }
        } else {
            seen_non_connect_rule = true;
        }

        if let Some(pattern) = &rule.url_pattern {
            validate_host_pattern(pattern.host.as_ref())
                .with_context(|| format!("policy '{}' has invalid url_pattern", policy.name))?;
            if let Some(path) = &pattern.path {
                validate_path_pattern(path.as_ref())
                    .with_context(|| format!("policy '{}' has invalid url_pattern", policy.name))?;
            }
        }

        if let RuleAction::Deny { status, reason, .. } = &rule.action {
            ensure!(
                (400..=599).contains(&status.as_u16()),
                "policy '{}' DENY rule {} status must be between 400 and 599 (got {})",
                policy.name,
                idx,
                status
            );
            if let Some(reason) = reason {
                validate_reason(reason).with_context(|| {
                    format!(
                        "policy '{}' DENY rule has invalid reason phrase '{}'",
                        policy.name, reason
                    )
                })?;
            }
        }

        if let Some(force_cache_duration) = rule
            .cache
            .as_ref()
            .and_then(|cache| cache.force_cache_duration)
        {
            ensure!(
                force_cache_duration <= MAX_CACHE_TTL_SECONDS,
                "policy '{}' rule {} force_cache_duration must not exceed {} seconds (got {})",
                policy.name,
                idx,
                MAX_CACHE_TTL_SECONDS,
                force_cache_duration
            );
        }

        validate_query_constraint(rule.url_pattern.as_ref(), rule.query_present).with_context(
            || {
                format!(
                    "policy '{}' rule {idx} has invalid query constraint",
                    policy.name
                )
            },
        )?;
        if is_connect_only {
            ensure!(
                rule.query_present.is_none()
                    && rule
                        .url_pattern
                        .as_ref()
                        .is_none_or(|pattern| pattern.query.is_none()),
                "policy '{}' rule {idx}: CONNECT rules cannot constrain queries",
                policy.name
            );
        }

        validate_rule_constraints(
            policy.name.as_ref(),
            idx,
            rule.https_mode,
            &rule.methods,
            &rule.url_pattern,
        )?;
    }

    Ok(())
}

fn validate_config(config: &Config) -> Result<()> {
    ensure!(
        !config.policies.is_empty(),
        "policies config must define at least one policy"
    );

    let mut policy_names = HashSet::new();
    for policy in &config.policies {
        if !policy_names.insert(policy.name.as_ref()) {
            bail!("duplicate policy name '{}'", policy.name);
        }
        validate_policy_rules(policy)?;
    }

    let mut client_names = HashSet::new();
    let mut password_profile: Option<&crate::authentication::PasswordHash> = None;
    for client in &config.clients {
        if !client_names.insert(client.name.as_ref()) {
            bail!("duplicate client name '{}'", client.name);
        }
        if client.policies.is_empty() {
            bail!(
                "client '{}' must reference at least one policy",
                client.name
            );
        }
        for policy_name in client.policies.iter() {
            if !policy_names.contains(policy_name.as_ref()) {
                bail!(
                    "client '{}' references unknown policy '{}'",
                    client.name,
                    policy_name
                );
            }
        }
        if client
            .authorization_service
            .as_ref()
            .is_some_and(|service| service.trim().is_empty())
        {
            bail!(
                "client '{}' authorization_service must not be empty",
                client.name
            );
        }
        if let Some(hash) = &client.password_hash {
            ensure!(
                crate::authentication::hash::valid_username(&client.name),
                "password client name must contain 1 to 128 printable ASCII bytes without whitespace or colons"
            );
            ensure!(
                client.authorization_service.is_none() && client.credential_limits.is_empty(),
                "password client '{}' cannot use authorization_service or credential limits",
                client.name
            );
            ensure!(
                !matches!(client.selector, ClientSelector::Fallback),
                "password client '{}' must specify ip or cidr",
                client.name
            );
            if let Some(first) = password_profile {
                ensure!(
                    hash.same_profile(first),
                    "password client '{}' has a different verification profile; all password clients must use the same algorithm, parameters, and salt/digest lengths",
                    client.name
                );
            } else {
                password_profile = Some(hash);
            }
        }
        if client.authorization_service.is_none() && !client.credential_limits.is_empty() {
            bail!(
                "client '{}' defines credential limits without an authorization_service",
                client.name
            );
        }
        for (index, limit) in client.credential_limits.iter().enumerate() {
            validate_query_constraint(Some(&limit.origin_scope), limit.query_present)
                .with_context(|| {
                    format!(
                        "client '{}' credential_limit[{index}] has invalid query constraint",
                        client.name
                    )
                })?;
            ensure!(
                !limit.credential_reference.trim().is_empty(),
                "client '{}' credential_limit[{index}].credential_reference must not be empty",
                client.name
            );
            ensure!(
                !limit.protected_headers.is_empty(),
                "client '{}' credential_limit[{index}].protected_headers must not be empty",
                client.name
            );
            let mut names = HashSet::new();
            for name in limit.protected_headers.iter() {
                let parsed = http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    anyhow::anyhow!(
                        "client '{}' credential_limit[{index}] contains invalid protected header name '{}'",
                        client.name,
                        name
                    )
                })?;
                ensure!(
                    names.insert(parsed),
                    "client '{}' credential_limit[{index}] contains duplicate protected header '{}'",
                    client.name,
                    name
                );
            }
        }
    }

    validate_clients(&config.clients)
}

/// Ensures that client selectors do not conflict and exactly one fallback is defined.
///
/// This remains the single semantic check used by loaded configs, runtime
/// reloads, and programmatic configs so those paths keep identical guarantees.
pub fn validate_clients(clients: &[Client]) -> Result<()> {
    let mut fallback_seen = false;
    for (index, client) in clients.iter().enumerate() {
        ensure!(
            client.max_connections > 0,
            "client '{}' max_connections must be greater than 0 (got {})",
            client.name,
            client.max_connections
        );
        match &client.selector {
            ClientSelector::Fallback => {
                ensure!(
                    !fallback_seen,
                    "multiple fallback clients defined; exactly one client must set fallback=true"
                );
                fallback_seen = true;
            }
            ClientSelector::Ip(IpAddr::V6(addr)) if addr.to_ipv4_mapped().is_some() => {
                bail!(
                    "client '{}' IP {} is an IPv4-mapped IPv6 address; use IPv4 selector '{}'",
                    client.name,
                    addr,
                    addr.to_ipv4_mapped().unwrap()
                );
            }
            ClientSelector::Cidr(IpNet::V6(net))
                if net.prefix_len() >= 96 && net.network().to_ipv4_mapped().is_some() =>
            {
                bail!(
                    "client '{}' CIDR {} is an IPv4-mapped IPv6 range; use IPv4 CIDR '{}/{}'",
                    client.name,
                    net,
                    net.network().to_ipv4_mapped().unwrap(),
                    net.prefix_len() - 96
                );
            }
            _ => {}
        }
        if client.password_hash.is_some() {
            continue;
        }
        for previous in &clients[..index] {
            if previous.password_hash.is_some()
                || previous.authorization_service.is_some()
                    != client.authorization_service.is_some()
            {
                continue;
            }
            match (&client.selector, &previous.selector) {
                (ClientSelector::Ip(addr), ClientSelector::Ip(other)) if addr == other => {
                    bail!(
                        "client '{}' specifies IP {} which is already claimed by client '{}'",
                        client.name,
                        addr,
                        previous.name
                    );
                }
                (ClientSelector::Ip(addr), ClientSelector::Cidr(net)) if net.contains(addr) => {
                    bail!(
                        "client '{}' IP {} overlaps with client '{}' CIDR {}",
                        client.name,
                        addr,
                        previous.name,
                        net
                    );
                }
                (ClientSelector::Cidr(net), ClientSelector::Ip(addr)) if net.contains(addr) => {
                    bail!(
                        "client '{}' CIDR {} overlaps with client '{}' IP {}",
                        client.name,
                        net,
                        previous.name,
                        addr
                    );
                }
                (ClientSelector::Cidr(net), ClientSelector::Cidr(other))
                    if cidrs_overlap(net, other) =>
                {
                    bail!(
                        "client '{}' CIDR {} overlaps with client '{}' CIDR {}",
                        client.name,
                        net,
                        previous.name,
                        other
                    );
                }
                _ => {}
            }
        }
    }
    ensure!(
        fallback_seen,
        "exactly one client must set fallback=true to act as the fallback"
    );
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ValidatedConfig {
    inner: Config,
}

impl ValidatedConfig {
    pub fn new(config: Config) -> Result<Self> {
        validate_config(&config)?;
        Ok(Self { inner: config })
    }

    pub fn into_inner(self) -> Config {
        self.inner
    }
}

impl AsRef<Config> for ValidatedConfig {
    fn as_ref(&self) -> &Config {
        &self.inner
    }
}

impl Deref for ValidatedConfig {
    type Target = Config;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::model::CacheConfig;
    use super::{
        Client, ClientSelector, Config, HttpsMode, MAX_CACHE_TTL_SECONDS, MethodMatch, Policy,
        Rule, RuleAction, Scheme, UrlPattern, ValidatedConfig, validate_clients,
        validate_path_pattern, validate_reason,
    };
    use http::{Method, StatusCode};
    use std::sync::Arc;

    #[test]
    fn policy_hosts_reject_legacy_ipv4_without_restricting_dns_patterns() {
        for host in [
            "127.1",
            "127.0.1",
            "0177.0.0.1",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "0X7F.0.0.1",
            "01.01.01.01",
            "0",
        ] {
            let error = super::parse_url_pattern(&format!("http://{host}/**")).unwrap_err();
            assert!(
                error.to_string().contains("four decimal components"),
                "{host}: {error}"
            );
        }
        for host in [
            "127.0.0.1",
            "1.1.1.1",
            "[2001:0DB8::0001]",
            "123.example.com",
            "0x7f.example.com",
            "*",
            "*.example.com",
            "0x*.example.com",
            "123.*",
        ] {
            assert!(
                super::parse_url_pattern(&format!("http://{host}/**")).is_ok(),
                "{host}"
            );
        }
    }

    fn fallback_client(policy_name: &str) -> Client {
        Client {
            name: Arc::from("default"),
            selector: ClientSelector::Fallback,
            policies: Arc::from(vec![Arc::<str>::from(policy_name)].into_boxed_slice()),
            authorization_service: None,
            password_hash: None,
            credential_limits: Arc::from([]),
            max_connections: super::model::DEFAULT_CLIENT_MAX_CONNECTIONS,
        }
    }

    fn allow_rule(
        methods: MethodMatch,
        https_mode: HttpsMode,
        url_pattern: Option<UrlPattern>,
    ) -> Rule {
        Rule {
            query_present: None,
            id: Arc::from("rule#0"),
            action: RuleAction::Allow,
            methods,
            url_pattern,
            https_mode,
            allow_websocket: false,
            cache: None,
        }
    }

    fn config_with_deny(status: u16, reason: Option<&str>) -> Config {
        Config {
            clients: vec![fallback_client("deny")],
            policies: vec![Policy {
                name: Arc::from("deny"),
                rules: Arc::from(
                    vec![Rule {
                        query_present: None,
                        id: Arc::from("deny#0"),
                        action: RuleAction::Deny {
                            status: StatusCode::from_u16(status).unwrap(),
                            reason: reason.map(Arc::from),
                            body: None,
                        },
                        methods: MethodMatch::Any,
                        url_pattern: None,
                        https_mode: HttpsMode::Inspect,
                        allow_websocket: false,
                        cache: None,
                    }]
                    .into_boxed_slice(),
                ),
            }],
        }
    }

    #[test]
    fn validated_config_rejects_unknown_policy_references() {
        let config = Config {
            clients: vec![fallback_client("missing")],
            policies: vec![Policy {
                name: Arc::from("known"),
                rules: Arc::from(
                    vec![allow_rule(MethodMatch::Any, HttpsMode::Inspect, None)].into_boxed_slice(),
                ),
            }],
        };

        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(err.to_string().contains("references unknown policy"));
    }

    #[test]
    fn reject_ipv4_mapped_ipv6_client_selectors() {
        let cases = [
            (
                ClientSelector::Ip("::ffff:10.0.0.5".parse().unwrap()),
                "use IPv4 selector '10.0.0.5'",
            ),
            (
                ClientSelector::Cidr("::ffff:10.0.0.0/120".parse().unwrap()),
                "use IPv4 CIDR '10.0.0.0/24'",
            ),
        ];

        for (selector, expected) in cases {
            let clients = [
                Client {
                    name: Arc::from("mapped"),
                    selector,
                    policies: Arc::from([]),
                    authorization_service: None,
                    password_hash: None,
                    credential_limits: Arc::from([]),
                    max_connections: 1024,
                },
                fallback_client("deny"),
            ];
            let err = validate_clients(&clients).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "unexpected error: {err:#}"
            );
        }
    }

    #[test]
    fn accept_native_ipv6_client_selector() {
        let clients = [
            Client {
                name: Arc::from("native-v6"),
                selector: ClientSelector::Cidr("2001:db8::/32".parse().unwrap()),
                policies: Arc::from([]),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            fallback_client("deny"),
        ];

        validate_clients(&clients).unwrap();
    }

    #[test]
    fn reject_noncanonical_policy_path_patterns() {
        for path in [
            "/./admin/**",
            "/public/../admin/**",
            "//admin/**",
            "/admin//**",
        ] {
            let err = validate_path_pattern(path).unwrap_err();
            assert!(
                err.to_string().contains("path pattern must not contain"),
                "unexpected error for {path}: {err:#}"
            );
        }
    }

    #[test]
    fn validated_config_rejects_noncanonical_policy_path_pattern() {
        let config = Config {
            clients: vec![fallback_client("allow")],
            policies: vec![Policy {
                name: Arc::from("allow"),
                rules: Arc::from(
                    vec![allow_rule(
                        MethodMatch::Any,
                        HttpsMode::Inspect,
                        Some(UrlPattern {
                            query: None,
                            scheme: Scheme::Https,
                            host: Arc::from("example.com"),
                            port: None,
                            path: Some(Arc::from("/admin//**")),
                            original: Arc::from("https://example.com/admin//**"),
                        }),
                    )]
                    .into_boxed_slice(),
                ),
            }],
        };

        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(
            err.to_string()
                .contains("policy 'allow' has invalid url_pattern"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn accept_canonical_policy_path_patterns() {
        for path in [
            "/",
            "/admin/",
            "/.well-known/**",
            "/v1..beta/*",
            "/files/.*",
            "/users/*/objects/**",
            "/users/~name:@/%3A/%2A/%252A",
            "/@scope%2F*",
            "/all/!$&'()+,;=:@",
            r"/files/\*",
            r"/files/\*\*",
        ] {
            validate_path_pattern(path).unwrap();
        }
    }

    #[test]
    fn reject_invalid_or_noncanonical_policy_path_escapes() {
        for path in [
            r"/files/\q",
            r"/files/\",
            "/files/%7E",
            "/files/%2a",
            "/files/%5C",
            "/files/%00",
        ] {
            assert!(
                validate_path_pattern(path).is_err(),
                "unexpectedly accepted {path}"
            );
        }
    }

    #[test]
    fn validated_config_rejects_invalid_tunnel_rule() {
        let config = Config {
            clients: vec![fallback_client("allow")],
            policies: vec![Policy {
                name: Arc::from("allow"),
                rules: Arc::from(
                    vec![allow_rule(
                        MethodMatch::List(vec![Method::GET]),
                        HttpsMode::Tunnel,
                        Some(UrlPattern {
                            query: None,
                            scheme: Scheme::Https,
                            host: Arc::from("example.com"),
                            port: None,
                            path: Some(Arc::from("/**")),
                            original: Arc::from("https://example.com/**"),
                        }),
                    )]
                    .into_boxed_slice(),
                ),
            }],
        };

        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(
            err.to_string()
                .contains("https_mode=\"tunnel\" rules must restrict methods to CONNECT")
        );
    }

    #[test]
    fn validated_config_rejects_invalid_deny_reason() {
        let config = Config {
            clients: vec![fallback_client("deny")],
            policies: vec![Policy {
                name: Arc::from("deny"),
                rules: Arc::from(
                    vec![Rule {
                        query_present: None,
                        id: Arc::from("rule#0"),
                        action: RuleAction::Deny {
                            status: StatusCode::FORBIDDEN,
                            reason: Some(Arc::from("bad\r\nreason")),
                            body: None,
                        },
                        methods: MethodMatch::Any,
                        url_pattern: None,
                        https_mode: HttpsMode::Inspect,
                        allow_websocket: false,
                        cache: None,
                    }]
                    .into_boxed_slice(),
                ),
            }],
        };

        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(err.to_string().contains("invalid reason phrase"));
    }

    #[test]
    fn deny_status_must_be_a_final_error() {
        for status in [400, 470, 499, 500, 599] {
            ValidatedConfig::new(config_with_deny(status, None)).unwrap();
        }

        for status in [100, 199, 399, 600, 999] {
            let err = ValidatedConfig::new(config_with_deny(status, None)).unwrap_err();
            assert!(
                err.to_string().contains("must be between 400 and 599"),
                "unexpected error for {status}: {err:#}"
            );
        }
    }

    #[test]
    fn deny_reason_uses_http_status_line_grammar() {
        for reason in ["Policy Blocked", "Policy\tBlocked", "Estetty – pääsy"] {
            validate_reason(reason).unwrap();
        }

        for reason in ["bad\0reason", "bad\u{000b}reason", "bad\u{007f}reason"] {
            let err = validate_reason(reason).unwrap_err();
            assert!(
                err.to_string().contains("invalid HTTP status-line byte"),
                "unexpected error: {err:#}"
            );
        }
    }

    #[test]
    fn reject_unrepresentable_forced_cache_duration() {
        let mut valid = allow_rule(MethodMatch::Any, HttpsMode::Inspect, None);
        valid.cache = Some(CacheConfig {
            force_cache_duration: Some(MAX_CACHE_TTL_SECONDS),
        });
        let valid_config = Config {
            clients: vec![fallback_client("cache")],
            policies: vec![Policy {
                name: Arc::from("cache"),
                rules: Arc::from(vec![valid].into_boxed_slice()),
            }],
        };
        ValidatedConfig::new(valid_config).unwrap();

        for duration in [MAX_CACHE_TTL_SECONDS + 1, u64::MAX] {
            let mut invalid = allow_rule(MethodMatch::Any, HttpsMode::Inspect, None);
            invalid.cache = Some(CacheConfig {
                force_cache_duration: Some(duration),
            });
            let invalid_config = Config {
                clients: vec![fallback_client("cache")],
                policies: vec![Policy {
                    name: Arc::from("cache"),
                    rules: Arc::from(vec![invalid].into_boxed_slice()),
                }],
            };
            let err = ValidatedConfig::new(invalid_config).unwrap_err();
            assert!(
                err.to_string()
                    .contains("force_cache_duration must not exceed"),
                "unexpected error for {duration}: {err:#}"
            );
        }
    }
}
