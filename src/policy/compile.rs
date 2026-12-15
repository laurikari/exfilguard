use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use ipnet::IpNet;
use regex::Regex;

use crate::config::{
    Client, ClientSelector, MethodMatch, Policy, Rule, UrlPattern, ValidatedConfig,
};

use super::model::{
    CidrTrie, ClientEntry, CompiledCacheConfig, CompiledConfig, CompiledCredentialLimit,
    CompiledPolicy, CompiledRule, HostLabel, HostMatcher, HostPattern, MethodMask, PathMatcher,
    UrlMatcher,
};

/// Transforms a validated configuration into a performance-optimized memory model.
///
/// Compilation involves:
/// 1. Building a `CidrTrie` for O(log N) client lookups by source IP.
/// 2. Converting URL patterns into specialized `HostMatcher` values
///    and `PathMatcher` (Regex) structures for fast evaluation.
/// 3. Resolving policy name references into direct indices to avoid string lookups at runtime.
pub fn compile_config(config: &ValidatedConfig) -> Result<CompiledConfig> {
    let config = config.as_ref();

    let mut policies = Vec::with_capacity(config.policies.len());
    let mut policy_lookup: HashMap<String, usize> = HashMap::new();

    for policy in &config.policies {
        let compiled = compile_policy(policy)?;
        let index = policies.len();
        policy_lookup.insert(policy.name.as_ref().to_string(), index);
        policies.push(Arc::new(compiled));
    }

    let mut compiled_clients = Vec::with_capacity(config.clients.len());
    for client in &config.clients {
        let mut indices = Vec::with_capacity(client.policies.len());
        for policy_name in client.policies.iter() {
            let index = policy_lookup
                .get(policy_name.as_ref())
                .copied()
                .ok_or_else(|| {
                    anyhow!(
                        "client '{}' references unknown policy '{}'",
                        client.name,
                        policy_name
                    )
                })?;
            indices.push(index);
        }
        compiled_clients.push(ClientEntry {
            name: client.name.clone(),
            selector: client.selector.clone(),
            password_hash: client.password_hash.clone(),
            policies: Arc::from(indices.into_boxed_slice()),
            authorization_service: client.authorization_service.clone(),
            credential_limits: Arc::from(
                client
                    .credential_limits
                    .iter()
                    .map(|limit| {
                        Ok(CompiledCredentialLimit {
                            credential_reference: limit.credential_reference.clone(),
                            origin: compile_url_pattern(&limit.origin_scope)?,
                            query_present: limit.query_present,
                            protected_headers: Arc::from(
                                limit
                                    .protected_headers
                                    .iter()
                                    .map(|name| {
                                        http::HeaderName::from_bytes(name.as_bytes()).map_err(
                                            |_| anyhow!("invalid protected header name '{name}'"),
                                        )
                                    })
                                    .collect::<Result<Vec<_>>>()?
                                    .into_boxed_slice(),
                            ),
                            body_access: limit.body_access,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?
                    .into_boxed_slice(),
            ),
            max_connections: client.max_connections,
        });
    }

    let fallback_index = config.clients.iter().position(|client| {
        matches!(client.selector, ClientSelector::Fallback)
            && client.authorization_service.is_none()
    });
    let lease_fallback_index = config.clients.iter().position(|client| {
        matches!(client.selector, ClientSelector::Fallback)
            && client.authorization_service.is_some()
    });
    let cidr_trie = build_client_trie(&config.clients, |client| {
        client.password_hash.is_none() && client.authorization_service.is_none()
    });
    let lease_cidr_trie = build_client_trie(&config.clients, |client| {
        client.authorization_service.is_some()
    });
    let password_cidr_trie =
        build_client_trie(&config.clients, |client| client.password_hash.is_some());
    let client_names = compiled_clients
        .iter()
        .enumerate()
        .map(|(index, client)| (client.name.clone(), index))
        .collect();

    Ok(CompiledConfig {
        clients: compiled_clients,
        policies: Arc::from(policies.into_boxed_slice()),
        cidr_trie,
        fallback_client: fallback_index,
        lease_cidr_trie,
        password_cidr_trie,
        // Validation requires one verification profile for all password clients.
        // Reuse a representative hash for dummy work; authentication still
        // requires an eligible named client even if this hash matches.
        dummy_password_hash: config
            .clients
            .iter()
            .find_map(|client| client.password_hash.clone()),
        lease_fallback_client: lease_fallback_index,
        client_names,
    })
}

fn build_client_trie(clients: &[Client], matches: impl Fn(&Client) -> bool) -> CidrTrie {
    let mut cidr_trie = CidrTrie::new();

    for (index, client) in clients.iter().enumerate() {
        if !matches(client) {
            continue;
        }
        match &client.selector {
            ClientSelector::Ip(addr) => {
                cidr_trie.insert(IpNet::from(*addr), index);
            }
            ClientSelector::Cidr(net) => {
                cidr_trie.insert(*net, index);
            }
            ClientSelector::Fallback => {}
        }
    }

    cidr_trie
}

pub(crate) fn compile_policy(policy: &Policy) -> Result<CompiledPolicy> {
    let mut compiled_rules = Vec::with_capacity(policy.rules.len());
    for rule in policy.rules.iter() {
        let url = match &rule.url_pattern {
            Some(pattern) => Some(
                compile_url_pattern(pattern).with_context(|| "failed to compile URL pattern")?,
            ),
            None => None,
        };
        // The only valid WSS handshake is GET, including for an ANY rule.
        let methods = if url
            .as_ref()
            .is_some_and(|url| url.scheme == crate::config::Scheme::Wss)
        {
            MethodMask::from_methods(&[http::Method::GET])
        } else {
            compile_methods(&rule.methods)
        };
        let cache = compile_cache_config(rule);

        compiled_rules.push(CompiledRule {
            id: rule.id.clone(),
            action: rule.action.clone(),
            methods,
            url,
            query_present: rule.query_present,
            https_mode: rule.https_mode,
            cache,
        });
    }

    Ok(CompiledPolicy {
        name: policy.name.clone(),
        rules: Arc::from(compiled_rules.into_boxed_slice()),
    })
}

fn compile_cache_config(rule: &Rule) -> Option<CompiledCacheConfig> {
    rule.cache.as_ref().map(|c| CompiledCacheConfig {
        force_cache_duration: c.force_cache_duration.map(Duration::from_secs),
    })
}

fn compile_methods(methods: &MethodMatch) -> MethodMask {
    match methods {
        MethodMatch::Any => MethodMask::any(),
        MethodMatch::List(list) => MethodMask::from_methods(list),
    }
}

pub(crate) fn compile_url_pattern(pattern: &UrlPattern) -> Result<UrlMatcher> {
    let host_matcher = compile_host_pattern(pattern.host.as_ref())?;
    let path = match pattern
        .path
        .as_deref()
        .or_else(|| pattern.query.as_ref().map(|_| "/"))
    {
        Some(path) => Some(
            compile_path_pattern(path)
                .with_context(|| format!("invalid path pattern '{}'", path))?,
        ),
        None => None,
    };

    Ok(UrlMatcher {
        scheme: pattern.scheme,
        host: host_matcher,
        port: pattern.port,
        path,
        query: pattern.query.clone(),
        original: pattern.original.clone(),
    })
}

fn compile_host_pattern(host: &str) -> Result<HostMatcher> {
    if host == "*" {
        return Ok(HostMatcher::Any);
    }

    if let Ok(addr) = host.parse() {
        return Ok(HostMatcher::Ip(addr));
    }

    if !host.contains('*') {
        return Ok(HostMatcher::Exact(host.to_ascii_lowercase()));
    }

    let labels = host
        .split('.')
        .map(|label| {
            Ok(match label {
                "*" => HostLabel::Single,
                "**" => HostLabel::Multi,
                other if other.contains('*') => HostLabel::Partial(Regex::new(&format!(
                    r"\A{}\z",
                    regex::escape(&other.to_ascii_lowercase()).replace(r"\*", "[a-z0-9-]*")
                ))?),
                other => HostLabel::Exact(Arc::from(other.to_ascii_lowercase())),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(HostMatcher::Pattern(HostPattern::new(labels)))
}

fn compile_path_pattern(pattern: &str) -> Result<PathMatcher> {
    let regex = crate::canonical_path::pattern_regex(pattern)?;
    let compiled = Regex::new(&regex).with_context(|| format!("invalid path regex '{}'", regex))?;
    Ok(PathMatcher::new(compiled, Arc::from(pattern)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use crate::config::{
        Client, ClientSelector, Config, HttpsMode, MethodMatch, Policy, Rule, RuleAction, Scheme,
        ValidatedConfig,
    };
    use http::{Method, StatusCode};
    use ipnet::IpNet;

    fn sample_policy() -> Policy {
        let allow_rule = Rule {
            query_present: None,
            id: Arc::<str>::from("allow#0"),
            action: RuleAction::Allow,
            methods: MethodMatch::List(vec![Method::GET, Method::POST]),
            url_pattern: Some(UrlPattern {
                query: None,
                scheme: Scheme::Https,
                host: Arc::<str>::from("*.example.com"),
                port: None,
                path: Some(Arc::<str>::from("/api/**")),
                original: Arc::<str>::from("https://*.example.com/api/**"),
            }),
            https_mode: HttpsMode::Inspect,
            cache: None,
        };
        Policy {
            name: Arc::<str>::from("allow-api"),
            rules: Arc::from(vec![allow_rule].into_boxed_slice()),
        }
    }

    fn validated_config(config: Config) -> ValidatedConfig {
        ValidatedConfig::new(config).expect("validate config")
    }

    #[test]
    fn password_dummy_belongs_to_its_configuration_snapshot() {
        use crate::authentication::PasswordHash;
        use crate::policy::matcher::PolicySnapshot;

        let anonymous = Client {
            name: Arc::from("anonymous"),
            selector: ClientSelector::Fallback,
            policies: Arc::from([Arc::from("allow-api")]),
            authorization_service: None,
            password_hash: None,
            credential_limits: Arc::from([]),
            max_connections: 1024,
        };
        let mut snapshots = Vec::new();
        for encoded in [
            Some("$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie"),
            Some(
                "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
            ),
            None,
        ] {
            let hash = encoded.map(|encoded| PasswordHash::parse(encoded).unwrap());
            let mut clients = vec![anonymous.clone()];
            if let Some(hash) = &hash {
                clients.push(Client {
                    name: Arc::from("worker"),
                    selector: ClientSelector::Ip("127.0.0.1".parse().unwrap()),
                    password_hash: Some(hash.clone()),
                    ..anonymous.clone()
                });
            }
            let config = validated_config(Config {
                clients,
                policies: vec![sample_policy()],
            });
            let snapshot = PolicySnapshot::new(Arc::new(compile_config(&config).unwrap()));
            snapshots.push((snapshot, hash));
        }
        // Old and new snapshots retain their own fallback, including removal of
        // the final password client. No process-global dummy survives a reload.
        for (snapshot, hash) in snapshots {
            assert_eq!(snapshot.dummy_password_hash(), hash.as_ref());
        }
    }

    #[test]
    fn compile_basic_policy() {
        let deny_rule = Rule {
            query_present: None,
            id: Arc::<str>::from("deny#0"),
            action: RuleAction::Deny {
                status: StatusCode::FORBIDDEN,
                reason: None,
                body: None,
            },
            methods: MethodMatch::Any,
            url_pattern: None,
            https_mode: HttpsMode::Inspect,
            cache: None,
        };
        let policy = Policy {
            name: Arc::<str>::from("deny-all"),
            rules: Arc::from(vec![deny_rule].into_boxed_slice()),
        };
        let compiled = compile_policy(&policy).expect("compile policy");
        assert_eq!(compiled.rules.len(), 1);
    }

    #[test]
    fn compile_exact_ipv6_host_canonically() {
        let matcher = compile_host_pattern("2001:0DB8:0:0:0:0:0:10").unwrap();
        assert!(matches!(
            matcher,
            HostMatcher::Ip(addr) if addr == "2001:db8::10".parse::<IpAddr>().unwrap()
        ));
    }

    #[test]
    fn partial_host_labels_match_without_crossing_dots() {
        for (pattern, host, expected) in [
            ("cdn-*.example.com", "cdn-1.example.com", true),
            ("cdn-*.example.com", "CDN-eu.EXAMPLE.COM", true),
            ("cdn-*.example.com", "cdn-.example.com", true),
            ("cdn-*.example.com", "cdn.example.com", false),
            ("cdn-*.example.com", "xcdn-1.example.com", false),
            ("cdn-*.example.com", "cdn-1.eu.example.com", false),
            ("cdn-*.example.com", "cdn-_.example.com", false),
            ("cdn-*.example.com", "cdn-é.example.com", false),
            ("download*.example.net", "download.example.net", true),
            ("download*.example.net", "download2.example.net", true),
            ("download*.example.net", "download.2.example.net", false),
            ("*-prod.example.com", "api-prod.example.com", true),
            ("*-prod.example.com", "prod.example.com", false),
            ("a-*-b-*.example.com", "a-eu-b-123.example.com", true),
            ("a-*-b-*.example.com", "a--b-.example.com", true),
            ("a-*-b-*.example.com", "a-eu-b.example.com", false),
            ("**.cdn-*.example.com", "a.b.cdn-eu.example.com", true),
            ("**.cdn-*.example.com", "cdn-eu.example.com", false),
            ("*.cdn-*.example.com", "a.b.cdn-eu.example.com", false),
            ("xn--*.example.com", "xn--bcher-kva.example.com", true),
        ] {
            let url = crate::config::parse_url_pattern(&format!("https://{pattern}/**")).unwrap();
            let matcher = compile_host_pattern(&url.host).unwrap();
            assert_eq!(matcher.matches(host), expected, "{pattern} against {host}");
        }
    }

    #[test]
    fn reject_embedded_double_stars_and_non_ipv6_brackets() {
        for host in [
            "cdn-**.example.com",
            "a***b.example.com",
            "a_b*.example.com",
            "[2001:db8::*]",
            "[cdn-*.example.com]",
            "[example.com]",
            "[192.0.2.1]",
        ] {
            assert!(
                crate::config::parse_url_pattern(&format!("https://{host}/**")).is_err(),
                "accepted {host}"
            );
        }
    }

    #[test]
    fn path_patterns_distinguish_asterisk_representations() {
        let cases = [
            (r"/files/\*", "/files/*"),
            ("/files/%2A", "/files/%2A"),
            ("/files/%252A", "/files/%252A"),
        ];

        for (pattern, expected) in cases {
            let matcher = compile_path_pattern(&Arc::from(pattern)).unwrap();
            for candidate in ["/files/*", "/files/%2A", "/files/%252A"] {
                assert_eq!(
                    matcher.matches(candidate),
                    candidate == expected,
                    "pattern {pattern} against {candidate}"
                );
            }
        }
    }

    #[test]
    fn compile_full_config() {
        let clients = vec![Client {
            name: Arc::<str>::from("default"),
            selector: ClientSelector::Fallback,
            policies: Arc::from(
                vec![Arc::<str>::from("allow-api"), Arc::<str>::from("deny-all")]
                    .into_boxed_slice(),
            ),
            authorization_service: None,
            password_hash: None,
            credential_limits: Arc::from([]),
            max_connections: 1024,
        }];

        let policies = vec![
            sample_policy(),
            Policy {
                name: Arc::<str>::from("deny-all"),
                rules: Arc::from(
                    vec![Rule {
                        query_present: None,
                        id: Arc::<str>::from("deny-all#0"),
                        action: RuleAction::Deny {
                            status: StatusCode::FORBIDDEN,
                            reason: None,
                            body: None,
                        },
                        methods: MethodMatch::Any,
                        url_pattern: None,
                        https_mode: HttpsMode::Inspect,
                        cache: None,
                    }]
                    .into_boxed_slice(),
                ),
            },
        ];

        let config = validated_config(Config { clients, policies });
        let compiled = compile_config(&config).expect("compile config");
        assert_eq!(compiled.clients.len(), 1);
        assert_eq!(compiled.policies.len(), 2);
    }

    #[test]
    fn reject_duplicate_ip_clients() {
        let policies = vec![sample_policy()];
        let clients = vec![
            Client {
                name: Arc::<str>::from("a"),
                selector: ClientSelector::Ip("10.0.0.5".parse().unwrap()),
                policies: Arc::from(vec![policies[0].name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("b"),
                selector: ClientSelector::Ip("10.0.0.5".parse().unwrap()),
                policies: Arc::from(vec![policies[0].name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
        ];
        let config = Config { clients, policies };
        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(
            err.to_string()
                .contains("specifies IP 10.0.0.5 which is already claimed")
        );
    }

    #[test]
    fn reject_overlapping_cidr_clients() {
        let policies = vec![sample_policy()];
        let clients = vec![
            Client {
                name: Arc::<str>::from("finance"),
                selector: ClientSelector::Cidr("10.10.1.0/24".parse::<IpNet>().unwrap()),
                policies: Arc::from(vec![policies[0].name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("ops"),
                selector: ClientSelector::Cidr("10.10.1.128/25".parse::<IpNet>().unwrap()),
                policies: Arc::from(vec![policies[0].name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
        ];
        let config = Config { clients, policies };
        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(err.to_string().contains("overlaps with client"));
    }

    #[test]
    fn reject_ip_overlaps_cidr_clients() {
        let policies = vec![sample_policy()];
        let clients = vec![
            Client {
                name: Arc::<str>::from("range"),
                selector: ClientSelector::Cidr("10.10.1.0/24".parse::<IpNet>().unwrap()),
                policies: Arc::from(vec![policies[0].name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("pin"),
                selector: ClientSelector::Ip("10.10.1.5".parse().unwrap()),
                policies: Arc::from(vec![policies[0].name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
        ];
        let config = Config { clients, policies };
        let err = ValidatedConfig::new(config).unwrap_err();
        assert!(err.to_string().contains("overlaps with client"));
    }
}
