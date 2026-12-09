use std::net::IpAddr;
use std::sync::Arc;

use http::Method;

use crate::{
    config::{HttpsMode, RuleAction, Scheme},
    util::normalize_mapped_ip,
};

use super::Decision;
use super::model::{ClientEntry, CompiledConfig, CompiledRule};

#[derive(Clone)]
pub struct PolicyMatcher {
    config: Arc<CompiledConfig>,
}

impl PolicyMatcher {
    pub fn new(config: Arc<CompiledConfig>) -> Self {
        Self { config }
    }

    pub fn evaluate(&self, policy_indices: &[usize], request: &Request) -> Option<Decision> {
        for &policy_idx in policy_indices {
            let Some(policy) = self.config.policies.get(policy_idx) else {
                continue;
            };
            if let Some(decision) = evaluate_policy(policy.as_ref(), request) {
                return Some(decision);
            }
        }
        None
    }

    pub fn evaluate_tls_bump_preflight(&self, policy_indices: &[usize], request: &Request) -> bool {
        let rules = policy_indices
            .iter()
            .filter_map(|&index| self.config.policies.get(index))
            .flat_map(|policy| policy.rules.iter());
        evaluate_tls_bump_preflight(rules, request)
    }
}

/// PolicySnapshot provides a thread-safe, point-in-time view of the security configuration.
///
/// The evaluation follows a two-stage hierarchy:
/// 1. Client Resolution: Resolves the selected connection identity and its source selector.
/// 2. Rule Matching: Iterates through the client's assigned policies. The first
///    `Rule` that matches the request's method and URL pattern determines the outcome.
#[derive(Clone)]
pub struct PolicySnapshot {
    compiled: Arc<CompiledConfig>,
    matcher: PolicyMatcher,
}

impl PolicySnapshot {
    pub fn new(compiled: Arc<CompiledConfig>) -> Self {
        let matcher = PolicyMatcher::new(compiled.clone());
        Self { compiled, matcher }
    }

    pub fn client_count(&self) -> usize {
        self.compiled.clients.len()
    }

    pub fn policy_count(&self) -> usize {
        self.compiled.policies.len()
    }

    pub fn resolve_client(&self, addr: IpAddr) -> Option<&ClientEntry> {
        let addr = normalize_mapped_ip(addr);
        if let Some(index) = self.compiled.cidr_trie.find(addr)
            && let Some(client) = self.compiled.clients.get(index)
        {
            return Some(client);
        }

        self.compiled
            .fallback_client
            .and_then(|index| self.compiled.clients.get(index))
    }

    pub(crate) fn resolve_lease_client(&self, addr: IpAddr) -> Option<&ClientEntry> {
        let addr = normalize_mapped_ip(addr);
        self.compiled
            .lease_cidr_trie
            .find(addr)
            .or(self.compiled.lease_fallback_client)
            .and_then(|index| self.compiled.clients.get(index))
    }

    pub(crate) fn client_named(&self, name: &str) -> Option<&ClientEntry> {
        self.compiled
            .client_names
            .get(name)
            .and_then(|index| self.compiled.clients.get(*index))
    }

    pub(crate) fn password_client(&self, name: &str) -> Option<&ClientEntry> {
        self.client_named(name)
            .filter(|client| client.password_hash.is_some())
    }

    pub(crate) fn dummy_password_hash(&self) -> Option<&crate::authentication::PasswordHash> {
        self.compiled.dummy_password_hash.as_ref()
    }

    pub(crate) fn authentication_available(&self, addr: IpAddr) -> bool {
        self.resolve_lease_client(addr).is_some() || self.password_available(addr)
    }

    pub(crate) fn password_available(&self, addr: IpAddr) -> bool {
        self.compiled
            .password_cidr_trie
            .find(normalize_mapped_ip(addr))
            .is_some()
    }

    pub(crate) fn request_client(&self, addr: IpAddr, name: Option<&str>) -> Option<&ClientEntry> {
        match name {
            Some(name) => self
                .client_named(name)
                .filter(|client| client.selector.contains(addr)),
            None => self.resolve_client(addr),
        }
    }

    pub(crate) fn has_websocket_rule(&self, addr: IpAddr, name: Option<&str>) -> bool {
        self.request_client(addr, name)
            .filter(|client| client.authorization_service.is_none())
            .is_some_and(|client| {
                client.policies.iter().any(|&index| {
                    self.compiled.policies[index]
                        .rules
                        .iter()
                        .any(|rule| rule.allow_websocket)
                })
            })
    }

    pub fn evaluate_request(
        &self,
        addr: IpAddr,
        name: Option<&str>,
        request: &Request,
    ) -> Option<EvaluationResult> {
        let client = self.request_client(addr, name)?;
        let decision = self.matcher.evaluate(client.policies.as_ref(), request)?;
        Some(EvaluationResult {
            client: client.name.clone(),
            decision,
        })
    }

    pub fn evaluate_tls_bump_preflight(
        &self,
        addr: IpAddr,
        name: Option<&str>,
        request: &Request,
    ) -> Option<TlsBumpPreflightResult> {
        let client = self.request_client(addr, name)?;
        if self
            .matcher
            .evaluate_tls_bump_preflight(client.policies.as_ref(), request)
        {
            return Some(TlsBumpPreflightResult {
                client: client.name.clone(),
            });
        }
        None
    }

    /// Select presentation for a refused preflight, never permission to connect.
    pub(crate) fn tls_bump_denial_response(
        &self,
        addr: IpAddr,
        name: Option<&str>,
        request: &Request,
    ) -> Option<EvaluationResult> {
        let client = self.request_client(addr, name)?;
        if request.method != Method::CONNECT
            || request.scheme != Scheme::Https
            || self
                .matcher
                .evaluate_tls_bump_preflight(&client.policies, request)
        {
            return None;
        }
        for policy in client
            .policies
            .iter()
            .filter_map(|&index| self.compiled.policies.get(index))
        {
            let rule = policy.rules.iter().find(|rule| {
                matches!(rule.action, RuleAction::Deny { .. })
                    && rule.https_mode == HttpsMode::Inspect
                    && rule.methods.is_any()
                    && rule.query_present.is_none()
                    && rule.url.as_ref().is_none_or(|url| {
                        url.matches_authority(request.scheme, request.host, request.port)
                            && url.query.is_none()
                            && url
                                .path
                                .as_ref()
                                .is_none_or(|path| path.original().as_ref() == "/**")
                    })
            });
            if let Some(rule) = rule {
                return Some(EvaluationResult {
                    client: client.name.clone(),
                    decision: make_decision(policy, rule),
                });
            }
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct EvaluationResult {
    pub client: Arc<str>,
    pub decision: Decision,
}

#[derive(Debug, Clone)]
pub struct TlsBumpPreflightResult {
    pub client: Arc<str>,
}

pub(crate) fn evaluate_policy(
    policy: &super::model::CompiledPolicy,
    request: &Request,
) -> Option<Decision> {
    if request.method == Method::CONNECT {
        return evaluate_connect_policy(policy, request);
    }

    for rule in policy.rules.iter() {
        if !rule.methods.allows(request.method)
            || !request.matches_query_presence(rule.query_present)
        {
            continue;
        }
        if let Some(url) = &rule.url
            && !url.matches_request(request)
        {
            continue;
        }
        return Some(make_decision(policy, rule));
    }
    None
}

fn evaluate_connect_policy(
    policy: &super::model::CompiledPolicy,
    request: &Request,
) -> Option<Decision> {
    for rule in policy.rules.iter() {
        if rule.https_mode != HttpsMode::Tunnel || !rule.methods.is_connect_only() {
            continue;
        }
        if let Some(url) = &rule.url
            && !url.matches_authority(request.scheme, request.host, request.port)
        {
            continue;
        }
        return Some(make_decision(policy, rule));
    }
    None
}

pub(crate) fn evaluate_tls_bump_preflight<'a>(
    rules: impl Iterator<Item = &'a CompiledRule>,
    request: &Request,
) -> bool {
    if request.method != Method::CONNECT || request.scheme != Scheme::Https {
        return false;
    }
    let mut denies = Vec::new();
    for rule in rules {
        if rule.https_mode != HttpsMode::Inspect || rule.methods.is_connect_only() {
            continue;
        }
        if let Some(url) = &rule.url
            && !url.matches_authority(request.scheme, request.host, request.port)
        {
            continue;
        }
        match &rule.action {
            RuleAction::Deny { .. } => denies.push(rule),
            RuleAction::Allow => {
                // Setup performs DNS and upstream TLS, so a plainly shadowed
                // allow must not authorize it. Check one earlier deny at a time;
                // this deliberately does not solve general rule reachability.
                if !denies.iter().any(|deny| deny_covers_allow(deny, rule)) {
                    return true;
                }
            }
        }
    }
    false
}

fn deny_covers_allow(deny: &CompiledRule, allow: &CompiledRule) -> bool {
    if !deny.methods.covers(&allow.methods) {
        return false;
    }

    let deny_path = deny.url.as_ref().and_then(|url| url.path.as_ref());
    let allow_path = allow.url.as_ref().and_then(|url| url.path.as_ref());
    let path_covered = match (deny_path, allow_path) {
        (None, _) => true,
        (Some(deny), Some(allow)) => {
            deny.original().as_ref() == "/**" || deny.original() == allow.original()
        }
        // Only OPTIONS can use '*', which an unconstrained path accepts but
        // '/**' does not. All other valid request paths start with '/'.
        (Some(deny), None) => {
            deny.original().as_ref() == "/**" && !allow.methods.allows(&Method::OPTIONS)
        }
    };

    let deny_query = deny.url.as_ref().and_then(|url| url.query.as_deref());
    let allow_query = allow.url.as_ref().and_then(|url| url.query.as_deref());
    let allow_query_present = allow.query_present.or(allow_query.map(|_| true));
    path_covered
        && deny_query.is_none_or(|query| Some(query) == allow_query)
        && deny
            .query_present
            .is_none_or(|present| Some(present) == allow_query_present)
}

fn make_decision(
    policy: &super::model::CompiledPolicy,
    rule: &super::model::CompiledRule,
) -> Decision {
    match &rule.action {
        RuleAction::Allow => Decision::Allow {
            policy: policy.name.clone(),
            rule: rule.id.clone(),
            https_mode: rule.https_mode,
            allow_websocket: rule.allow_websocket,
            cache: rule.cache.clone(),
        },
        RuleAction::Deny {
            status,
            reason,
            body,
        } => Decision::Deny {
            policy: policy.name.clone(),
            rule: rule.id.clone(),
            status: *status,
            reason: reason.clone(),
            body: body.clone(),
        },
    }
}

#[derive(Debug)]
pub struct Request<'a> {
    pub method: &'a Method,
    pub scheme: Scheme,
    pub host: &'a str,
    pub port: Option<u16>,
    pub path: &'a str,
    pub query: Option<&'a str>,
}

impl Request<'_> {
    pub(crate) fn matches_query_presence(&self, required: Option<bool>) -> bool {
        required.is_none_or(|present| present == self.query.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        Client, ClientSelector, Config, HttpsMode, MethodMatch, Policy, Rule, RuleAction,
        UrlPattern, ValidatedConfig,
    };
    use crate::policy::compile::compile_config;
    use http::{Method, StatusCode};
    use ipnet::IpNet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    fn allow_policy() -> Policy {
        Policy {
            name: Arc::<str>::from("allow-api"),
            rules: Arc::from(
                vec![Rule {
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
                    allow_websocket: false,
                    cache: None,
                }]
                .into_boxed_slice(),
            ),
        }
    }

    fn deny_policy() -> Policy {
        Policy {
            name: Arc::<str>::from("deny-all"),
            rules: Arc::from(
                vec![Rule {
                    query_present: None,
                    id: Arc::<str>::from("deny#0"),
                    action: RuleAction::Deny {
                        status: StatusCode::FORBIDDEN,
                        reason: None,
                        body: Some(Arc::<str>::from("Blocked")),
                    },
                    methods: MethodMatch::Any,
                    url_pattern: None,
                    https_mode: HttpsMode::Inspect,
                    allow_websocket: false,
                    cache: None,
                }]
                .into_boxed_slice(),
            ),
        }
    }

    fn build_config(include_deny: bool) -> ValidatedConfig {
        let mut policies = vec![allow_policy()];
        let mut policy_refs = vec![Arc::<str>::from("allow-api")];
        if include_deny {
            policies.push(deny_policy());
            policy_refs.push(Arc::<str>::from("deny-all"));
        }
        let clients = vec![Client {
            name: Arc::<str>::from("default"),
            selector: ClientSelector::Fallback,
            policies: Arc::from(policy_refs.into_boxed_slice()),
            authorization_service: None,
            password_hash: None,
            credential_limits: Arc::from([]),
            max_connections: 1024,
        }];
        ValidatedConfig::new(Config { clients, policies }).expect("validate config")
    }

    #[test]
    fn partial_host_labels_apply_to_inspection_tunnels_and_delegated_policies() {
        let mut policy = allow_policy();
        let rule = &mut Arc::make_mut(&mut policy.rules)[0];
        rule.url_pattern =
            Some(crate::config::parse_url_pattern("https://cdn-*.example.com/**").unwrap());
        let dynamic =
            crate::authorization::policy::DynamicPolicy::compile_rules(policy.rules.to_vec())
                .unwrap();
        let inspect = crate::policy::compile::compile_policy(&policy).unwrap();
        let rule = &mut Arc::make_mut(&mut policy.rules)[0];
        rule.methods = MethodMatch::List(vec![Method::CONNECT]);
        rule.https_mode = HttpsMode::Tunnel;
        crate::config::validate_policy_rules(&policy).unwrap();
        let tunnel = crate::policy::compile::compile_policy(&policy).unwrap();

        for (host, allowed) in [
            ("cdn-EU.example.com", true),
            ("other.example.com", false),
            ("cdn-eu.extra.example.com", false),
        ] {
            let mut request = Request {
                method: &Method::GET,
                scheme: Scheme::Https,
                host,
                port: Some(443),
                path: "/file",
                query: None,
            };
            assert_eq!(evaluate_policy(&inspect, &request).is_some(), allowed);
            assert_eq!(dynamic.evaluate(&request).is_some(), allowed);
            request.method = &Method::CONNECT;
            assert_eq!(
                evaluate_tls_bump_preflight(inspect.rules.iter(), &request),
                allowed
            );
            assert_eq!(dynamic.allows_tls_bump(&request), allowed);
            assert_eq!(evaluate_policy(&tunnel, &request).is_some(), allowed);
        }
    }

    #[test]
    fn preflight_denial_response_requires_an_unrestricted_inner_request_scope() {
        let request = Request {
            method: &Method::CONNECT,
            scheme: Scheme::Https,
            host: "blocked.test",
            port: Some(443),
            path: "/",
            query: None,
        };
        for (pattern, method, query_present, selected) in [
            (None, None, None, true),
            (Some("https://blocked.test"), None, None, true),
            (Some("https://blocked.test/**"), None, None, true),
            (Some("https://blocked.test:8443/**"), None, None, false),
            (Some("https://other.test/**"), None, None, false),
            (Some("http://blocked.test/**"), None, None, false),
            (Some("https://blocked.test/private/**"), None, None, false),
            (Some("https://blocked.test/**?token=x"), None, None, false),
            (None, Some(Method::GET), None, false),
            (None, None, Some(true), false),
            (None, None, Some(false), false),
        ] {
            let mut config = build_config(true).into_inner();
            let deny = &mut Arc::make_mut(&mut config.policies[1].rules)[0];
            deny.url_pattern =
                pattern.map(|pattern| crate::config::parse_url_pattern(pattern).unwrap());
            deny.methods =
                method.map_or(MethodMatch::Any, |method| MethodMatch::List(vec![method]));
            deny.query_present = query_present;
            let compiled = compile_config(&ValidatedConfig::new(config).unwrap()).unwrap();
            let snapshot = PolicySnapshot::new(Arc::new(compiled));
            let result =
                snapshot.tls_bump_denial_response("127.0.0.1".parse().unwrap(), None, &request);
            assert_eq!(
                result.is_some(),
                selected,
                "pattern={pattern:?}, query_present={query_present:?}"
            );
        }
    }

    #[test]
    fn preflight_denial_response_preserves_policy_order_and_eligible_allows() {
        let request = Request {
            method: &Method::CONNECT,
            scheme: Scheme::Https,
            host: "api.example.com",
            port: Some(443),
            path: "/",
            query: None,
        };
        for deny_first in [false, true] {
            let mut config = build_config(true).into_inner();
            if deny_first {
                Arc::make_mut(&mut config.clients[0].policies).reverse();
            }
            let compiled = compile_config(&ValidatedConfig::new(config).unwrap()).unwrap();
            let snapshot = PolicySnapshot::new(Arc::new(compiled));
            let result =
                snapshot.tls_bump_denial_response("127.0.0.1".parse().unwrap(), None, &request);
            assert_eq!(result.is_some(), deny_first);
            if let Some(result) = result {
                assert!(
                    matches!(result.decision, Decision::Deny { policy, .. } if policy.as_ref() == "deny-all")
                );
            }
        }
    }

    #[test]
    fn snapshot_exposes_client_and_policy_counts() {
        let config = build_config(true);
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let snapshot = PolicySnapshot::new(compiled);

        assert_eq!(snapshot.client_count(), 1);
        assert_eq!(snapshot.policy_count(), 2);
    }

    #[test]
    fn evaluate_allow_rule() {
        let config = build_config(true);
        let compiled = std::sync::Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::GET,
            scheme: Scheme::Https,
            host: "api.example.com",
            port: None,
            path: "/api/v1/items",
        };
        let decision = matcher
            .evaluate(client.policies.as_ref(), &request)
            .expect("decision");
        match decision {
            Decision::Allow { policy, rule, .. } => {
                assert_eq!(policy.as_ref(), "allow-api");
                assert_eq!(rule.as_ref(), "allow#0");
            }
            other => panic!("expected allow decision, got {:?}", other),
        }
    }

    #[test]
    fn evaluate_deny_fallback() {
        let config = build_config(true);
        let compiled = std::sync::Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::DELETE,
            scheme: Scheme::Https,
            host: "api.example.com",
            port: None,
            path: "/api/v1/items",
        };
        let decision = matcher
            .evaluate(client.policies.as_ref(), &request)
            .expect("decision");
        match decision {
            Decision::Deny {
                policy,
                rule,
                status,
                reason,
                body,
            } => {
                assert_eq!(policy.as_ref(), "deny-all");
                assert_eq!(rule.as_ref(), "deny#0");
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert!(reason.is_none());
                assert_eq!(body.unwrap().as_ref(), "Blocked");
            }
            other => panic!("expected deny decision, got {:?}", other),
        }
    }

    #[test]
    fn evaluate_no_match() {
        let config = build_config(false);
        let compiled = std::sync::Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::GET,
            scheme: Scheme::Http,
            host: "unmatched.example.net",
            port: None,
            path: "/",
        };
        let decision = matcher.evaluate(client.policies.as_ref(), &request);
        assert!(decision.is_none(), "unexpected decision: {:?}", decision);
    }

    #[test]
    fn connect_preflight_allows_when_matching_inspect_allow_rule_has_path() {
        let policy = Policy {
            name: Arc::<str>::from("allow-site"),
            rules: Arc::from(
                vec![Rule {
                    query_present: None,
                    id: Arc::<str>::from("allow-site#0"),
                    action: RuleAction::Allow,
                    methods: MethodMatch::Any,
                    url_pattern: Some(UrlPattern {
                        query: None,
                        scheme: Scheme::Https,
                        host: Arc::<str>::from("example.com"),
                        port: Some(443),
                        path: Some(Arc::<str>::from("/privacy-policy/")),
                        original: Arc::<str>::from("https://example.com/privacy-policy/"),
                    }),
                    https_mode: HttpsMode::Inspect,
                    allow_websocket: false,
                    cache: None,
                }]
                .into_boxed_slice(),
            ),
        };
        let config = ValidatedConfig::new(Config {
            clients: vec![Client {
                name: Arc::<str>::from("default"),
                selector: ClientSelector::Fallback,
                policies: Arc::from(vec![policy.name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            }],
            policies: vec![policy],
        })
        .expect("validate config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::CONNECT,
            scheme: Scheme::Https,
            host: "example.com",
            port: Some(443),
            path: "/",
        };
        assert!(
            matcher
                .evaluate(client.policies.as_ref(), &request)
                .is_none()
        );
        assert!(matcher.evaluate_tls_bump_preflight(client.policies.as_ref(), &request));
    }

    #[test]
    fn connect_preflight_rejects_deny_only_inspect_rules() {
        let deny_action = RuleAction::Deny {
            status: StatusCode::FORBIDDEN,
            reason: None,
            body: Some(Arc::<str>::from("blocked connect")),
        };
        let policy = Policy {
            name: Arc::<str>::from("deny-sites"),
            rules: Arc::from(
                vec![
                    Rule {
                        query_present: None,
                        id: Arc::<str>::from("deny-sites#0"),
                        action: deny_action.clone(),
                        methods: MethodMatch::Any,
                        url_pattern: Some(UrlPattern {
                            query: None,
                            scheme: Scheme::Https,
                            host: Arc::<str>::from("*.example.com"),
                            port: None,
                            path: Some(Arc::<str>::from("/**")),
                            original: Arc::<str>::from("https://*.example.com/**"),
                        }),
                        https_mode: HttpsMode::Inspect,
                        allow_websocket: false,
                        cache: None,
                    },
                    Rule {
                        query_present: None,
                        id: Arc::<str>::from("deny-sites#1"),
                        action: deny_action,
                        methods: MethodMatch::Any,
                        url_pattern: None,
                        https_mode: HttpsMode::Inspect,
                        allow_websocket: false,
                        cache: None,
                    },
                ]
                .into_boxed_slice(),
            ),
        };
        let config = ValidatedConfig::new(Config {
            clients: vec![Client {
                name: Arc::<str>::from("default"),
                selector: ClientSelector::Fallback,
                policies: Arc::from(vec![policy.name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            }],
            policies: vec![policy],
        })
        .expect("validate config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];

        for host in ["api.example.com", "unmatched.example.net"] {
            let request = Request {
                query: None,
                method: &Method::CONNECT,
                scheme: Scheme::Https,
                host,
                port: Some(443),
                path: "/",
            };
            assert!(
                !matcher.evaluate_tls_bump_preflight(client.policies.as_ref(), &request),
                "deny-only inspect rules authorized preflight for {host}"
            );
        }
    }

    #[test]
    fn connect_denied_by_explicit_tunnel_rule_with_custom_status() {
        let policy = Policy {
            name: Arc::<str>::from("deny-connect"),
            rules: Arc::from(
                vec![Rule {
                    query_present: None,
                    id: Arc::<str>::from("deny-connect#0"),
                    action: RuleAction::Deny {
                        status: StatusCode::from_u16(499).unwrap(),
                        reason: None,
                        body: Some(Arc::<str>::from("blocked connect")),
                    },
                    methods: MethodMatch::List(vec![Method::CONNECT]),
                    url_pattern: Some(UrlPattern {
                        query: None,
                        scheme: Scheme::Https,
                        host: Arc::<str>::from("example.com"),
                        port: None,
                        path: Some(Arc::<str>::from("/**")),
                        original: Arc::<str>::from("https://example.com/**"),
                    }),
                    https_mode: HttpsMode::Tunnel,
                    allow_websocket: false,
                    cache: None,
                }]
                .into_boxed_slice(),
            ),
        };
        let config = ValidatedConfig::new(Config {
            clients: vec![Client {
                name: Arc::<str>::from("default"),
                selector: ClientSelector::Fallback,
                policies: Arc::from(vec![policy.name.clone()].into_boxed_slice()),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            }],
            policies: vec![policy],
        })
        .expect("validate config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::CONNECT,
            scheme: Scheme::Https,
            host: "example.com",
            port: Some(443),
            path: "/",
        };
        let decision = matcher
            .evaluate(client.policies.as_ref(), &request)
            .expect("decision");
        match decision {
            Decision::Deny { status, body, .. } => {
                assert_eq!(status, StatusCode::from_u16(499).unwrap());
                assert_eq!(body.unwrap().as_ref(), "blocked connect");
            }
            other => panic!("expected deny decision, got {:?}", other),
        }
    }

    #[test]
    fn resolve_client_precedence() {
        let policies = vec![allow_policy()];
        let policy_refs: Arc<[Arc<str>]> =
            Arc::from(vec![Arc::<str>::from("allow-api")].into_boxed_slice());
        let clients = vec![
            Client {
                name: Arc::<str>::from("exact"),
                selector: ClientSelector::Ip(IpAddr::from(Ipv4Addr::new(10, 0, 2, 5))),
                policies: policy_refs.clone(),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("cidr24"),
                selector: ClientSelector::Cidr("10.0.0.0/24".parse::<IpNet>().unwrap()),
                policies: policy_refs.clone(),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("cidr_other"),
                selector: ClientSelector::Cidr("10.1.0.0/24".parse::<IpNet>().unwrap()),
                policies: policy_refs.clone(),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("default"),
                selector: ClientSelector::Fallback,
                policies: policy_refs.clone(),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
        ];

        let config = ValidatedConfig::new(Config { clients, policies }).expect("validate config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let snapshot = PolicySnapshot::new(compiled);

        let exact = snapshot
            .resolve_client(IpAddr::from(Ipv4Addr::new(10, 0, 2, 5)))
            .expect("exact client");
        assert_eq!(exact.name.as_ref(), "exact");

        let cidr24 = snapshot
            .resolve_client(IpAddr::from(Ipv4Addr::new(10, 0, 0, 99)))
            .expect("cidr24 client");
        assert_eq!(cidr24.name.as_ref(), "cidr24");

        let cidr_other = snapshot
            .resolve_client(IpAddr::from(Ipv4Addr::new(10, 1, 0, 10)))
            .expect("cidr_other client");
        assert_eq!(cidr_other.name.as_ref(), "cidr_other");

        let default = snapshot
            .resolve_client(IpAddr::from(Ipv4Addr::new(192, 168, 1, 1)))
            .expect("default client");
        assert_eq!(default.name.as_ref(), "default");
    }

    #[test]
    fn resolve_client_maps_ipv4_mapped_ipv6() {
        let policies = vec![allow_policy()];
        let policy_refs: Arc<[Arc<str>]> =
            Arc::from(vec![Arc::<str>::from("allow-api")].into_boxed_slice());
        let clients = vec![
            Client {
                name: Arc::<str>::from("ipv4-client"),
                selector: ClientSelector::Ip("10.0.0.5".parse().unwrap()),
                policies: policy_refs.clone(),
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
            Client {
                name: Arc::<str>::from("default"),
                selector: ClientSelector::Fallback,
                policies: policy_refs,
                authorization_service: None,
                password_hash: None,
                credential_limits: Arc::from([]),
                max_connections: 1024,
            },
        ];

        let config = ValidatedConfig::new(Config { clients, policies }).expect("validate config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let snapshot = PolicySnapshot::new(compiled);

        let mapped = IpAddr::V6("::ffff:10.0.0.5".parse::<Ipv6Addr>().unwrap());
        let resolved = snapshot.resolve_client(mapped).expect("mapped client");
        assert_eq!(resolved.name.as_ref(), "ipv4-client");
    }

    #[test]
    fn evaluate_request_api_returns_client_and_decision() {
        let config = build_config(true);
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let snapshot = PolicySnapshot::new(compiled);
        let request = Request {
            query: None,
            method: &Method::GET,
            scheme: Scheme::Https,
            host: "api.example.com",
            port: None,
            path: "/api/v1/items",
        };
        let addr = IpAddr::from(Ipv4Addr::new(10, 0, 0, 10));
        let result = snapshot
            .evaluate_request(addr, None, &request)
            .expect("evaluation result");
        assert_eq!(result.client.as_ref(), "default");
        match result.decision {
            Decision::Allow { policy, rule, .. } => {
                assert_eq!(policy.as_ref(), "allow-api");
                assert_eq!(rule.as_ref(), "allow#0");
            }
            other => panic!("unexpected decision: {:?}", other),
        }
    }

    #[test]
    fn rule_with_explicit_default_port_matches_missing_port_request() {
        let policy = Policy {
            name: Arc::<str>::from("allow-default-port"),
            rules: Arc::from(
                vec![Rule {
                    query_present: None,
                    id: Arc::<str>::from("allow-default-port#0"),
                    action: RuleAction::Allow,
                    methods: MethodMatch::List(vec![Method::GET]),
                    url_pattern: Some(UrlPattern {
                        query: None,
                        scheme: Scheme::Https,
                        host: Arc::<str>::from("api.example.com"),
                        port: Some(443),
                        path: Some(Arc::<str>::from("/v1/**")),
                        original: Arc::<str>::from("https://api.example.com:443/v1/**"),
                    }),
                    https_mode: HttpsMode::Inspect,
                    allow_websocket: false,
                    cache: None,
                }]
                .into_boxed_slice(),
            ),
        };
        let clients = vec![Client {
            name: Arc::<str>::from("default"),
            selector: ClientSelector::Fallback,
            policies: Arc::from(vec![policy.name.clone()].into_boxed_slice()),
            authorization_service: None,
            password_hash: None,
            credential_limits: Arc::from([]),
            max_connections: 1024,
        }];
        let config = ValidatedConfig::new(Config {
            clients,
            policies: vec![policy],
        })
        .expect("config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::GET,
            scheme: Scheme::Https,
            host: "api.example.com",
            port: None,
            path: "/v1/data",
        };
        let decision = matcher
            .evaluate(client.policies.as_ref(), &request)
            .expect("decision");
        assert!(matches!(decision, Decision::Allow { .. }));
    }

    #[test]
    fn ipv6_policy_host_matches_request() {
        let policy = Policy {
            name: Arc::<str>::from("allow-ipv6"),
            rules: Arc::from(
                vec![Rule {
                    query_present: None,
                    id: Arc::<str>::from("allow-ipv6#0"),
                    action: RuleAction::Allow,
                    methods: MethodMatch::Any,
                    url_pattern: Some(UrlPattern {
                        query: None,
                        scheme: Scheme::Https,
                        host: Arc::<str>::from("2001:0DB8:0:0:0:0:0:10"),
                        port: Some(443),
                        path: Some(Arc::<str>::from("/")),
                        original: Arc::<str>::from("https://[2001:db8::10]:443/"),
                    }),
                    https_mode: HttpsMode::Inspect,
                    allow_websocket: false,
                    cache: None,
                }]
                .into_boxed_slice(),
            ),
        };
        let clients = vec![Client {
            name: Arc::<str>::from("default"),
            selector: ClientSelector::Fallback,
            policies: Arc::from(vec![policy.name.clone()].into_boxed_slice()),
            authorization_service: None,
            password_hash: None,
            credential_limits: Arc::from([]),
            max_connections: 1024,
        }];
        let config = ValidatedConfig::new(Config {
            clients,
            policies: vec![policy],
        })
        .expect("config");
        let compiled = Arc::new(compile_config(&config).expect("compile config"));
        let matcher = PolicyMatcher::new(compiled.clone());
        let client = &compiled.clients[0];
        let request = Request {
            query: None,
            method: &Method::GET,
            scheme: Scheme::Https,
            host: "2001:db8::10",
            port: None,
            path: "/",
        };
        let decision = matcher
            .evaluate(client.policies.as_ref(), &request)
            .expect("decision");
        assert!(matches!(decision, Decision::Allow { .. }));
    }
}
