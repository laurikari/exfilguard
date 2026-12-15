use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use http::{Method, Uri};

use crate::canonical_path::canonicalize_request_path;
use crate::config::Scheme;
use crate::logging::AccessLogBuilder;
use crate::policy::matcher::Request as PolicyRequest;
use crate::util::{canonicalize_ip_literal, reject_legacy_ipv4};

/// Common representation of an HTTP request after parsing the start line / pseudo headers.
///
/// `path` preserves the raw request target bytes used for forwarding, logging,
/// and cache keying. `policy_path` is a separate canonical path used only for
/// policy evaluation.
#[derive(Debug, Clone)]
pub struct ParsedRequest {
    pub method: Method,
    pub scheme: Scheme,
    pub authority: String,
    pub host: String,
    pub port: Option<u16>,
    /// Raw request path/query preserved for forwarding, logging, and cache keying.
    pub path: String,
    /// Canonical path used only for policy evaluation.
    pub policy_path: String,
    pub flow: Option<RequestFlowContext>,
    pub(crate) client_name: Option<Arc<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveMode {
    Bump,
    Tunnel,
}

impl EffectiveMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bump => "bump",
            Self::Tunnel => "tunnel",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestFlowContext {
    pub session_id: Arc<str>,
    pub outer_method: Arc<str>,
    pub effective_mode: EffectiveMode,
    pub(crate) authorization_token: Option<Arc<crate::authorization::AuthorizationToken>>,
    pub(crate) client_session: Option<Arc<crate::authentication::ConnectionSession>>,
}

/// Parse an HTTP/1.1 request target with separate raw forwarding and canonical policy paths.
pub fn parse_http1_request(
    method: Method,
    target: &str,
    host_header: Option<&str>,
    fallback_scheme: Scheme,
) -> Result<ParsedRequest> {
    if target.contains('#') {
        bail!("request target must not contain a URI fragment");
    }

    let uri: Uri = target.parse().context("invalid request target")?;

    if uri.scheme().is_some() {
        return parse_uri_request(method, &uri, fallback_scheme);
    }

    if target == "*" {
        if method != Method::OPTIONS {
            bail!("asterisk-form request target is only valid for OPTIONS");
        }
    } else if !target.starts_with('/') {
        bail!("request target must be origin-form (start with '/')");
    }

    let host_header = host_header
        .ok_or_else(|| anyhow!("request missing Host header required for origin-form request"))?;
    let authority = host_header.trim().to_string();
    let (host, port) = parse_host_header(host_header)?;
    let port = port.or(Some(fallback_scheme.default_port()));
    let path = if target.is_empty() {
        "/".to_string()
    } else {
        target.to_string()
    };

    build_parsed_request(method, fallback_scheme, authority, host, port, path)
}

/// Parse a full URI (e.g. from HTTP proxy absolute-form or HTTP/2 pseudo
/// headers) into [`ParsedRequest`].
pub fn parse_uri_request(
    method: Method,
    uri: &Uri,
    default_scheme: Scheme,
) -> Result<ParsedRequest> {
    let scheme = match uri.scheme_str() {
        Some(value) => parse_scheme(value)?,
        None => default_scheme,
    };
    let authority = uri
        .authority()
        .map(|auth| auth.as_str())
        .ok_or_else(|| anyhow!("request missing authority"))?;
    let (host, port) = parse_host_header(authority)?;
    let port = port.or(Some(scheme.default_port()));
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    build_parsed_request(method, scheme, authority.to_string(), host, port, path)
}

/// Return a path with query parameters removed for logging purposes.
pub fn redacted_path(path: &str) -> String {
    path.split('?').next().unwrap_or("/").to_string()
}

/// Return a request target suitable for logs under the configured query policy.
///
/// This is intentionally lexical so malformed targets are redacted before parsing.
pub fn request_target_for_log(target: &str, log_queries: bool) -> String {
    if log_queries {
        target.to_string()
    } else {
        let redacted = redacted_path(target);
        if redacted.is_empty() {
            "/".to_string()
        } else {
            redacted
        }
    }
}

/// Parse the HTTP scheme into the internal enum.
pub fn parse_scheme(value: &str) -> Result<Scheme> {
    match value {
        "http" | "HTTP" => Ok(Scheme::Http),
        "https" | "HTTPS" => Ok(Scheme::Https),
        other => bail!("unsupported scheme '{other}'"),
    }
}

/// Parse a Host / :authority header value into a normalized host + port.
pub fn parse_host_header(value: &str) -> Result<(String, Option<u16>)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("empty Host header");
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        bail!("authority must not contain whitespace");
    }
    if trimmed.contains('@') {
        bail!("authority must not contain userinfo");
    }
    if trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        bail!("authority must not contain path or query");
    }
    let uri: Uri = format!("http://{trimmed}")
        .parse()
        .with_context(|| format!("invalid Host header '{trimmed}'"))?;
    // Uri accepts textual ports that port_u16() reports as absent. Validate
    // the explicit spelling before callers can substitute a default port.
    let port = if trimmed.ends_with(']') {
        None
    } else {
        trimmed
            .rsplit_once(':')
            .map(|(_, port)| {
                if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    bail!("authority port must contain only decimal digits");
                }
                port.parse::<u16>().context("authority port out of range")
            })
            .transpose()?
    };
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("Host header missing hostname"))?;
    let host = if let Some(literal) = host.strip_prefix('[') {
        // IPvFuture and bracketed DNS names must never become DNS policy hosts.
        literal
            .strip_suffix(']')
            .ok_or_else(|| anyhow!("unterminated IP literal"))?
            .parse::<Ipv6Addr>()
            .context("bracketed authority must contain an IPv6 address")?
            .to_string()
    } else {
        canonicalize_policy_host(host)?
    };
    Ok((host, port))
}

fn canonicalize_policy_host(host: &str) -> Result<String> {
    if let Some(host) = canonicalize_ip_literal(host) {
        return Ok(host);
    }

    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() {
        bail!("Host header missing hostname");
    }
    reject_legacy_ipv4(host)?;
    Ok(host.to_string())
}

/// Helper for converting [`Scheme`] into a displayable string.
pub fn scheme_name(scheme: Scheme) -> &'static str {
    match scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
        Scheme::Wss => "wss",
    }
}

impl ParsedRequest {
    /// Validate redundant Host information without changing the forwarding authority.
    pub(crate) fn validate_host_header(&self, value: &str) -> Result<()> {
        let (host, port) = parse_host_header(value)?;
        if host != self.host
            || port.unwrap_or(self.scheme.default_port())
                != self.port.unwrap_or(self.scheme.default_port())
        {
            bail!("Host header does not match request authority");
        }
        Ok(())
    }

    pub fn as_policy_request(&self) -> PolicyRequest<'_> {
        PolicyRequest {
            method: &self.method,
            scheme: self.scheme,
            host: &self.host,
            port: self.port,
            path: self.policy_path(),
            query: self.path.split_once('?').map(|(_, query)| query),
        }
    }

    pub fn access_log_builder(
        &self,
        peer: SocketAddr,
        path: impl Into<String>,
    ) -> AccessLogBuilder {
        let log = AccessLogBuilder::new(peer)
            .apply_flow_context(self.flow.as_ref(), self.method.as_str())
            .method(self.method.as_str())
            .scheme(scheme_name(self.scheme))
            .host(self.host.clone())
            .authority(self.authority_host())
            .path(path);
        if self.scheme == Scheme::Wss {
            log.transport("websocket")
        } else {
            log
        }
    }

    pub fn authority_host(&self) -> &str {
        &self.authority
    }

    /// Return the canonical path used for policy evaluation.
    pub fn policy_path(&self) -> &str {
        &self.policy_path
    }

    pub fn set_flow_context(&mut self, flow: RequestFlowContext) {
        self.client_name = flow
            .client_session
            .as_ref()
            .and_then(|session| session.client_name());
        self.flow = Some(flow);
    }

    pub fn flow_context(&self) -> Option<&RequestFlowContext> {
        self.flow.as_ref()
    }

    /// Cache the exact outbound authority and path/query, not the canonical policy host.
    pub fn cache_uri(&self) -> Result<Uri> {
        let authority = self.authority_host();
        Uri::builder()
            .scheme(scheme_name(self.scheme))
            .authority(authority)
            .path_and_query(self.path.as_str())
            .build()
            .with_context(|| {
                format!(
                    "failed to build cache URI for {}://{}",
                    scheme_name(self.scheme),
                    authority
                )
            })
    }
}

fn build_parsed_request(
    method: Method,
    scheme: Scheme,
    authority: String,
    host: String,
    port: Option<u16>,
    path: String,
) -> Result<ParsedRequest> {
    let policy_path = canonicalize_request_path(&path)?;
    Ok(ParsedRequest {
        method,
        scheme,
        authority,
        host,
        port,
        path,
        policy_path,
        flow: None,
        client_name: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    #[test]
    fn reject_bracketed_non_ipv6_authorities_on_every_request_path() -> Result<()> {
        for host in [
            "[v1.allowed.invalid]",
            "[allowed.invalid]",
            "[127.0.0.1]",
            "[v1.a:b]",
        ] {
            for suffix in ["", ":443"] {
                let authority = format!("{host}{suffix}");
                assert!(parse_host_header(&authority).is_err(), "{authority}");
                assert!(
                    parse_http1_request(Method::GET, "/", Some(&authority), Scheme::Https).is_err()
                );
                let target = format!("https://{authority}/");
                assert!(parse_http1_request(Method::GET, &target, None, Scheme::Https).is_err());
                let uri: Uri = target.parse()?;
                assert!(parse_uri_request(Method::GET, &uri, Scheme::Https).is_err());
                let valid =
                    parse_http1_request(Method::GET, "/", Some("allowed.invalid"), Scheme::Https)?;
                assert!(valid.validate_host_header(&authority).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn reject_invalid_explicit_ports() {
        for host in ["example.com", "[::1]"] {
            for port in ["", "wat", "65536", "+80", "-1", "99999999999999999999"] {
                let authority = format!("{host}:{port}");
                assert!(parse_host_header(&authority).is_err(), "{authority}");
                assert!(
                    parse_http1_request(Method::GET, "/", Some(&authority), Scheme::Https).is_err()
                );
                let target = format!("http://{authority}/");
                assert!(parse_http1_request(Method::GET, &target, None, Scheme::Http).is_err());
                if let Ok(uri) = target.parse() {
                    assert!(parse_uri_request(Method::GET, &uri, Scheme::Http).is_err());
                }
            }
        }
    }

    #[test]
    fn preserve_valid_authority_ports() -> Result<()> {
        for host in ["example.com", "[::1]"] {
            assert_eq!(parse_host_header(host)?.1, None);
            for (port, expected) in [("0", 0), ("00080", 80), ("443", 443), ("65535", 65535)] {
                let authority = format!("{host}:{port}");
                let parsed =
                    parse_http1_request(Method::GET, "/", Some(&authority), Scheme::Https)?;
                assert_eq!(parsed.port, Some(expected));
                assert_eq!(parsed.authority_host(), authority);
            }
        }
        Ok(())
    }

    #[test]
    fn reject_legacy_ipv4_on_every_request_path() -> Result<()> {
        for host in [
            "127.1",
            "127.0.1",
            "0177.0.0.1",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "0X7F.0.0.1",
            "01.01.01.01",
            "0x01010101",
            "0",
            "127.1.",
            "0x7f000001.",
        ] {
            let authority = format!("{host}:443");
            assert!(parse_host_header(&authority).is_err(), "{host}");
            assert!(
                parse_http1_request(Method::GET, "/", Some(&authority), Scheme::Https).is_err(),
                "{host}"
            );
            let uri: Uri = format!("https://{authority}/").parse()?;
            assert!(
                parse_uri_request(Method::GET, &uri, Scheme::Https).is_err(),
                "{host}"
            );
            assert!(
                parse_http1_request(Method::GET, &uri.to_string(), None, Scheme::Https).is_err(),
                "{host}"
            );
        }
        for host in [
            "127.0.0.1",
            "1.1.1.1",
            "[2001:0DB8::0001]",
            "123.example.com",
            "0x7f.example.com",
            "EXAMPLE.com.",
        ] {
            let parsed = parse_http1_request(Method::GET, "/", Some(host), Scheme::Http)?;
            assert_eq!(parsed.authority_host(), host);
        }
        Ok(())
    }

    #[test]
    fn request_target_logging_redacts_queries_lexically() {
        let cases = [
            ("/resource?secret=one", "/resource"),
            (
                "http://example.com/resource?secret=two",
                "http://example.com/resource",
            ),
            ("/resource%3Fvalue?secret=three", "/resource%3Fvalue"),
            ("http://[malformed?secret=four", "http://[malformed"),
            ("?secret=five", "/"),
        ];

        for (target, expected) in cases {
            assert_eq!(request_target_for_log(target, false), expected);
            assert_eq!(request_target_for_log(target, true), target);
        }
    }

    #[test]
    fn invalid_target_error_does_not_embed_the_raw_target() {
        let target = "http://[malformed?query-secret-sentinel";
        let err = parse_http1_request(Method::GET, target, None, Scheme::Http).unwrap_err();
        assert!(!format!("{err:?}").contains("query-secret-sentinel"));
    }

    #[test]
    fn parse_http1_request_rejects_uri_fragments() {
        let targets = [
            "http://example.com/allowed#fragment",
            "http://example.com/allowed?key=value#fragment",
            "/allowed?key=value#fragment",
        ];

        for target in targets {
            let err = parse_http1_request(Method::GET, target, Some("example.com"), Scheme::Http)
                .unwrap_err();
            assert!(
                err.to_string().contains("URI fragment"),
                "unexpected error for {target:?}: {err:?}"
            );
        }
    }

    #[test]
    fn parse_http1_request_fills_default_port() -> Result<()> {
        let parsed =
            parse_http1_request(Method::GET, "/resource", Some("example.com"), Scheme::Https)?;
        assert_eq!(parsed.port, Some(443));
        assert_eq!(parsed.authority_host(), "example.com");
        assert_eq!(parsed.policy_path(), "/resource");
        Ok(())
    }

    #[test]
    fn parse_http1_request_preserves_explicit_default_port_in_authority() -> Result<()> {
        let parsed = parse_http1_request(
            Method::GET,
            "/resource",
            Some("example.com:443"),
            Scheme::Https,
        )?;
        assert_eq!(parsed.port, Some(443));
        assert_eq!(parsed.authority_host(), "example.com:443");
        Ok(())
    }

    #[test]
    fn parse_http1_request_preserves_absolute_https_target() -> Result<()> {
        let parsed = parse_http1_request(
            Method::GET,
            "https://EXAMPLE.com:443/objects/a%2fb?z=2&x=%252F&x=+",
            Some("EXAMPLE.com:443"),
            Scheme::Https,
        )?;
        assert_eq!(parsed.scheme, Scheme::Https);
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, Some(443));
        assert_eq!(parsed.authority_host(), "EXAMPLE.com:443");
        assert_eq!(parsed.path, "/objects/a%2fb?z=2&x=%252F&x=+");
        assert_eq!(parsed.policy_path(), "/objects/a%2Fb");
        for host in ["example.com", "EXAMPLE.com:443", "example.com."] {
            parsed.validate_host_header(host)?;
        }
        for host in ["other.test", "example.com:80", "example.com:wat", ""] {
            assert!(parsed.validate_host_header(host).is_err(), "{host}");
        }
        Ok(())
    }

    #[test]
    fn parse_uri_request_normalizes_ipv6_host() -> Result<()> {
        let uri: Uri = "https://[2001:0DB8:0:0:0:0:0:10]/".parse()?;
        let parsed = parse_uri_request(Method::GET, &uri, Scheme::Https)?;
        assert_eq!(parsed.host, "2001:db8::10");
        assert_eq!(parsed.port, Some(443));
        assert_eq!(
            parsed.authority_host(),
            "[2001:0DB8:0:0:0:0:0:10]",
            "forwarded authority must retain the original spelling"
        );
        Ok(())
    }

    #[test]
    fn parse_uri_request_preserves_explicit_default_port_in_authority() -> Result<()> {
        let uri: Uri = "https://example.com:443/upload".parse()?;
        let parsed = parse_uri_request(Method::GET, &uri, Scheme::Https)?;
        assert_eq!(parsed.port, Some(443));
        assert_eq!(parsed.authority_host(), "example.com:443");
        Ok(())
    }

    #[test]
    fn authority_host_wraps_ipv6_literals() -> Result<()> {
        let uri: Uri = "https://[fd00::1]:8443/".parse()?;
        let parsed = parse_uri_request(Method::GET, &uri, Scheme::Https)?;
        assert_eq!(parsed.authority_host(), "[fd00::1]:8443");
        Ok(())
    }

    #[test]
    fn reject_non_origin_form_target() {
        let err = parse_http1_request(
            Method::GET,
            "example.com:443",
            Some("example.com"),
            Scheme::Https,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("origin-form"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn allow_options_asterisk_form() -> Result<()> {
        let parsed = parse_http1_request(Method::OPTIONS, "*", Some("example.com"), Scheme::Http)?;
        assert_eq!(parsed.path, "*");
        assert_eq!(parsed.policy_path(), "*");
        Ok(())
    }

    #[test]
    fn reject_asterisk_form_for_non_options() {
        let err =
            parse_http1_request(Method::GET, "*", Some("example.com"), Scheme::Http).unwrap_err();
        assert!(
            err.to_string().contains("asterisk-form"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_host_header_rejects_userinfo() {
        let err = parse_host_header("user@example.com").unwrap_err();
        assert!(
            err.to_string().contains("userinfo"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_host_header_rejects_path() {
        let err = parse_host_header("example.com/path").unwrap_err();
        assert!(
            err.to_string().contains("path or query"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_host_header_strips_trailing_root_dot_from_reg_name() -> Result<()> {
        let (host, port) = parse_host_header("Example.COM.:8443")?;
        assert_eq!(host, "example.com");
        assert_eq!(port, Some(8443));
        Ok(())
    }

    #[test]
    fn parse_uri_request_preserves_authority_with_trailing_root_dot() -> Result<()> {
        let uri: Uri = "https://example.com./admin".parse()?;
        let parsed = parse_uri_request(Method::GET, &uri, Scheme::Https)?;
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.authority_host(), "example.com.");
        assert_eq!(parsed.as_policy_request().host, "example.com");
        Ok(())
    }

    #[test]
    fn parse_request_keeps_raw_path_and_normalizes_policy_path() -> Result<()> {
        let parsed = parse_http1_request(
            Method::GET,
            "/public/../admin/./panel?token=abc",
            Some("example.com"),
            Scheme::Https,
        )?;
        assert_eq!(parsed.path, "/public/../admin/./panel?token=abc");
        assert_eq!(parsed.policy_path(), "/admin/panel");
        Ok(())
    }

    #[test]
    fn parse_request_canonicalizes_percent_escapes_for_policy_only() -> Result<()> {
        let parsed = parse_http1_request(
            Method::GET,
            "/%61lias/../%61dmin/%7euser/%3a/%c3%af?sig=%7e",
            Some("example.com"),
            Scheme::Https,
        )?;

        assert_eq!(
            parsed.path,
            "/%61lias/../%61dmin/%7euser/%3a/%c3%af?sig=%7e"
        );
        assert_eq!(parsed.policy_path(), "/admin/~user/%3A/%C3%AF");
        Ok(())
    }

    #[test]
    fn as_policy_request_uses_canonical_policy_path() -> Result<()> {
        let parsed = parse_http1_request(
            Method::GET,
            "/public/../admin/./panel?token=abc",
            Some("example.com"),
            Scheme::Https,
        )?;

        let request = parsed.as_policy_request();

        assert_eq!(*request.method, Method::GET);
        assert_eq!(request.scheme, Scheme::Https);
        assert_eq!(request.host, "example.com");
        assert_eq!(request.port, Some(443));
        assert_eq!(request.path, "/admin/panel");
        Ok(())
    }

    #[test]
    fn parse_request_rejects_encoded_dot_segments() {
        let err = parse_http1_request(
            Method::GET,
            "/public/%2e%2e/admin",
            Some("example.com"),
            Scheme::Https,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("encoded dot segments"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_request_preserves_encoded_slash_for_policy() -> Result<()> {
        let parsed = parse_http1_request(
            Method::GET,
            "/@scope%2fname?download=true",
            Some("registry.example"),
            Scheme::Https,
        )?;
        assert_eq!(parsed.path, "/@scope%2fname?download=true");
        assert_eq!(parsed.policy_path(), "/@scope%2Fname");
        Ok(())
    }

    #[test]
    fn parse_request_rejects_encoded_backslash() {
        let err = parse_http1_request(
            Method::GET,
            "/public%5cadmin",
            Some("example.com"),
            Scheme::Https,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("encoded backslashes"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_request_rejects_backslash_in_path() {
        let err = parse_http1_request(
            Method::GET,
            "/public\\admin",
            Some("example.com"),
            Scheme::Https,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("backslashes"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_request_rejects_non_rfc_path_characters() {
        for path in ["/public|admin", "/public{admin}", "/public[admin]"] {
            let err = parse_http1_request(Method::GET, path, Some("example.com"), Scheme::Https)
                .unwrap_err();
            assert!(
                err.to_string().contains("outside RFC 3986 path syntax"),
                "unexpected error for {path}: {err:#}"
            );
        }
    }

    #[test]
    fn parse_request_rejects_repeated_slashes() {
        let err = parse_http1_request(
            Method::GET,
            "/public//admin",
            Some("example.com"),
            Scheme::Https,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("repeated slashes"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn parse_request_rejects_repeated_leading_slashes() {
        let err = parse_http1_request(Method::GET, "//admin", Some("example.com"), Scheme::Https)
            .unwrap_err();
        assert!(
            err.to_string().contains("repeated slashes"),
            "unexpected error: {err:?}"
        );
    }
}
