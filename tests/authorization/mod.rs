use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, ensure};
use exfilguard::config::BodyAccess;
use exfilguard::settings::{
    AuthorizationClientCertificateSettings, AuthorizationServiceSettings, AuthorizationSettings,
    VaultAuth, VaultPkiSettings, VaultSettings,
};
use http::StatusCode;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, crypto::aws_lc_rs};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

pub const AUTHORIZATION_TOKEN: &str = "integration-token";
pub const REFLECTED_TOKEN: &str = "reflected-integration-token";
pub const DELAYED_TOKEN: &str = "delayed-lease";
pub const EXPIRING_TOKEN: &str = "expiring-lease";
const AUDIENCE: &str = "integration-audience";
pub const CREDENTIAL_REFERENCE: &str = "integration-credential";
pub const AUTHORIZATION_SERVICE: &str = "integration-authorization";
pub const PROTECTED_VALUE: &str = "Bearer integration-secret";
pub const EARLY_H2_BODY_SIZE: usize = 128 * 1024;

pub fn proxy_authorization() -> String {
    format!("Proxy-Authorization: ExfilGuard {AUTHORIZATION_TOKEN}\r\n")
}

pub struct AuthorizationFixture {
    addr: SocketAddr,
    _temp: TempDir,
    ca_path: std::path::PathBuf,
    client_cert_path: std::path::PathBuf,
    client_key_path: std::path::PathBuf,
    signing_issuer: Option<Issuer<'static, KeyPair>>,
    pub policy_calls: Arc<AtomicUsize>,
    pub policy_requests: Arc<Mutex<Vec<Value>>>,
    pub credential_calls: Arc<AtomicUsize>,
    pub credential_requests: Arc<Mutex<Vec<Value>>>,
    task: JoinHandle<()>,
}

impl AuthorizationFixture {
    pub async fn spawn(credential_scope: String) -> Result<Self> {
        Self::spawn_with_body_access(credential_scope, BodyAccess::None).await
    }

    pub async fn spawn_with_body_access(
        credential_scope: String,
        body_access: BodyAccess,
    ) -> Result<Self> {
        let body_access_name = match body_access {
            BodyAccess::None => "none",
            BodyAccess::BoundedPayload => "bounded_payload",
        };
        let allowed_methods = match body_access {
            BodyAccess::None => json!(["GET"]),
            BodyAccess::BoundedPayload => json!(["GET", "POST"]),
        };
        Self::spawn_with_rules(json!([
            {
                "action": "ALLOW",
                "methods": allowed_methods,
                "url_pattern": credential_scope,
                "credential": {
                    "credential_reference": CREDENTIAL_REFERENCE,
                    "protected_headers": ["authorization"],
                    "body_access": body_access_name
                }
            },
            {"action": "ALLOW", "methods": allowed_methods}
        ]))
        .await
    }

    pub async fn spawn_with_rules(rules: Value) -> Result<Self> {
        let temp = TempDir::new()?;
        let ServiceTls {
            server_config,
            ca_path,
            client_cert_path,
            client_key_path,
            signing_issuer,
        } = make_service_tls(&temp)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let policy_calls = Arc::new(AtomicUsize::new(0));
        let credential_calls = Arc::new(AtomicUsize::new(0));
        let credential_requests = Arc::new(Mutex::new(Vec::new()));
        let policy_requests = Arc::new(Mutex::new(Vec::new()));
        let captured_policies = policy_requests.clone();
        let policy_counter = policy_calls.clone();
        let credential_counter = credential_calls.clone();
        let captured_requests = credential_requests.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = TlsAcceptor::from(server_config.clone());
                let rules = rules.clone();
                let captured_policies = captured_policies.clone();
                let policy_counter = policy_counter.clone();
                let credential_counter = credential_counter.clone();
                let captured_requests = captured_requests.clone();
                tokio::spawn(async move {
                    if let Err(error) = serve_authorization_request(
                        stream,
                        acceptor,
                        rules,
                        policy_counter,
                        captured_policies,
                        credential_counter,
                        captured_requests,
                    )
                    .await
                    {
                        tracing::warn!(%error, "authorization fixture request failed");
                    }
                });
            }
        });
        Ok(Self {
            addr,
            _temp: temp,
            ca_path,
            client_cert_path,
            client_key_path,
            signing_issuer: Some(signing_issuer),
            policy_calls,
            policy_requests,
            credential_calls,
            credential_requests,
            task,
        })
    }

    pub fn settings(&self) -> AuthorizationSettings {
        AuthorizationSettings {
            services: vec![AuthorizationServiceSettings {
                name: AUTHORIZATION_SERVICE.to_string(),
                audience: AUDIENCE.to_string(),
                policy_mode: Default::default(),
                policy_include_query: false,
                policy_timeout: None,
                policy_max_concurrency: None,
                policy_url: format!("https://localhost:{}/policy", self.addr.port()),
                credential_url: format!("https://localhost:{}/credential", self.addr.port()),
                server_ca_cert: self.ca_path.clone(),
                client_certificate: AuthorizationClientCertificateSettings::Files {
                    cert: self.client_cert_path.clone(),
                    key: self.client_key_path.clone(),
                },
                timeout: 2,
                max_concurrency: 4,
            }],
            max_token_header_size: 256,
            policy_cache_capacity: 32,
            max_policy_cache_duration: 30,
            negative_cache_duration: 1,
            max_policy_response_size: 32 * 1024,
            max_policy_rules: 16,
            max_credential_response_size: 8 * 1024,
            max_protected_headers: 4,
            max_buffered_body_size: 1024,
            max_buffered_body_capacity: 8192,
        }
    }

    pub async fn spawn_vault_signer(&mut self) -> Result<(VaultSettings, JoinHandle<Result<()>>)> {
        let signing_issuer = self
            .signing_issuer
            .take()
            .context("authorization fixture Vault signer already started")?;
        let root_pem = fs::read_to_string(&self.ca_path)?;
        let secret_id_file = self._temp.path().join("vault-secret-id");
        fs::write(&secret_id_file, "integration-secret-id\n")?;
        fs::set_permissions(&secret_id_file, fs::Permissions::from_mode(0o600))?;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = format!("http://{}", listener.local_addr()?);
        let task = tokio::spawn(async move {
            let (mut login, _) = listener.accept().await?;
            let (path, body) = read_json_request(&mut login).await?;
            ensure!(
                path == "/v1/auth/approle/login",
                "unexpected Vault login path"
            );
            ensure!(
                serde_json::from_slice::<Value>(&body)?
                    == json!({
                        "role_id": "integration-role",
                        "secret_id": "integration-secret-id"
                    }),
                "unexpected Vault AppRole login body"
            );
            write_json_response(
                &mut login,
                StatusCode::OK,
                &json!({"auth": {"client_token": "one-use-integration-token"}}),
            )
            .await?;

            let (mut sign, _) = listener.accept().await?;
            let (path, body) = read_json_request(&mut sign).await?;
            ensure!(
                path == "/v1/pki/sign/authorization-client",
                "unexpected Vault signing path"
            );
            let body: Value = serde_json::from_slice(&body)?;
            ensure!(body["common_name"] == "exfilguard-integration");
            let mut request = CertificateSigningRequestParams::from_pem(
                body["csr"].as_str().context("Vault fixture CSR missing")?,
            )?;
            let now = time::OffsetDateTime::now_utc();
            request.params.not_before = now - time::Duration::minutes(1);
            request.params.not_after = now + time::Duration::hours(12);
            request.params.is_ca = IsCa::NoCa;
            request.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            request.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let certificate = request.signed_by(&signing_issuer)?;
            write_json_response(
                &mut sign,
                StatusCode::OK,
                &json!({
                    "data": {
                        "certificate": certificate.pem(),
                        "issuing_ca": root_pem.clone(),
                        "ca_chain": [root_pem],
                    }
                }),
            )
            .await
        });

        Ok((
            VaultSettings {
                address,
                tls_ca_cert: None,
                tls_server_name: None,
                namespace: None,
                request_timeout: 2,
                tls_client_cert: None,
                tls_client_key: None,
                pki: VaultPkiSettings {
                    mount: "pki".to_string(),
                    expected_root_certs: self.ca_path.clone(),
                },
                auth: VaultAuth::AppRole {
                    mount: "approle".to_string(),
                    role_id: "integration-role".to_string(),
                    secret_id_file,
                },
            },
            task,
        ))
    }
}

impl Drop for AuthorizationFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn with_delegated_authorization(
    mut clients: String,
    origin_scope: &str,
    body_access: BodyAccess,
) -> String {
    use std::fmt::Write;

    let body_access = match body_access {
        BodyAccess::None => "none",
        BodyAccess::BoundedPayload => "bounded_payload",
    };
    let _ = writeln!(
        clients,
        "authorization_service = \"{AUTHORIZATION_SERVICE}\"\n\
         \n\
         [[client.credential_limit]]\n\
         credential_reference = \"{CREDENTIAL_REFERENCE}\"\n\
         origin_scope = \"{origin_scope}\"\n\
         protected_headers = [\"authorization\"]\n\
         body_access = \"{body_access}\""
    );
    clients
}

async fn serve_authorization_request(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    rules: Value,
    policy_calls: Arc<AtomicUsize>,
    policy_requests: Arc<Mutex<Vec<Value>>>,
    credential_calls: Arc<AtomicUsize>,
    credential_requests: Arc<Mutex<Vec<Value>>>,
) -> Result<()> {
    let mut tls = acceptor.accept(stream).await?;
    let (path, body) = read_json_request(&mut tls).await?;
    let request: Value = serde_json::from_slice(&body)?;
    let now = unix_now();
    let (status, response) = match path.as_str() {
        "/policy" => {
            policy_requests.lock().unwrap().push(request.clone());
            policy_calls.fetch_add(1, Ordering::SeqCst);
            if request["authorization_token"] == DELAYED_TOKEN {
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            let context = &request["context"];
            if context["path"] == "/delayed" {
                tokio::time::sleep(Duration::from_millis(1200)).await;
            }
            if context["path"] == "/pending" {
                // Hold the policy request until the proxy cancels it.
                let _ = tls.read_u8().await;
                return Ok(());
            }
            if request.get("authorization_token").and_then(Value::as_str) == Some(REFLECTED_TOKEN) {
                (
                    StatusCode::OK,
                    json!({
                        "active": true,
                        "audience": AUDIENCE,
                        "expires_at": now + 120,
                        "cache_until": now + 30,
                        "policy_version": "invalid-response",
                        "rules": [{"action": REFLECTED_TOKEN}]
                    }),
                )
            } else if context["host"] == "b.example"
                || context["path"] == "/deny-inner"
                || !matches!(
                    request["authorization_token"].as_str(),
                    Some(AUTHORIZATION_TOKEN | "second-lease" | DELAYED_TOKEN | EXPIRING_TOKEN)
                )
                || request.get("audience").and_then(Value::as_str) != Some(AUDIENCE)
            {
                (StatusCode::OK, json!({"active": false}))
            } else {
                (
                    StatusCode::OK,
                    json!({
                        "active": true,
                        "audience": AUDIENCE,
                        "client_constraints": {"source_ip": request["source_ip"].clone()},
                        "expires_at": now + if request["authorization_token"] == EXPIRING_TOKEN { 2 } else { 120 },
                        "cache_until": now + if request["authorization_token"] == EXPIRING_TOKEN { 2 } else { 30 },
                        "policy_version": "integration-v1",
                        "rules": rules
                    }),
                )
            }
        }
        "/credential" => {
            credential_calls.fetch_add(1, Ordering::SeqCst);
            credential_requests.lock().unwrap().push(request.clone());
            let fingerprint_valid = finalized_fingerprint(&request).is_ok_and(|fingerprint| {
                json_bytes(&request["request_fingerprint"])
                    .is_ok_and(|claimed| claimed == fingerprint)
            });
            let finalized_body = request
                .pointer("/finalized_request/body")
                .and_then(Value::as_array)
                .map(|bytes| {
                    bytes
                        .iter()
                        .filter_map(Value::as_u64)
                        .map(|byte| byte as u8)
                        .collect::<Vec<_>>()
                });
            let valid = request.get("authorization_token").and_then(Value::as_str)
                == Some(AUTHORIZATION_TOKEN)
                && request.get("audience").and_then(Value::as_str) == Some(AUDIENCE)
                && request.get("credential_reference").and_then(Value::as_str)
                    == Some(CREDENTIAL_REFERENCE)
                && fingerprint_valid
                && request
                    .pointer("/finalized_request/raw_path_and_query")
                    .and_then(Value::as_array)
                    .is_some_and(|bytes| {
                        let path = bytes
                            .iter()
                            .filter_map(Value::as_u64)
                            .map(|b| b as u8)
                            .collect::<Vec<_>>();
                        let path = path.split(|byte| *byte == b'?').next().unwrap();
                        path == b"/credential" || path == b"/credential/success"
                    })
                && finalized_body.as_deref().is_some_and(|body| {
                    body.is_empty()
                        || body == b"signed payload"
                        || (body.len() == EARLY_H2_BODY_SIZE
                            && body.iter().all(|byte| *byte == b'x'))
                });
            if !valid {
                (StatusCode::FORBIDDEN, json!({"error": "denied"}))
            } else {
                (
                    StatusCode::OK,
                    json!({
                        "request_nonce": request["request_nonce"].clone(),
                        "request_fingerprint": request["request_fingerprint"].clone(),
                        "expires_at": now + 30,
                        "protected_headers": [{
                            "name": "authorization",
                            "value": PROTECTED_VALUE.as_bytes()
                        }]
                    }),
                )
            }
        }
        _ => (StatusCode::NOT_FOUND, json!({"error": "not found"})),
    };
    write_json_response(&mut tls, status, &response).await
}

pub fn finalized_fingerprint(request: &Value) -> Result<Vec<u8>> {
    let finalized = request
        .get("finalized_request")
        .context("missing finalized request")?;
    let mut encoded = b"exfilguard:finalized-request:v1\0".to_vec();
    encode_cbor_map_len(&mut encoded, 13);
    encode_cbor_uint(&mut encoded, 0);
    encode_cbor_uint(&mut encoded, json_u64(&finalized["version"])?);
    encode_cbor_uint(&mut encoded, 1);
    encode_cbor_text(&mut encoded, json_text(&finalized["scheme"])?);
    encode_cbor_uint(&mut encoded, 2);
    encode_cbor_text(&mut encoded, json_text(&finalized["origin_host"])?);
    encode_cbor_uint(&mut encoded, 3);
    encode_cbor_uint(&mut encoded, json_u64(&finalized["effective_port"])?);
    encode_cbor_uint(&mut encoded, 4);
    encode_cbor_text(&mut encoded, json_text(&finalized["authority"])?);
    encode_cbor_uint(&mut encoded, 5);
    encode_cbor_text(&mut encoded, json_text(&finalized["method"])?);
    encode_cbor_uint(&mut encoded, 6);
    encode_cbor_bytes(&mut encoded, &json_bytes(&finalized["raw_path_and_query"])?);
    encode_cbor_uint(&mut encoded, 7);
    let headers = finalized["headers"]
        .as_array()
        .context("finalized headers are not an array")?;
    encode_cbor_array_len(&mut encoded, headers.len());
    for header in headers {
        encode_cbor_array_len(&mut encoded, 2);
        encode_cbor_text(&mut encoded, json_text(&header["name"])?);
        encode_cbor_bytes(&mut encoded, &json_bytes(&header["value"])?);
    }
    encode_cbor_uint(&mut encoded, 8);
    let slots = finalized["protected_header_slots"]
        .as_array()
        .context("protected header slots are not an array")?;
    encode_cbor_array_len(&mut encoded, slots.len());
    for slot in slots {
        encode_cbor_text(&mut encoded, json_text(slot)?);
    }
    encode_cbor_uint(&mut encoded, 9);
    encode_cbor_text(&mut encoded, json_text(&finalized["body_kind"])?);
    encode_cbor_uint(&mut encoded, 10);
    encode_cbor_bytes(&mut encoded, &json_bytes(&finalized["body"])?);
    encode_cbor_uint(&mut encoded, 11);
    encode_cbor_uint(&mut encoded, json_u64(&finalized["payload_length"])?);
    encode_cbor_uint(&mut encoded, 12);
    ensure!(finalized["trailers"].is_null(), "trailers must be null");
    encoded.push(0xf6);
    Ok(Sha256::digest(encoded).to_vec())
}

fn json_text(value: &Value) -> Result<&str> {
    value.as_str().context("fingerprint field is not text")
}

fn json_u64(value: &Value) -> Result<u64> {
    value
        .as_u64()
        .context("fingerprint field is not an unsigned integer")
}

pub fn json_bytes(value: &Value) -> Result<Vec<u8>> {
    value
        .as_array()
        .context("fingerprint field is not a byte array")?
        .iter()
        .map(|byte| {
            u8::try_from(json_u64(byte)?)
                .context("fingerprint byte-array value is outside the byte range")
        })
        .collect()
}

fn encode_cbor_uint(output: &mut Vec<u8>, value: u64) {
    encode_cbor_major(output, 0, value);
}

fn encode_cbor_bytes(output: &mut Vec<u8>, value: &[u8]) {
    encode_cbor_major(output, 2, value.len() as u64);
    output.extend_from_slice(value);
}

fn encode_cbor_text(output: &mut Vec<u8>, value: &str) {
    encode_cbor_major(output, 3, value.len() as u64);
    output.extend_from_slice(value.as_bytes());
}

fn encode_cbor_array_len(output: &mut Vec<u8>, length: usize) {
    encode_cbor_major(output, 4, length as u64);
}

fn encode_cbor_map_len(output: &mut Vec<u8>, length: usize) {
    encode_cbor_major(output, 5, length as u64);
}

fn encode_cbor_major(output: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    match value {
        0..=23 => output.push(prefix | value as u8),
        24..=0xff => output.extend_from_slice(&[prefix | 24, value as u8]),
        0x100..=0xffff => {
            output.push(prefix | 25);
            output.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            output.push(prefix | 26);
            output.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            output.push(prefix | 27);
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

pub struct ServiceTls {
    server_config: Arc<ServerConfig>,
    pub ca_path: std::path::PathBuf,
    pub client_cert_path: std::path::PathBuf,
    pub client_key_path: std::path::PathBuf,
    signing_issuer: Issuer<'static, KeyPair>,
}

pub fn make_service_tls(temp: &TempDir) -> Result<ServiceTls> {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()])?;
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = KeyPair::generate()?;
    let server_cert = server_params.signed_by(&server_key, &issuer)?;

    let mut client_params = CertificateParams::new(Vec::<String>::new())?;
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client_key = KeyPair::generate()?;
    let client_cert = client_params.signed_by(&client_key, &issuer)?;

    let ca_path = temp.path().join("ca.pem");
    let client_cert_path = temp.path().join("client.pem");
    let client_key_path = temp.path().join("client.key");
    fs::write(&ca_path, ca_cert.pem())?;
    fs::write(&client_cert_path, client_cert.pem())?;
    fs::write(&client_key_path, client_key.serialize_pem())?;
    fs::set_permissions(&ca_path, fs::Permissions::from_mode(0o644))?;
    fs::set_permissions(&client_key_path, fs::Permissions::from_mode(0o600))?;

    let mut client_roots = RootCertStore::empty();
    client_roots.add(CertificateDer::from(ca_cert.der().to_vec()))?;
    let provider = aws_lc_rs::default_provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_roots),
        Arc::new(provider.clone()),
    )
    .build()?;
    let builder = ServerConfig::builder_with_provider(provider.into());
    let builder = builder.with_safe_default_protocol_versions()?;
    let key = PrivateKeyDer::try_from(server_key.serialize_der())
        .map_err(|error| anyhow!("invalid service fixture key: {error}"))?;
    let mut config = builder
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![CertificateDer::from(server_cert.der().to_vec())], key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(ServiceTls {
        server_config: Arc::new(config),
        ca_path,
        client_cert_path,
        client_key_path,
        signing_issuer: issuer,
    })
}

async fn read_json_request<S>(stream: &mut S) -> Result<(String, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        ensure!(head.len() < 64 * 1024, "fixture request head too large");
        let read = stream.read(&mut byte).await?;
        ensure!(read != 0, "unexpected EOF reading fixture request head");
        head.push(byte[0]);
    }
    let text = std::str::from_utf8(&head)?;
    let path = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .context("fixture request path missing")?
        .to_string();
    let length = text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>())
        })
        .transpose()?
        .context("fixture request content-length missing")?;
    ensure!(length <= 2 * 1024 * 1024, "fixture request body too large");
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    Ok((path, body))
}

async fn write_json_response<S>(stream: &mut S, status: StatusCode, value: &Value) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = serde_json::to_vec(value)?;
    let reason = status.canonical_reason().unwrap_or("Unknown");
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        reason,
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    stream.shutdown().await?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}
