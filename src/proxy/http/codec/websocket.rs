use std::collections::HashSet;

use anyhow::{Result, ensure};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::{HeaderName, Method, StatusCode};

use super::{ConnectionOverride, Http1HeaderAccumulator, Http1HeaderLine, Http1ResponseHead};
use crate::proxy::http::forward::ResponseBodyPlan;

fn values<'a>(
    headers: impl Iterator<Item = &'a Http1HeaderLine>,
    name: &'static str,
) -> impl Iterator<Item = &'a str> {
    headers
        .filter(move |h| h.lower_name() == name)
        .map(Http1HeaderLine::value_text)
}

fn single<'a>(mut values: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

/// The negotiation that was validated before evaluating a wss rule.
pub(crate) struct WebSocketOffer {
    expected_accept: String,
    protocols: HashSet<String>,
}

impl WebSocketOffer {
    pub fn parse(method: &Method, headers: &Http1HeaderAccumulator) -> Option<Self> {
        if *method != Method::GET
            || !headers.websocket_upgrade()
            || headers.is_chunked()
            || headers.content_length().unwrap_or(0) != 0
            || headers.has_header("expect")
            || headers.has_header("trailer")
        {
            return None;
        }
        let field = |name| single(values(headers.forward_headers(), name));
        let key = field("sec-websocket-key")?;
        if field("sec-websocket-version") != Some("13") || STANDARD.decode(key).ok()?.len() != 16 {
            return None;
        }
        let mut protocols = HashSet::new();
        for field in values(headers.forward_headers(), "sec-websocket-protocol") {
            for protocol in field.split(',').map(|s| s.trim_matches([' ', '\t'])) {
                if HeaderName::from_bytes(protocol.as_bytes()).is_err()
                    || !protocols.insert(protocol.to_owned())
                {
                    return None;
                }
            }
        }
        let challenge = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let expected_accept =
            STANDARD.encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, challenge.as_bytes()));
        Some(Self {
            expected_accept,
            protocols,
        })
    }

    pub fn switching_response(&self, head: &Http1ResponseHead) -> Result<Vec<u8>> {
        let fields = |name| values(head.headers.iter(), name);
        let mut upgrade = false;
        for value in fields("connection") {
            for token in value.split(',').map(|s| s.trim_matches([' ', '\t'])) {
                if token.eq_ignore_ascii_case("upgrade") {
                    upgrade = true;
                } else {
                    ensure!(
                        token.eq_ignore_ascii_case("keep-alive"),
                        "invalid WebSocket Connection token"
                    );
                }
            }
        }
        ensure!(
            head.status == StatusCode::SWITCHING_PROTOCOLS
                && head.status_line.starts_with(b"HTTP/1.1 ")
                && upgrade
                && single(fields("upgrade")).is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
                && single(fields("sec-websocket-accept")) == Some(self.expected_accept.as_str())
                && fields("sec-websocket-extensions").next().is_none()
                && head.content_length.is_none()
                && !head.transfer_encoding_present,
            "invalid upstream WebSocket handshake"
        );
        if fields("sec-websocket-protocol").next().is_some() {
            ensure!(
                single(fields("sec-websocket-protocol"))
                    .is_some_and(|p| self.protocols.contains(p)),
                "invalid WebSocket subprotocol"
            );
        }
        Ok(head.encode(ResponseBodyPlan::Empty, Some(ConnectionOverride::WebSocket)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::BufReader;

    #[test]
    fn handshake_requires_one_bodyless_websocket_offer() -> Result<()> {
        let base = [
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ];
        for (extra, valid) in [
            ("Sec-WebSocket-Protocol: api, events", true),
            ("Sec-WebSocket-Protocol: api, api", false),
            ("Sec-WebSocket-Protocol: api events", false),
            ("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", false),
            ("Sec-WebSocket-Version: 13", false),
            ("Upgrade: websocket", false),
            ("Content-Length: 1", false),
            ("Transfer-Encoding: chunked", false),
            ("Expect: 100-continue", false),
        ] {
            let mut headers = Http1HeaderAccumulator::new(2048);
            for line in base.into_iter().chain([extra]) {
                headers.push_line(&format!("{line}\r\n"))?;
            }
            assert_eq!(
                WebSocketOffer::parse(&Method::GET, &headers).is_some(),
                valid,
                "{extra}"
            );
        }
        Ok(())
    }
    #[tokio::test]
    async fn switch_requires_matching_accept_and_negotiation() -> Result<()> {
        let mut offer = Http1HeaderAccumulator::new(2048);
        offer.push_line("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")?;
        offer.push_line("Sec-WebSocket-Protocol: api, events\r\n")?;
        offer.push_line("Connection: Upgrade\r\n")?;
        offer.push_line("Upgrade: websocket\r\n")?;
        offer.push_line("Sec-WebSocket-Version: 13\r\n")?;
        let offer = WebSocketOffer::parse(&Method::GET, &offer).unwrap();
        let accept = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
        for (fields, valid) in [
            (accept.to_owned(), true),
            (format!("{accept}Sec-WebSocket-Protocol: api\r\n"), true),
            (format!("{accept}Sec-WebSocket-Protocol: API\r\n"), false),
            (
                format!("{accept}Sec-WebSocket-Protocol: api, events\r\n"),
                false,
            ),
            (
                format!("{accept}Sec-WebSocket-Extensions: permessage-deflate\r\n"),
                false,
            ),
            (format!("{accept}Content-Length: 0\r\n"), false),
            (format!("{accept}{accept}"), false),
            (String::new(), false),
        ] {
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n{fields}\r\n"
            );
            let head = crate::proxy::http::codec::read_http1_response_head(
                &mut BufReader::new(response.as_bytes()),
                Duration::from_secs(1),
                "127.0.0.1:443".parse()?,
                2048,
            )
            .await?;
            assert_eq!(offer.switching_response(&head).is_ok(), valid, "{fields}");
        }
        Ok(())
    }
}
