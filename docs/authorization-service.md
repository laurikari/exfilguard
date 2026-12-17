# Authorization Service API

An authorization service has two HTTPS JSON endpoints. The policy endpoint returns rules for an
authorization token. The credential endpoint returns authentication headers for one allowed request.

ExfilGuard uses the same client certificate and separate concurrency limits for the two endpoints. It
does not follow redirects or use proxy settings from the environment. All bodies use
`application/json`. Unknown fields in a response are rejected.

## Policy

ExfilGuard sends:

```json
{
  "authorization_token": "example-token",
  "audience": "deployment-prod",
  "source_ip": "192.0.2.10"
}
```

The default `policy_mode = "token"` sends exactly those three fields.
With `policy_mode = "destination"`, a CONNECT to `Example.COM.:443` adds a
`context` object to the same POST, before destination DNS or connection setup.

```json
{
  "authorization_token": "example-token",
  "audience": "deployment-prod",
  "source_ip": "192.0.2.10",
  "context": {"kind": "connect", "host": "example.com", "port": 443}
}
```

The host is the policy hostname or canonical IP literal without brackets. The
port includes any scheme default. Ordinary HTTP uses `kind = "http"`. In
destination mode inspected requests recheck the rules for the CONNECT
destination, using the same context to refresh an expired decision.

With `policy_mode = "request"`, CONNECT still uses the context above. Each
visible request, including an inspected HTTP/1 or HTTP/2 request, gets its own
policy evaluation. For example, with `policy_include_query = true` a GET
inside the connection above would supply this context.

```json
{
  "kind": "http",
  "host": "example.com",
  "port": 443,
  "scheme": "https",
  "method": "GET",
  "path": "/objects/a%2Fb",
  "query": "part=2&part=1"
}
```

The path retains the forwarded spelling, including escapes. Local and returned
rules still match the canonical policy path. Query disclosure is off by default.
When enabled, an absent query omits the field, a trailing `?` sends `""`, and
all other queries retain their exact spelling after the first `?`. The service
must protect these values as secrets.

Both successful and denied cache entries and concurrent lookups are scoped to
the service, token, source IP and entire supplied context. A redirect is passed
back to the client. Following it triggers normal authorization of the new
target, even on a new connection with the same lease. Approval never relaxes
local policy, inspection or credential limits.

An active response has this shape:

```json
{
  "active": true,
  "audience": "deployment-prod",
  "client_constraints": { "source_ip": "192.0.2.10" },
  "expires_at": 1893456000,
  "cache_until": 1893455940,
  "policy_version": "immutable-version-42",
  "rules": [
    {
      "action": "ALLOW",
      "methods": ["GET", "POST"],
      "url_pattern": "https://api.example.net/v1/**",
      "credential": {
        "credential_reference": "build-api",
        "protected_headers": ["authorization"],
        "body_access": "bounded_payload"
      }
    },
    {
      "action": "DENY",
      "url_pattern": "https://api.example.net/v1/admin/**"
    }
  ]
}
```

Times are Unix seconds. If `methods` is absent, the rule matches every method. `"ANY"` has the same
meaning and must be the only entry. `CONNECT` is not allowed. Rules are checked in order, and the
first match wins.

Rules use the same [URL and query matching](policies.md#query-matching) as local
policies. A service issuing a URL and a lease can authorize that URL's literal
query by including it in `url_pattern`:

```json
{
  "action": "ALLOW",
  "methods": ["GET"],
  "url_pattern": "https://example.com/download?file=allowed.md"
}
```

The query must match exactly; extra parameters, reordered parameters, and
different percent-encoding do not match. Query asterisks are literal. The path
still uses the existing canonical path and wildcard syntax, including escaping
literal path asterisks when constructing a pattern.

A URL without `?` leaves queries unrestricted. Add `"query_present": false`
to require a query-free request, or `"query_present": true` to require a query
with any contents. A trailing `?` requires a present but empty query.
`query_present` is optional and can be used without `url_pattern`. A suffix
combined with `false` is invalid; a suffix combined with `true` is valid and
redundant. A query mismatch skips the rule, so a restrictive allowlist must not
have a later broad allow that authorizes the other queries.

A delegated WebSocket session requires an explicit `wss://` allow from both the
local and service policies. For proxy-managed credentials, use the same scheme
in the local credential limit. The finalized request uses `scheme = "wss"` and
the handshake headers sent to the origin. Protected headers may carry API
credentials. Both the local limit and the service rule reserve
`Sec-WebSocket-*` headers for negotiation. ExfilGuard checks the delegated
policy's `expires_at` before forwarding a valid 101 and returns 403 if the grant
has expired. Other HTTP responses follow the ordinary HTTP timeouts. An open
session closes at `expires_at`. A local policy reload or the end of the policy
cache lifetime leaves an accepted session running.

Only an allow rule may contain `credential`. ExfilGuard treats `credential_reference` only as a
name. The reference, requested headers, body access, and request URL must fit a `credential_limit`
on the selected client.

Credential-bearing `TRACE` requests are always denied with HTTP 403, including case variants
and rules with omitted methods or `ANY`. TRACE can reflect injected headers back to the client.
ExfilGuard rejects these requests before calling the credential endpoint or forwarding the HTTP
request. Credential-free TRACE requests follow the normal policy rules.

IPv6 literals in credential-bearing URLs must use canonical spelling: lowercase hex, no leading
zeros, and canonical zero compression (for example, `[2001:db8::1]`). URLs supplied with a lease
must use this spelling. Alternative spellings are rejected with HTTP 403 before credential
retrieval; ExfilGuard does not rewrite them. The port, path, and query retain their original
spelling. This restriction does not apply to requests without injected credentials.

An inactive response needs only `{"active": false}`. This version supports only an exact
`source_ip` constraint; authenticated connection identities are not yet supported. `policy_version`
is an identifier containing 1 to 128 visible ASCII bytes.
ExfilGuard logs its SHA-256 digest as `authorization_policy_version_id`, not the supplied value.

## Authentication headers

After both policies allow the request, ExfilGuard resolves and checks the destination and builds the
exact outgoing request. It then sends this JSON to the same authorization service. This example
describes an outgoing HTTP/1.1 request:

```json
{
  "authorization_token": "example-token",
  "credential_reference": "build-api",
  "audience": "deployment-prod",
  "source_ip": "192.0.2.10",
  "request_nonce": "c0f515dd-6c97-4059-b2b8-4cc32abdf32f",
  "request_fingerprint": [148, 139, 21, 38, 21, 47, 137, 57, 194, 172, 55, 55, 203, 12, 63, 161, 6, 137, 2, 21, 28, 27, 171, 182, 35, 230, 249, 248, 166, 243, 28, 202],
  "finalized_request": {
    "version": 1,
    "scheme": "https",
    "origin_host": "api.example.net",
    "effective_port": 443,
    "authority": "api.example.net",
    "method": "POST",
    "raw_path_and_query": [47, 118, 49, 47, 105, 116, 101, 109, 115],
    "headers": [
      {"name": "host", "value": [97, 112, 105, 46, 101, 120, 97, 109, 112, 108, 101, 46, 110, 101, 116]},
      {"name": "content-length", "value": [51]},
      {"name": "authorization", "value": []}
    ],
    "protected_header_slots": ["authorization"],
    "body_kind": "buffered_payload",
    "body": [97, 98, 99],
    "payload_length": 3,
    "trailers": null
  }
}
```

Byte strings and the 32-byte fingerprint are JSON arrays of unsigned byte values. Header order and
duplicate headers matter. Headers that the service must fill have empty values at this stage.

For HTTP/1.1, `headers` includes a generated `host` field. For HTTP/2, `headers` omits `host`;
ExfilGuard sends `authority` as the `:authority` pseudo-header. Use `authority` when preparing
credentials that depend on the destination authority. The fingerprint covers the header list
for the outgoing protocol.

The service returns:

```json
{
  "request_nonce": "c0f515dd-6c97-4059-b2b8-4cc32abdf32f",
  "request_fingerprint": [148, 139, 21, 38, 21, 47, 137, 57, 194, 172, 55, 55, 203, 12, 63, 161, 6, 137, 2, 21, 28, 27, 171, 182, 35, 230, 249, 248, 166, 243, 28, 202],
  "expires_at": 1893455910,
  "protected_headers": [
    {"name": "authorization", "value": [66, 101, 97, 114, 101, 114, 32, 46, 46, 46]}
  ]
}
```

The response must echo the full nonce and fingerprint, have an expiry in the future, and return
exactly one value for every approved header and no others.

ExfilGuard rejects malformed, duplicate, missing, hop-by-hop, framing, forwarding, proxy, cookie,
and unapproved headers. It checks the expiry when accepting the response. The request may finish
after that time because it is already in progress. The response is never cached, retried, or reused.
Before sending the request, ExfilGuard checks once more that its fingerprint has not changed.

The fingerprint is SHA-256 over the ASCII text `exfilguard:finalized-request:v1`, one NUL byte, and
one definite-length CBOR map. The map uses these integer keys in order. Every length must use the
shortest valid CBOR encoding.

| Key | Field | CBOR type |
| ---: | --- | --- |
| 0 | version | unsigned integer |
| 1 | scheme | text string |
| 2 | normalized origin host | text string |
| 3 | effective port | unsigned integer |
| 4 | generated authority | text string |
| 5 | method | text string |
| 6 | raw path and query | byte string |
| 7 | ordered headers | array of two-element `[text string, byte string]` arrays |
| 8 | protected header slots | array of text strings |
| 9 | body kind | text string |
| 10 | payload | byte string |
| 11 | payload length | unsigned integer |
| 12 | trailers | null |

Headers that the service must fill are encoded with empty byte-string values. For the request above,
the fingerprint is
`948b1526152f8939c2ac3737cb0c3fa1068902151c1babb623e6f9f8a6f31cca`.
