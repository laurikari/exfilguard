# Clients & Policies

Use clients and policies to decide who can reach what.

---

## Client Configuration

Clients assign policies to source addresses and authenticated workloads.
Define them in `clients.toml` or files in `clients.d/`.

### Client Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | String | Yes | Unique identifier for the client |
| `ip` | String | Non-fallback only: one of ip/cidr | Single IP address (e.g., `"127.0.0.1"`, `"::1"`) |
| `cidr` | String | Non-fallback only: one of ip/cidr | CIDR block (e.g., `"10.0.0.0/8"`, `"2001:db8::/32"`) |
| `policies` | Array | Yes | List of policy names to apply in order |
| `fallback` | Boolean | No | Mark as fallback client (exactly one required) |
| `password_hash` | String | No | Encoded password hash; `name` is the Basic username |
| `authorization_service` | String | No | Named service for lease-token authorization |
| `max_connections` | Integer | No | Simultaneous connections for this client; default 1024 |

### Matching

The first request selects one client for the connection:

- Without credentials, the source address selects an anonymous client: one
  with neither `password_hash` nor `authorization_service`.
- `Proxy-Authorization: Basic ...` selects a password client by username,
  then checks its source selector and password.
- `Proxy-Authorization: ExfilGuard ...` selects a lease-token client by source
  address and uses its `authorization_service`.

These categories may share source ranges. Password clients may also share
ranges with each other. Selectors within the anonymous category must not
overlap; the same restriction applies within the lease-token category.

Exactly one client has `fallback = true` and no address selector. It applies
only to its own category. Password clients require an explicit selector; use
`0.0.0.0/0` and a separate IPv6 client when broad source access is intended.

Only the selected client's policies apply. Failed authentication returns 407;
it never selects the anonymous client. A workload can open a separate
connection without credentials to use the anonymous policy, so keep that
policy suitable for every workload on the source range.

Later requests may omit credentials or repeat the same credentials. Changing
identity or authentication method requires a new connection. For inspected
HTTPS, CONNECT selects the identity used by the inner HTTP requests.

Password setup and HTTPS requirements are described under
[Client Passwords](configuration.md#client-passwords).

IP literals in URL patterns are compared by address value, so equivalent
compressed and expanded IPv6 spellings match the same rule.

### Validation Rules

- Client names must be unique
- Every non-fallback client must specify either `ip` or `cidr`, not both
- The fallback client must not specify `ip` or `cidr`
- Anonymous selectors must not overlap each other; lease-token selectors must
  not overlap each other
- IPv4-mapped IPv6 selectors such as `::ffff:10.0.0.5` are rejected; use the
  ordinary IPv4 address or CIDR because mapped peers have IPv4 client identity
- Exactly one client must have `fallback = true`
- Password clients require `ip` or `cidr` and cannot use `authorization_service`
  or `credential_limit`
- All referenced policies must exist

### Example

```toml
# Analytics workers subnet
[[client]]
name = "analytics-workers"
cidr = "10.42.16.0/27"
policies = ["analytics-policy", "fallback-deny"]

# Payment gateway subnet
[[client]]
name = "payments-gateway"
cidr = "10.42.48.0/28"
policies = ["payments-policy", "fallback-deny"]

# Localhost for testing
[[client]]
name = "loopback"
ip = "127.0.0.1"
policies = ["local-allow"]

# Fallback: deny everything else
[[client]]
name = "fallback"
policies = ["default-deny"]
fallback = true
```

---

## Policy Configuration

Policies contain ordered rules that allow or deny requests. Define them in
`policies.toml` or files in `policies.d/`.

### Policy Structure

```toml
[[policy]]
name = "policy-name"
  [[policy.rule]]
  # rule fields...
```

Rules run in order. The first matching rule decides the action.

---

## Rule Fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `action` | String | Required | `"ALLOW"` or `"DENY"` |
| `methods` | Array | `["ANY"]` | HTTP methods to match (non-CONNECT by default) |
| `url_pattern` | String | None | URL pattern to match (see syntax below) |
| `query_present` | Boolean | None | Require a query component (`true`) or its absence (`false`); omission imposes no presence constraint |
| `https_mode` | String | `"inspect"` | HTTPS handling mode: `"inspect"` or `"tunnel"` |
| `cache` | Table | None | Cache configuration (see below) |
| `status` | u16 | Required for DENY | Final error status from 400 through 599 |
| `reason` | String | None | HTTP/1 reason phrase (DENY only; ignored by HTTP/2) |
| `body` | String | None | Response body (DENY only) |

### ALLOW vs DENY

#### ALLOW Rules

- Permit the request to proceed upstream
- Must not set `status`, `reason`, or `body`
- Can use `https_mode = "tunnel"` for explicit CONNECT tunneling

#### DENY Rules

- Block the request with specified response
- Must set `status` to a final error code from 400 through 599; unregistered
  codes within that range, such as 470, are supported
- Optional: `reason` and `body`. The reason phrase is used only for HTTP/1 and
  may not contain status-line control bytes; HTTP/2 carries no reason phrase

---

## HTTP Methods

Valid method values:

- `"ANY"` - Matches all non-CONNECT methods (default)
- `"GET"`, `"POST"`, `"PUT"`, `"PATCH"`, `"DELETE"`
- `"HEAD"`, `"OPTIONS"`, `"TRACE"`, `"CONNECT"`

```toml
# Single method
methods = ["GET"]

# Multiple methods
methods = ["GET", "POST", "DELETE"]

# Any method (default)
methods = ["ANY"]
```

!!! note
    Cannot mix `"ANY"` with explicit methods in the same array.
    `"CONNECT"` must be the only method in its rule.

ExfilGuard evaluates CONNECT requests against explicit CONNECT tunnel rules
first. If no tunnel rule matches, it can still perform a TLS bump preflight
when matching HTTPS inspect `ALLOW` rules exist for the same host and port. It
then attaches the real policy decision to the inner HTTP request. A deny-only
authority fails at the outer CONNECT without opening an upstream connection.
ExfilGuard blocks private upstream addresses by default in plain HTTP, tunneled
CONNECT, and bumped HTTPS. The global `allow_private_upstream_cidrs` setting
permits selected address ranges; request policies still determine access.
See [Private Upstream Exceptions](configuration.md#private-upstream-exceptions).

---

## URL Pattern Syntax

URL patterns follow the format: `scheme://host[:port][/path][?query]`.
A pattern without a path or query matches any path at that destination. A query
suffix without an explicit path, such as `https://example.com?x`, matches `/`.

### Scheme

Use `http`, `https`, or `wss`.

### Host Matching

| Pattern | Matches |
|---------|---------|
| `example.com` | Exact domain |
| `*.example.com` | Exactly one subdomain label of example.com |
| `cdn-*.example.com` | `cdn-1.example.com`, `cdn-eu.example.com`, or `cdn-.example.com` |
| `download*.example.net` | `download.example.net` or `download2.example.net` |
| `*-prod.example.com` | `api-prod.example.com` or `web-prod.example.com` |
| `**.example.com` | Any depth of subdomains of example.com (one or more) |
| `example.**` | Any suffix depth under example |
| `*` | Any host |
| `192.0.2.1` | Exact IPv4 address |
| `[2001:db8::1]` | Exact IPv6 address (bracketed) |

IPv4 addresses in requests and literal policy hosts must have four decimal
components without leading zeros. Legacy abbreviated, octal, hexadecimal, and
single-integer spellings recognized by the system resolver are rejected.
DNS names with numeric labels, such as `123.example.com`, and standard compressed
or expanded IPv6 spellings remain supported.

!!! note
    Host matching is case-insensitive. Within a label, `*` matches zero or more
    ASCII letters, digits, or hyphens, never a dot. Multiple separated wildcards
    are allowed, as in `a-*-b-*`. A whole-label `*` matches one label; `**` matches
    one or more labels and must occupy a whole label. Bracketed IPv6 addresses
    must be literal addresses without wildcards.

    Internationalized names match their ASCII A-label spelling, so `xn--*`
    matches encoded labels. Prefer a specific literal prefix or suffix to keep
    permissions narrow. These semantics apply to HTTP requests, HTTPS inspection
    preflight, tunnel rules, and delegated policies.

### Port

Optional. Defaults to 80 for HTTP, 443 for HTTPS and WSS.

```toml
url_pattern = "https://example.com:8443/api/**"
```

### Path Matching

| Pattern | Matches |
|---------|---------|
| `/api/v1/users` | Exact path |
| `/users/*` | Single segment: `/users/123`, `/users/abc` |
| `/api/**` | Any depth: `/api/v1`, `/api/v1/users/123` |
| `/users/*/profile` | `/users/123/profile`, `/users/abc/profile` |
| `/files/\*` | Exact path containing a raw asterisk: `/files/*` |
| `/files/%2A` | Exact path containing a percent-encoded asterisk: `/files/%2A` |

!!! note
    Policy path matching uses a canonical path view, separate from query
    matching. It decodes percent-encoded RFC-unreserved characters, normalizes
    other valid escapes to uppercase hex, normalizes literal `.` and `..` segments, and
    rejects ambiguous path syntax instead of rewriting it. ExfilGuard still
    preserves the raw request target for upstream forwarding, so signed
    requests keep their original path bytes.

    Patterns themselves must already use that canonical shape. A pattern with
    a `.` or `..` segment or repeated `/` separators is rejected instead of
    being accepted as a rule that requests cannot match. Literal path
    characters follow RFC 3986 `pchar` syntax. Retained percent escapes must
    use uppercase hex, while escapes for unreserved characters must be written
    as the decoded character (for example, use `~`, not `%7E`).

!!! note
    An unescaped `*` is a wildcard. Use `\*` to match a raw asterisk exactly;
    backslash cannot escape any other character. This is distinct from `%2A`,
    which matches a percent-encoded asterisk, and `%252A`, which matches the
    literal text `%2A` in a request path.

    TOML literal strings keep the backslash as written:

    ```toml
    url_pattern = 'https://example.com/files/\*'
    ```

    In a TOML basic (double-quoted) string, write the same pattern with a
    doubled backslash: `"https://example.com/files/\\*"`.

!!! note
    Requests are rejected if the path contains characters outside RFC 3986
    path syntax, invalid escapes, raw or encoded backslashes, or encoded
    dot-segments such as `%2e%2e`.

    Percent-encoded reserved characters remain encoded for policy matching,
    with uppercase hexadecimal digits. For example, npm's scoped-package path
    `/@scope%2fname` has the canonical policy path `/@scope%2Fname`, which
    remains distinct from `/@scope/name`.

### Query Matching

The suffix after the first `?` in a URL pattern must match the complete request
query exactly, including case and encoding. It is literal text: `*` is not a
wildcard in the query, and `+`, `&`, `=`, and further `?` characters have no
special matching behavior. ExfilGuard does not decode, sort, or interpret query
parameters. The request target is still forwarded unchanged.

```toml
methods = ["GET"]
url_pattern = "https://example.com/download?file=allowed.md"
```

This matches `file=allowed.md`, but not `file=private.md`, `file=%61llowed.md`,
or `file=allowed.md&extra=value`. A query mismatch skips the rule; evaluation
continues with the next rule.

| URL pattern and optional field | Query requirement |
|-------------------------------|-------------------|
| `https://example.com/download` | Any query or none |
| `https://example.com/download?file=allowed.md` | Exactly `file=allowed.md` |
| `https://example.com/download?` | Present and empty |
| `https://example.com/download`, `query_present = false` | Absent |
| `https://example.com/download`, `query_present = true` | Present, with any contents |

`/download` has no query component; `/download?` has an empty one. To require
absence, use:

```toml
methods = ["GET"]
url_pattern = "https://example.com/download"
query_present = false
```

`query_present` can also appear without `url_pattern`. A query suffix combined
with `query_present = false` is rejected as contradictory; combining a suffix
with `true` is valid and redundant. URL patterns cannot contain fragments.

Query constraints apply to HTTP requests, including inner requests in HTTPS
inspect mode. CONNECT tunnel rules cannot specify a query suffix or `query_present`; transport
preflight checks only the destination authority.

Literal query matching does not identify application-equivalent spellings.
For example, an exact deny of `file=private.md` does not match
`file=%70rivate.md`. Use restrictive allow rules with a deny fallback when only
specified query spellings should be permitted. Keep the existing canonical
path and path-wildcard requirements when constructing URL patterns.

### Complete Examples

```toml
# HTTPS to specific API endpoint
"https://api.example.com/v1/exports/**"

# Any subdomain of partner.com on custom port
"https://*.partner.com:8443/payments/**"

# HTTP to any host, specific path
"http://*/health"

# IPv6 address
"https://[2001:db8::1]/api/**"
```

---

## WebSocket sessions

A `wss://` rule permits an HTTP/1.1 WebSocket handshake inside inspected TLS.
For example, a client using the Responses API can open this endpoint:

```toml
[[policy.rule]]
action = "ALLOW"
url_pattern = "wss://api.openai.com/v1/responses"
query_present = false
```

The scheme distinguishes the session from an ordinary HTTPS GET or POST to the
same URL. Only a matching WSS allow grants the session. A DENY without a URL
pattern can still match it. Rules retain their usual order, canonical path and
port matching, and query constraints. The wire method is GET. Omit `methods` or
use GET or ANY. The handshake uses a dedicated connection and bypasses the cache.

Clients can supply API headers. With delegated authorization the service must
also issue a WSS allow; injected credentials require a matching WSS
`credential_limit.origin_scope`. ExfilGuard validates the server's handshake and
selected subprotocol. It omits extension offers. Subsequent messages flow
in both directions and the endpoint enforces operation-level permissions.

A policy reload applies to new requests. Removing the matching allow leaves
an already authorized handshake or open session running. Revoking the client
identity closes the connection. If the delegated policy has expired when
ExfilGuard is ready to forward a valid 101, it returns 403 instead. Other
HTTP responses can finish normally. An open WebSocket closes at the delegated
policy's expiry.

The connection counts against the client's connection limit. HTTP request
timeouts apply through the handshake. After a successful switch,
`connect_tunnel_idle_timeout` limits inactivity in both directions.
`connect_tunnel_max_lifetime` runs from the end of the downstream TLS
handshake, including time spent serving earlier HTTPS requests.

The opening access record contains the request authority and follows
`log_queries`. When the relay ends on EOF, error, idle timeout, or delegated
policy expiry, it logs the request ID, elapsed time, byte counts, and reason.
The connection handler logs client revocation and maximum lifetime separately.
These events exclude message contents and API keys.

## HTTPS Modes

`https_mode` controls how ExfilGuard handles HTTPS traffic.

### https_mode = "inspect" (default)

- Decrypted HTTP requests are checked after TLS interception
- TLS is terminated and re-encrypted
- Used for normal HTTPS `GET`/`POST`/`PUT`/`DELETE` style rules
- Matching HTTPS `ALLOW` rules authorize a TLS bump preflight for the same
  host/port; deny-only authorities fail at the outer CONNECT
- The real policy decision is attached to the inner HTTP request
- Private upstream resolution is still blocked
- Enables normal request logging, metrics, and caching when configured
- Request metrics use `effective_mode="bump"` on the inspected inner request

When local inspection preflight refuses an authority, ExfilGuard uses the first
applicable inspection `DENY` rule's status, reason, and body. Eligible rules have
`methods = ["ANY"]`, no query constraints, and either no URL pattern or a matching
HTTPS host/port with no path or `/**`. Method-, path-, and query-specific denials
cannot determine an unknown inner request. If none qualifies, the response is the
built-in 403. Authentication challenges still take precedence.

This only selects the refusal response; it does not change which connections
preflight permits. The access log identifies the supplying policy and rule with
`effective_mode="bump"` and `transport="tls_bump_preflight"`. Deployments using a
custom catch-all DENY status should expect that status on refused CONNECTs too.

### https_mode = "tunnel"

- Traffic is tunneled without inspection
- Only valid with `methods = ["CONNECT"]`
- Only valid with URL pattern path `/**` (e.g., `https://secure.partner.com/**`)
- CONNECT tunnel rules must appear before non-CONNECT rules inside each policy
- Request metrics use `effective_mode="tunnel"` on the CONNECT tunnel request
- Useful for certificate-pinned services that refuse TLS interception

!!! warning
    Tunnel mode bypasses content inspection. Use it only when necessary, such
    as payment gateways with certificate pinning.

---

## Response Caching

Rules can enable caching for matched responses when the shared cache is
configured globally. The same rule behavior and cache entries apply to
inspected HTTP/1.1 and HTTP/2 traffic.

Caching is a freshness-based optimization, not a consistency guarantee.
ExfilGuard does not invalidate cached responses after mutations or synchronize
caches between nodes. Enable it only on rules where reuse for the upstream's
declared lifetime (or the configured fallback) is acceptable. Rules without
cache configuration bypass caching entirely, including existing entries.

```toml
[[policy.rule]]
action = "ALLOW"
methods = ["GET"]
url_pattern = "https://cdn.example.com/**"
  [policy.rule.cache]
  force_cache_duration = 3600  # Fallback: cache for 1 hour
```

| Field | Type | Description |
|-------|------|-------------|
| `force_cache_duration` | u64 | Fallback cache lifetime in seconds, at most 2147483648 (used only when upstream sends no cache headers) |

### How Caching Works

The cache follows standard HTTP caching headers from upstream:

- **Cache-Control**: `s-maxage`, `max-age`, `public`, `private`, `no-cache`, `no-store`
- **Expires**: HTTP date for expiration
- **Vary**: Responses vary by the complete ordered value list of each specified
  request header

`force_cache_duration` is a fallback only. It does not override upstream
freshness. It applies when the upstream response omits `s-maxage`, `max-age`,
and `Expires`, including cases where only `public` is set.
Zero, expired, malformed, or duplicated freshness metadata makes the response
stale; it is not treated as omitted metadata and does not activate the fallback.
Oversized origin `max-age` and `s-maxage` values use HTTP's standard
2147483648-second overflow value.

!!! note
    Only bodyless `GET` and `HEAD` responses with status 200, 203, 204, 205,
    301, or 302 are cached. Requests with a fixed-length or chunked body, or
    with `Range`, bypass both cache lookup and storage. See
    [Cache Settings](configuration.md#cache-settings) for full details.

---

## Complete Examples

### Deny-All Fallback

```toml
[[policy]]
name = "fallback-deny"
  [[policy.rule]]
  action = "DENY"
  status = 470
  reason = "Policy Blocked"
  body = "Blocked by ExfilGuard\n"
```

### Allow Specific API Endpoints

```toml
[[policy]]
name = "api-policy"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["GET", "POST"]
  url_pattern = "https://api.trusted.com/v1/exports/**"

  [[policy.rule]]
  action = "ALLOW"
  methods = ["ANY"]
  url_pattern = "https://reports.trusted.com/dashboards/**"
```

### Certificate-Pinned Service (Tunnel)

```toml
[[policy]]
name = "pinned-payments"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["CONNECT"]
  url_pattern = "https://secure.partner.com/**"
  https_mode = "tunnel"
```

### Cached Static Content

```toml
[[policy]]
name = "cached-content"
  [[policy.rule]]
  action = "ALLOW"
  methods = ["GET"]
  url_pattern = "https://cdn.example.com/**"
    [policy.rule.cache]
    force_cache_duration = 3600
```
