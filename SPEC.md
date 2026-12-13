# Veilgate Protocol Specification, version 1

Veilgate is a post-quantum encrypted tunnel at the application layer. A client and a server run a
hybrid ML-KEM key exchange and then carry every API call as one AES-256-GCM record inside ordinary
HTTP(S) requests. It adds a layer inside TLS; it does not replace TLS. Its purpose is to keep
recorded traffic confidential against an attacker who can break classical key exchange later
(harvest now, decrypt later), including on hops where TLS has already been terminated.

This document fixes the bytes on the wire. Two implementations that follow it interoperate
regardless of language or framework. The protocol version is `1`; nothing in this revision of the
text changes the bytes produced or accepted by an existing version 1 implementation.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, RECOMMENDED and MAY are to be
interpreted as described in RFC 2119 and RFC 8174.

Notation: `‖` is byte concatenation. `[a..b)` is a half-open byte range. All integers on the wire
are big-endian. "base64" is the standard alphabet with padding (RFC 4648 §4); "base64url" is the
URL-safe alphabet without padding (RFC 4648 §5). JSON is RFC 8259, encoded as UTF-8.

Terms:

- **client**: the party that starts the handshake and sends requests (a browser or any HTTP client).
- **server**: the party that answers the handshake, opens request records and restores the
  requests they carry. Depending on the deployment (§10) this is a library inside the application,
  a gateway filter, or a standalone proxy.
- **application**: whatever handles the restored request: route handlers in the same process, or a
  downstream service.
- **outer request / response**: the HTTP exchange that carries a record.
- **inner request / response**: the HTTP exchange described by the plaintext of a record.
- **token**: a secret shared by client and server out of band. It is never transmitted.
- **base path**: the path prefix of the two tunnel endpoints. Default `/pq`; configurable on both
  sides. This document writes the endpoints as `/pq/hello` and `/pq/call`.

## 1. Cipher suites

The suite is negotiated in the handshake (§4): the client lists what it accepts, the server picks.

| suite id | KEM | NIST level | definition | public key | ciphertext | shared secret |
|---|---|---|---|---:|---:|---:|
| `hybrid-768` (default) | ML-KEM-768 + X25519 (X-Wing) | 3 | FIPS 203, draft-connolly-cfrg-xwing-kem-10 | 1216 B | 1120 B | 32 B |
| `hybrid-1024` | ML-KEM-1024 + P-384 | 5 | FIPS 203, draft-irtf-cfrg-concrete-hybrid-kems-03 | 1665 B | 1665 B | 32 B |

- Both suites are hybrid: the shared secret remains secret as long as either the elliptic curve or
  ML-KEM is unbroken.
- Both suites produce a 32-byte shared secret. Veilgate uses that secret only as input to the key
  schedule (§2).
- Records are protected with AES-256-GCM for both suites (§3).
- A server has a minimum level (3 or 5, default 3) and accepts only suites at or above it.

Encodings, identical for both suites:

```
pk = pk_mlkem ‖ pk_curve
ct = ct_mlkem ‖ ct_curve
ss = SHA3-256(ss_mlkem ‖ ss_curve ‖ ct_curve ‖ pk_curve ‖ label)
```

| suite | `pk_mlkem` | `ct_mlkem` | curve | `pk_curve`, `ct_curve` | `ss_curve` | `label` (ASCII) |
|---|---:|---:|---|---|---|---|
| `hybrid-768` | 1184 B | 1088 B | X25519 | 32 B | 32 B X25519 output | `\.//^\` (6 bytes) |
| `hybrid-1024` | 1568 B | 1568 B | P-384 | 97 B uncompressed point | 48 B, the x coordinate of the ECDH result | `MLKEM1024-P384` |

`ct_curve` is the encapsulator's ephemeral curve public key. An implementation MUST produce and
accept exactly these byte strings. Implementations SHOULD use an existing, reviewed implementation
of the hybrid KEM where one exists:

- JavaScript: the `ml_kem768_x25519` and `ml_kem1024_p384` presets of `@noble/post-quantum/hybrid.js`.
- Java: BouncyCastle (`bcprov-jdk18on`) ML-KEM, X25519 and P-384 primitives combined as above
  (`io.veilgate.crypto.HybridKem`).
- Go: the standard library (`crypto/mlkem`, `crypto/ecdh`, `crypto/sha3`) combined as above.

## 2. Key schedule

```
salt = SHA-256(token_utf8)
info = LABEL(suite) ‖ SHA-256(pk ‖ ct)
okm  = HKDF-SHA256(ikm = ss, salt, info, length = 96)

c2s  = okm[0..32)     record key, client → server
s2c  = okm[32..64)    record key, server → client
chan = okm[64..96)    reserved
```

- `LABEL(suite)` is the UTF-8 encoding of `"veilgate v1 " + suite_id`, for example
  `veilgate v1 hybrid-768`.
- HKDF is RFC 5869 with SHA-256 (extract with `salt`, expand with `info`).
- `pk` and `ct` are the exact bytes exchanged in the handshake, at their fixed lengths (§1).
- The token MUST NOT be transmitted, in any form, by either side. It enters the protocol only
  through `salt`. A client with a different token derives different keys, and its first record does
  not open (§5.2, `unauthorized`).
- Binding `SHA-256(pk ‖ ct)` into `info` ties the keys to the handshake transcript: an attacker who
  replaces `pk` or `ct` in transit causes the two sides to derive different keys.
- `chan` is derived by every implementation and reserved for a future channel binding (WebSocket,
  SSE). Version 1 defines no use for it. Implementations MUST NOT use it for anything else.

## 3. Record format

```
record = counter(8) ‖ ciphertext ‖ tag(16)
nonce  = 0x00 0x00 0x00 0x00 ‖ counter(8)            (12 bytes)
```

- AEAD is AES-256-GCM with a 16-byte tag. The shortest valid record is 24 bytes.
- `counter` is an unsigned 64-bit big-endian integer. Each direction has its own key and its own
  counter sequence, starting at 1 and increasing by 1 per record sent.
- A sender MUST NOT use the same counter twice under the same key. A counter MUST be in the range
  1 to 2^53 − 1; a session that would exceed it MUST be abandoned and replaced by a new handshake.
- The additional authenticated data depends on the message kind (§5).
- The plaintext is a JSON object, encoded as UTF-8 (§5).
- The overhead of a record over its plaintext is 24 bytes.

## 4. Handshake: `POST /pq/hello`

### 4.1 Request

```json
{ "v": 1, "suites": ["hybrid-768", "hybrid-1024"], "pk": "<base64>" }
```

- `v` MUST be `1`.
- `suites` lists the suite ids the client accepts, most preferred first.
- `pk` is the public key (§1) of a key pair the client has just generated for `suites[0]`,
  encoded as base64. The client MUST generate a new key pair for every handshake and MUST NOT
  reuse it. Because suites differ in public key length, the client sends a key for its first
  preference only; a server that wants another suite asks for it (§4.3).
- The request body MUST NOT exceed 16 KiB.

### 4.2 Response

```json
{ "v": 1, "suite": "hybrid-768", "sid": "<base64url>", "ct": "<base64>" }
```

- `suite` is the suite the server selected. It always equals `suites[0]` of the request.
- `sid` identifies the session. The server MUST generate it from at least 16 bytes of
  cryptographically secure random data, encoded as base64url. It is at most 64 characters.
- `ct` is the KEM ciphertext (§1) produced by encapsulating to `pk`, encoded as base64.

The server then derives the keys (§2) and stores a session in the *pending* state (§7).
The client decodes `ct`, MUST check that its length is the ciphertext length of the suite, runs
decapsulation and derives the same keys. A response that lacks `sid` or `ct`, names an unknown
suite, or fails these checks MUST be treated as a failed handshake.

### 4.3 Suite selection

Let `allowed` be the suites at or above the server's minimum level, lowest level first. The server
MUST process a handshake request in this order (steps 1 and 2 MAY be exchanged):

1. If the client is locked out (§7.3): `429 locked`.
2. If the body is larger than 16 KiB: `413 too_large`.
3. If the body is not a JSON object, `v` is not `1`, or `suites` is not an array: `400 bad_request`.
4. Let `pick` be the first entry of `suites` that is in `allowed`. Unknown suite ids are ignored.
   - If there is none: `426 suite_required` with `suite` set to `allowed[0]`.
   - If `pick` is not `suites[0]`: `426 suite_required` with `suite` set to `pick`. (The client
     sent a public key for a different suite and must send one for `pick`.)
5. If `pk` does not decode to a public key of exactly the length of `pick`, or encapsulation
   rejects it: `400 bad_request`.
6. Otherwise: `200` with the response of §4.2.

On `426 { "error": "suite_required", "suite": S }` the client:

- MUST abandon the handshake if `S` is not in the list of suites it was configured to accept. The
  server cannot change client policy.
- Otherwise moves `S` to the front of its list, generates a key pair for `S` and sends a new
  `/pq/hello`. A client MUST bound the number of renegotiations (the reference client gives up
  after four `/pq/hello` requests).

### 4.4 Status codes

| status | `error` | meaning | client |
|---|---|---|---|
| 200 | | success | decapsulate, derive keys |
| 400 | `bad_request` | malformed request, wrong version, wrong `pk` length | fail |
| 405 | `method_not_allowed` | method other than `POST` or `OPTIONS` | fail |
| 413 | `too_large` | body larger than 16 KiB | fail |
| 426 | `suite_required` | the server requires the suite named in `suite` | renegotiate if allowed, else fail |
| 429 | `locked` | client locked out (§7.3) | fail; retry later |

Error responses are JSON objects `{ "error": "<code>" }` (plus `suite` for `426`) and are not
encrypted. The server SHOULD send `Cache-Control: no-store` on every response of both endpoints.

## 5. Encrypted call: `POST /pq/call`

### 5.1 Request and response

Outer request:

```
header  X-PQ-Session: <sid>
body    record, sealed with c2s, AAD = "req"                       (3 bytes, ASCII)
```

Plaintext of the request record (the inner request):

```json
{ "m": "POST", "p": "/users/me?x=1", "b": { "any": "JSON value" }, "h": { "Authorization": "Bearer …" } }
```

| member | required | meaning |
|---|---|---|
| `m` | no (default `GET`) | method, case-insensitive: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD` or `OPTIONS` |
| `p` | yes | path and optional query string, as they would appear in an HTTP request line. MUST start with `/` and MUST NOT start with `//` |
| `b` | no | request body: any JSON value. Absent or `null` means no body |
| `h` | no | request headers that travel inside the tunnel: an object of name → string, number or boolean |

Outer response, when the record was accepted:

```
status  200
header  Content-Type: application/octet-stream
body    record, sealed with s2c, AAD = "res" ‖ requestCounter(8)   (11 bytes)
```

Plaintext of the response record (the inner response):

```json
{ "s": 200, "b": { "any": "JSON value" } }
```

- `s` is the status code of the inner response.
- `b` is the body of the inner response. If the body parses as JSON it is carried as that JSON
  value; otherwise it is carried as a string (the body decoded as UTF-8). An empty body is carried
  by omitting `b`.
- `requestCounter` in the response AAD is the counter of the request record being answered. It
  binds each response to its request: a response sealed for one request does not open as the
  answer to another. The client MUST open the response with the counter of the request it sent,
  and MUST treat a response that does not open as a failure of the call, never as data.
- The response record carries its own counter from the server → client sequence of the session.

### 5.2 Server processing

The server MUST process a call in this order. The first condition that applies ends processing.
The size check of step 5 MAY be made earlier, while the body is being read.

| # | condition | outer response |
|---|---|---|
| 1 | method is `OPTIONS` | `204` (CORS preflight) |
| 2 | method is not `POST` | `405 method_not_allowed` |
| 3 | `X-PQ-Session` missing, empty or longer than 64 characters | `401 pq_session` |
| 4 | client locked out (§7.3) | `429 locked` |
| 5 | body longer than the maximum inner body size + 24 bytes (default maximum: 1 MiB) | `413 too_large` |
| 6 | no live session with this `sid` | `401 pq_session` |
| 7 | body shorter than 24 bytes | `400 bad_request` |
| 8 | the record does not open with `c2s` | `401 unauthorized`; see below |
| 9 | the counter was already accepted or is below the replay floor (§6) | `409 pq_replay` |
| 10 | the plaintext is not a JSON object, `m` is not an allowed method, or `p` is invalid | `200`, sealed inner response `{ "s": 400, "b": { "error": "bad_request" } }` |
| 11 | otherwise | restore the inner request, pass it to the application, seal its response: `200` |

- Step 8: the record failed authentication, which means a wrong token or a modified record. The
  server MUST count one failure against the client (§7.3) and, if the session has never accepted a
  record, MUST delete the session.
- Step 9 comes after step 8 on purpose: only a record that authenticates consumes a counter, so an
  attacker cannot exhaust counters or advance the replay window of someone else's session.
- Steps 3 to 9 answer with an unencrypted JSON object `{ "error": "<code>" }`. From step 10 on, the
  outer status is always `200` and everything about the outcome is inside the record.

Restoring the inner request (step 11):

- Method, path and query string are those of `m` and `p`.
- Headers: start from the headers of the outer request, remove `X-PQ-Session`, `Content-Length`,
  `Content-Type`, `Transfer-Encoding` and `Accept-Encoding`, then set every header of `h`.
  Names are case-insensitive. Members of `h` named `Host`, `Content-Length`, `Transfer-Encoding`,
  `Connection`, `Accept-Encoding` or `X-PQ-Session` MUST be ignored, as MUST members whose value is
  `null`, an object or an array; they describe the outer hop, not the inner request.
- Body: if `b` is present and not `null`, the body is the JSON serialization of `b`,
  `Content-Length` is set accordingly, and `Content-Type` is `application/json` unless `h` set one.
  Otherwise the request has no body.
- The application MUST receive an ordinary request. `X-PQ-Session` MUST NOT reach it.
- The response of the application is buffered completely and sealed as one record. Responses that
  cannot be buffered (event streams, large downloads) are outside the scope of version 1.
- An outcome produced by the server itself after step 9, such as no matching route (`404`) or an
  application error (`5xx`), is still answered inside the tunnel as an inner response.

### 5.3 Client processing

| outer response | client |
|---|---|
| `200` | open the record; return `s` and `b` |
| `401 pq_session` | discard the session, perform a new handshake and resend the call as a new record |
| `409 pq_replay` | resend the call as a new record with a new counter |
| `401` with any other code (`unauthorized`) | discard the session and report that the token was rejected |
| `429 locked` | report the lockout; do not retry immediately |
| anything else | report the failure |

- A client MUST bound automatic retries (the reference client resends a call at most twice).
- A resent call is always sealed again with a new counter. A client MUST NOT resend a record.
- A client handshakes lazily, on its first call, and MUST share one handshake among calls issued
  concurrently while no session exists.

## 6. Replay protection

- The server keeps, per session, the set of request counters it has accepted and a `floor`,
  initially 0. A record whose counter is `≤ floor` or already in the set is refused with
  `409 pq_replay`.
- Counters need not arrive in order: concurrent calls of one client may overtake each other.
- When the set grows beyond `seenMax` entries (default 1024), the server removes the lowest
  `floor(seenMax / 2)` counters and sets `floor` to the highest counter removed.
- The server draws response counters from a per-session sequence 1, 2, 3, … and MUST NOT reuse a
  value, including when several instances share the session (§7.2).

## 7. Sessions

### 7.1 Lifetime

- A session is *pending* from the handshake until its first record is accepted. A pending session
  expires `pendingTtl` after creation (default 60 s).
- Accepting a record (§5.2 step 11 or 10) makes the session *authenticated* and sets its expiry to
  `sessionTtl` from now (default 24 h). Each accepted record renews it.
- A record that fails to open deletes a pending session and leaves an authenticated one in place.
- The client keeps session keys in memory only. It MUST discard them on logout, on a `401` other
  than `pq_session`, and when the application asks it to (`reset()`). Every handshake uses a fresh
  KEM key pair, so the keys of one session reveal nothing about another.

### 7.2 Storage

A server that runs as several instances MUST share sessions between them (keys, authenticated
flag, replay window, response counter), or route each client to one instance. Otherwise a call
that reaches another instance is answered `401 pq_session` and the client handshakes again.
Session keys are secrets: a shared store MUST be protected accordingly.

### 7.3 Lockout

- The server counts, per client, the records that failed to open (§5.2 step 8). The client is
  identified by the address of the peer of the outer connection unless the deployment configures
  another key. Behind a reverse proxy the deployment MUST configure the key so that it identifies
  the real client, or every client shares one counter.
- Failures are counted in a window of `lockout.duration` (default 15 minutes) that starts with the
  first failure. While the count is at or above `lockout.maxFailures` (default 10), `/pq/hello`
  and `/pq/call` answer `429 locked` to that client. The lockout MAY be disabled by configuration.
- Only failed record authentication counts. Replays, unknown sessions and malformed requests do not.

## 8. Security boundaries

What the protocol provides, given an unbroken AES-256-GCM, SHA-2/SHA-3 and at least one unbroken
half of the hybrid KEM:

- Confidentiality and integrity of the inner request and response (method, path, query, the
  headers in `h`, bodies, inner status) between client and server, against an attacker who
  observes or modifies the outer traffic, now or later.
- Implicit authentication of both sides by knowledge of the token: without it, an attacker in the
  middle of the handshake cannot derive the record keys.
- Protection against replayed requests (§6) and substituted responses (§5.1).

What it does not provide:

- **Delivery of the client code.** A browser receives the client library over TLS. An attacker who
  can modify that delivery controls the client. Use TLS and Subresource Integrity.
- **Hiding metadata.** The size and timing of records, the session id and the fact that Veilgate
  is in use are visible.
- **Per-user authentication.** The token is one shared secret. User authentication stays where it
  is; credentials such as `Authorization` travel inside the tunnel in `h`.
- **Recovery from a leaked token.** Anyone who holds the token can open a tunnel, and an attacker
  who holds it and sits in the middle of a handshake can impersonate either side. Limit the
  lifetime of the token and rotate it.
- **Rate limiting of valid clients.** The lockout (§7.3) covers failed authentication only.
- **Anything beyond the server.** After the server restores the request, the hop to the
  application is ordinary HTTP and is protected by whatever protects that hop.

## 9. Conformance

An implementation conforms to version 1 if it meets every MUST of this document. Two artifacts in
this repository make that checkable. A server implementation MUST pass both before it is listed
in §12.

### 9.1 Known-answer vectors: `vectors/`

`vectors/vectors.json` is generated by `vectors/gen-vectors.mjs` from the JavaScript reference
code with fixed seeds, and is deterministic. For each suite it contains, hex-encoded:

| member | content |
|---|---|
| `pk`, `ct`, `ss` | a public key, a ciphertext encapsulated to it, and the resulting shared secret |
| `okm` | the 96 bytes of §2 for `ss`, the file's `token`, `pk` and `ct` |
| `requestCounter`, `requestPlain`, `requestRecord` | a request record (§5.1) sealed with `c2s` |
| `responseCounter`, `responsePlain`, `responseRecord` | a response record sealed with `s2c`, bound to `requestCounter` |

An implementation MUST, for both suites:

1. derive `okm` byte for byte from `ss`, `token`, `pk` and `ct`;
2. open `requestRecord` to `requestPlain` and `responseRecord` to `responsePlain`;
3. produce `requestRecord` and `responseRecord` byte for byte when sealing the given plaintexts
   with the given counters;
4. fail to open either record after any single bit of it, or of its AAD, is changed.

The vectors do not contain private keys, so they do not test the KEM in isolation. The KEM is
covered by the live test below, in which the two sides must agree on a shared secret.

### 9.2 Live interoperability: `interop/`

`interop/run.mjs` runs the reference client (`@veilgate-io/client`) against a real server of each
implementation, placed in front of a plain HTTP service that knows nothing about Veilgate. Every
target MUST pass the same checks:

1. `hybrid-768` first: method, path, query string, headers and JSON body are restored exactly;
   JSON, text, empty (`204`), error (`418`) and unrouted (`404`) responses come back intact; the
   session header does not reach the application.
2. The same with `hybrid-1024` first.
3. 25 concurrent calls share one handshake and each receives its own response.
4. A server with minimum level 5 makes a client that prefers `hybrid-768` renegotiate to
   `hybrid-1024`, and a client that accepts only `hybrid-768` fails.
5. Nothing of the token, paths, headers or bodies is readable in the outer traffic.
6. A protected path is refused in plaintext with `403 tunnel_required` and served through the
   tunnel; unprotected paths remain reachable in plaintext.
7. A replayed record is refused with `409 pq_replay`; a modified record and an unknown session
   with `401`.
8. A client with the wrong token is refused with `401`, and repeated failures lead to `429 locked`.

## 10. Deployment

### 10.1 Deployment models

The protocol is the same in all three models; they differ in where the server role runs and how
the restored request reaches the application.

**In-process library or middleware.** The server role runs inside the application process, ahead
of routing. A tunnelled call is restored in place and continues through the application's own
routing, guards and handlers, which see an ordinary request. Protected paths (§10.3) are enforced
by the same component.

**Gateway filter.** The server role runs in an API gateway, ahead of route matching. A tunnelled
call is restored and then routed like any other request to a downstream service, which needs no
knowledge of Veilgate. The hop from gateway to downstream service is outside the tunnel.

**Standalone proxy behind a web server.** The server role runs in a separate process. The web
server (nginx, Apache, Caddy, HAProxy) forwards the base path to the proxy; the proxy restores
each call and sends it to the upstream application as a new HTTP request. In this model:

- The proxy answers only the tunnel endpoints. It does not see plaintext requests to the
  application, so it cannot refuse them. To make a path tunnel-only, the proxy adds an *internal
  header* whose value is a deployment secret to every restored request, and the web server (or the
  application) refuses a request to that path with `403 tunnel_required` (§10.3) unless it carries
  the internal header with exactly that value.
- The proxy MUST discard any value a client supplied under the name of the internal header, in the
  outer request or in `h`, before it sets its own.
- The secret MUST be known only to the proxy and to the component that checks it, and MUST NOT be
  sent to clients. The web server SHOULD remove the internal header from requests that arrive from
  outside and from requests it passes on to the application once it has checked them.
- The name and value of the internal header are configuration shared by the proxy and the web
  server (`veilgate-proxy` uses the name `X-Veilgate-Internal` by default). They are not part of
  the wire protocol.
- The web server MUST pass the client address to the proxy, and the proxy MUST be configured to
  use it as the lockout key (§7.3).
- The hop from proxy to application is outside the tunnel.

### 10.2 The `enabled` switch

Every implementation has a switch, `enabled`, default on, so that one code base serves
environments with and without Veilgate.

- **Client, disabled:** the client performs no handshake and sends every call as an ordinary HTTP
  request (method, path, headers and JSON body as given), returning results in the same shape as
  tunnelled calls. It does not need a token.
- **Server, disabled:** the server exposes no endpoints: requests to `/pq/hello` and `/pq/call`
  are not handled by Veilgate and are answered by whatever else serves those paths, normally
  `404`. It does not enforce protected paths: they are reachable in plaintext. It does not need a
  token.

Consequently, a disabled server in front of an enabled client makes every tunnelled call fail
(the handshake is answered `404`), and a disabled client in front of an enabled server is refused
on protected paths (`403 tunnel_required`) and works in plaintext elsewhere. A deployment MUST
switch both sides together.

### 10.3 Protected paths

- A server MAY be configured with a list of path patterns that are reachable only through the
  tunnel. A plaintext request to a matching path MUST be refused with `403` and the JSON body
  `{ "error": "tunnel_required" }`. Paths that do not match remain reachable in plaintext.
- A client MAY be configured with a list of patterns (`only`): matching paths are sent through the
  tunnel, all others as ordinary requests. Without the list, every call is tunnelled. Client and
  server SHOULD be given the same list.
- Pattern syntax: a pattern matches the path without its query string. `*` matches any run of
  characters within one segment. A trailing `/**` matches the path before it and everything below
  it (`/auth/**` matches `/auth` and `/auth/a/b`). `**` elsewhere matches any run of characters
  including `/`.

### 10.4 Guidance

1. **Enable hybrid key exchange in TLS 1.3 first.** `X25519MLKEM768` at the reverse proxy or CDN
   is the cheapest post-quantum defence and covers every request. Veilgate is for what that leaves
   open: TLS that ends at a CDN or proxy with plaintext behind it, clients and intermediaries whose
   TLS support the operator does not control, and confidentiality bound to the operator's own token.
2. **Protect the endpoints that need long-term confidentiality**, such as token issuance, personal
   and financial data, and leave public read-only endpoints on TLS alone (§10.3).
3. **Reuse the handshake.** The KEM operations and the exchange of 1.2 to 1.7 kB of key material
   happen once per session. Every later call costs one AES-256-GCM record with 24 bytes of
   overhead. Keep the outer connection alive (HTTP keep-alive, HTTP/2, HTTP/3) and share sessions
   between instances (§7.2).
4. **Serve the tunnel endpoints over TLS.** Browsers expose WebCrypto only in secure contexts, and
   the limits of §8 assume TLS underneath.
5. **Cross-origin use.** A server MAY answer the tunnel endpoints with CORS headers for configured
   origins. A preflight (`OPTIONS`) is answered `204` with `Access-Control-Allow-Methods: POST` and
   `Access-Control-Allow-Headers: Content-Type, X-PQ-Session`.

## 11. Error codes

All codes, in one place. "Plain" responses are unencrypted JSON `{ "error": "<code>" }`.
"Sealed" responses are inner responses inside a record, with outer status `200`.

| status | `error` | sent by | form | meaning | client action |
|---|---|---|---|---|---|
| 400 | `bad_request` | `/pq/hello` | plain | malformed body, `v` ≠ 1, `suites` not an array, wrong `pk` length | fail |
| 400 | `bad_request` | `/pq/call` | plain | record shorter than 24 bytes | fail |
| 400 | `bad_request` | `/pq/call` | sealed | inner request invalid: not a JSON object, method not allowed, bad `p` | returned to the caller as inner status 400 |
| 401 | `pq_session` | `/pq/call` | plain | session header missing or malformed; session unknown or expired | new handshake, resend as a new record |
| 401 | `unauthorized` | `/pq/call` | plain | the record did not open: wrong token or modified record | discard the session; fail |
| 403 | `tunnel_required` | protected paths | plain | plaintext request to a tunnel-only path (§10.3) | send it through the tunnel |
| 405 | `method_not_allowed` | both endpoints | plain | method other than `POST` or `OPTIONS` | fail |
| 409 | `pq_replay` | `/pq/call` | plain | counter already accepted or below the replay floor | resend as a new record |
| 413 | `too_large` | both endpoints | plain | `/pq/hello` body over 16 KiB; `/pq/call` body over the configured maximum + 24 bytes | fail |
| 426 | `suite_required` | `/pq/hello` | plain, with `suite` | the server requires the named suite | renegotiate if the client allows the suite, else fail |
| 429 | `locked` | both endpoints | plain | too many failed records from this client (§7.3) | fail; retry after the lockout |

- A server MUST NOT use these codes with another meaning. It MAY answer an internal failure of its
  own with a `5xx` status and an implementation-specific code; clients treat any status not listed
  here as a failure of the call.
- A client MUST decide by the `error` code where one is listed and fall back to the status code.

## 12. Implementations

| role | implementation | package or artifact | deployment model (§10.1) |
|---|---|---|---|
| protocol core | [veilgate-js](https://github.com/veilgate-io/veilgate-js) | npm `@veilgate-io/core` | (shared by client and server) |
| client | veilgate-js | npm `@veilgate-io/client` (browsers, Node) | |
| server | veilgate-js | npm `@veilgate-io/server` (Node `http`, Express, Fastify) | in-process middleware |
| server | veilgate-js | npm `@veilgate-io/nestjs` (NestJS on Express or Fastify) | in-process module |
| protocol core | [veilgate-java](https://github.com/veilgate-io/veilgate-java) | Maven `io.github.veilgate-io:veilgate-core` | (shared by the JVM servers) |
| server | veilgate-java | Maven `io.github.veilgate-io:veilgate-webflux` (Spring Cloud Gateway, Spring WebFlux) | gateway filter, in-process filter |
| server | veilgate-java | Maven `io.github.veilgate-io:veilgate-servlet` (Spring MVC, Jakarta Servlet containers) | in-process filter |
| server | [veilgate-go](https://github.com/veilgate-io/veilgate-go) | Go module `github.com/veilgate-io/veilgate-go` (`net/http` middleware) | in-process middleware |
| server | veilgate-go | `cmd/veilgate-proxy` | standalone proxy behind a web server |

`@veilgate-io/core` together with `@veilgate-io/client` is the reference implementation: the vectors of
§9.1 are generated from it and the live test of §9.2 uses it as the client. Where this document
and the reference implementation disagree, that is a defect in one of them and is to be reported
against this repository.
