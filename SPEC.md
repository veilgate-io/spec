# Veilgate Protocol Specification, version 2

Veilgate is a post-quantum encrypted tunnel at the application layer. A client and a server run a
hybrid ML-KEM key exchange and then carry every API call as one AES-256-GCM record inside ordinary
HTTP(S) requests. It adds a layer inside TLS; it does not replace TLS. Its purpose is to keep
recorded traffic confidential against an attacker who can break classical key exchange later
(harvest now, decrypt later), including on hops where TLS has already been terminated.

This document fixes the bytes on the wire. Two implementations that follow it interoperate
regardless of language or framework. The protocol version is `2`. Version 2 is not compatible with
version 1: it seals the handshake, moves the session id into the call body, carries raw bodies and
uses new key schedule labels, so that a version 1 and a version 2 implementation never derive the
same keys. A version 2 implementation does not speak version 1.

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
  sides. This document writes the endpoints as `/pq/open` and `/pq/call`. The path segments after
  the base path, where the session id travels and the handshake field names are configurable too
  and are transport-cosmetic (§4.6); this document uses the defaults throughout.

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

- `LABEL(suite)` is the UTF-8 encoding of `"veilgate v2 " + suite_id`, for example
  `veilgate v2 hybrid-768`.
- HKDF is RFC 5869 with SHA-256 (extract with `salt`, expand with `info`).
- `pk` and `ct` are the exact bytes exchanged in the handshake, at their fixed lengths (§1).
- The token MUST NOT be transmitted, in any form, by either side. It enters the protocol only
  through `salt` and through the keys of the handshake envelope (§4.1). A client with a different
  token cannot seal a handshake the server opens (§4.4, `unauthorized`).
- Binding `SHA-256(pk ‖ ct)` into `info` ties the keys to the handshake transcript: an attacker who
  replaces `pk` or `ct` in transit causes the two sides to derive different keys.
- `chan` is the secret from which the keys of a channel are derived (§13). Implementations MUST NOT
  use it for anything else.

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
- The plaintext is a *message* (§3.1): a JSON object, optionally followed by a raw body.
- The overhead of a record over its plaintext is 24 bytes.

### 3.1 Messages

The plaintext of a record takes one of three forms, told apart by its first byte:

```
JSON text    '{' …                                                a JSON object, UTF-8
frame        0x01 ‖ headLength(4) ‖ bodyLength(4) ‖ head ‖ body   head: a JSON object; body: raw bytes
compressed   0x00 ‖ length(4) ‖ deflate                           response records only (§5.4)
```

- A **frame** carries a body that is not JSON: a file, an image, a multipart form. `head` is the
  JSON object the message would otherwise be, without its `b` member, and `body` is the body byte
  for byte. A receiver MUST reject a frame whose lengths exceed the plaintext. A frame with
  `bodyLength` 0 is a body of zero bytes, which is not the same as no body.
- **compressed**: `deflate` is `length` bytes of raw DEFLATE (RFC 1951) which inflate to a JSON
  text or a frame. A receiver inflates first, then reads the result as above.
- Bytes after the end of a JSON text, of a frame or of `deflate` are padding and MUST be ignored.

**Padding.** A sender SHOULD pad the plaintext of a record with trailing spaces (0x20) so that
its length is a multiple of a padding block (reference default: 256 bytes). A JSON text stays a
JSON text (RFC 8259 §2 allows whitespace after the value), and a frame and a compressed message
state their own length. With padding, the length of a record shows only which block the
message falls in, not its exact size. Padding is chosen by the sender alone: the two directions
need not use the same block, and a block of 0 disables it. Padding counts towards the maximum
record size (§5.2 step 5).

## 4. Handshake: `POST /pq/open`

### 4.1 The envelope

Both messages of the handshake are sealed with keys derived from the token alone. An observer
sees two byte strings of padded length: no member name, no suite id, no public key. A party
without the token can neither read a handshake nor answer one.

```
okm      = HKDF-SHA256(ikm = SHA-256(token_utf8), salt = "veilgate v2 open", info = "keys", length = 64)
open_c2s = okm[0..32)
open_s2c = okm[32..64)

envelope = nonce(12) ‖ AES-256-GCM(key, nonce, aad, plaintext)       tag: 16 bytes
request    key open_c2s, aad "open"                                   (4 bytes, ASCII)
response   key open_s2c, aad "opened" ‖ nonce of the request          (18 bytes)
```

- `nonce` is 12 random bytes, new for every envelope. The shortest envelope is 28 bytes.
- The request body is the envelope of the JSON object of §4.2; the response body of a `200` and of
  a `426` is the envelope of the JSON object of §4.3 or §4.4, with
  `Content-Type: application/octet-stream`. Every other response of the endpoint is not sealed.
- The response AAD binds an answer to the request it answers. A client MUST open the response
  with the nonce of the request it sent and MUST treat a response that does not open as a failed
  handshake. In particular a `426` that does not open MUST NOT make the client change suites:
  only a holder of the token can ask for another suite.
- The plaintext of an envelope MAY be padded as in §3.1. A server SHOULD pad its answers.
- The envelope keys depend on the token only. They add no forward secrecy and need none: what an
  envelope hides is a public key, a KEM ciphertext and a session id. The secrecy of the session
  rests on the KEM (§1, §2).

### 4.2 Request

```json
{ "v": 2, "suites": ["hybrid-768", "hybrid-1024"], "pk": "<base64>" }
```

- `v` MUST be `2`.
- `suites` lists the suite ids the client accepts, most preferred first.
- `pk` is the public key (§1) of a key pair the client has just generated for `suites[0]`,
  encoded as base64. The client MUST generate a new key pair for every handshake and MUST NOT
  reuse it. Because suites differ in public key length, the client sends a key for its first
  preference only; a server that wants another suite asks for it (§4.3).
- The request body (the envelope) MUST NOT exceed 16 KiB.
- The member names `v`, `suites` and `pk` shown here are the defaults; a deployment MAY rename them
  (§4.6). The names apply only to this request and the response of §4.3.

### 4.3 Response

```json
{ "v": 2, "suite": "hybrid-768", "sid": "<base64url>", "ct": "<base64>" }
```

- `suite` is the suite the server selected. It always equals `suites[0]` of the request.
- `sid` identifies the session. The server MUST generate it from exactly 16 bytes of
  cryptographically secure random data, encoded as base64url (22 characters).
- `ct` is the KEM ciphertext (§1) produced by encapsulating to `pk`, encoded as base64.

The server then derives the keys (§2) with the token whose envelope keys opened the request, and
stores a session in the *pending* state (§7).
The client decodes `ct`, MUST check that its length is the ciphertext length of the suite, runs
decapsulation and derives the same keys. A response that lacks `sid` or `ct`, names an unknown
suite, or fails these checks MUST be treated as a failed handshake.

### 4.4 Processing and suite selection

Let `allowed` be the suites at or above the server's minimum level, lowest level first. The server
MUST process a handshake request in this order (steps 1 and 2 MAY be exchanged):

1. If the client is locked out (§7.3): `429 locked`. If it is over the handshake limit (§7.4):
   `429 rate_limited`.
2. If the body is larger than 16 KiB: `413 too_large`.
3. If the body is shorter than 28 bytes: `400 bad_request`.
4. Open the envelope with the keys of the current token, then of each previous token (§7.5). If
   none opens it: count one failure against the client (§7.3) and answer `401 unauthorized`. This
   is the answer to a wrong token, to a body that is not an envelope and to a version 1 client.
5. If the plaintext is not a JSON object, `v` is not `2`, or `suites` is not an array:
   `400 bad_request`.
6. Let `pick` be the first entry of `suites` that is in `allowed`. Unknown suite ids are ignored.
   - If there is none: `426 suite_required` with `suite` set to `allowed[0]`.
   - If `pick` is not `suites[0]`: `426 suite_required` with `suite` set to `pick`. (The client
     sent a public key for a different suite and must send one for `pick`.)
7. If `pk` does not decode to a public key of exactly the length of `pick`, or encapsulation
   rejects it: `400 bad_request`.
8. Otherwise: `200` with the response of §4.3.

The `200` and the `426` are sealed (§4.1). Because the `426` is authenticated with the token, an
attacker in the path cannot forge one to move a client to a weaker suite.

On a `426` that opens to `{ "error": "suite_required", "suite": S }` the client:

- MUST abandon the handshake if `S` is not in the list of suites it was configured to accept. The
  server cannot change client policy.
- Otherwise moves `S` to the front of its list, generates a key pair for `S` and sends a new
  `/pq/open`. A client MUST bound the number of renegotiations (the reference client gives up
  after four `/pq/open` requests).

### 4.5 Status codes

| status | `error` | meaning | client |
|---|---|---|---|
| 200 | | success (sealed) | open the envelope, decapsulate, derive keys |
| 400 | `bad_request` | malformed request, wrong version, wrong `pk` length | fail |
| 401 | `unauthorized` | the envelope did not open: wrong token | report that the token was rejected |
| 405 | `method_not_allowed` | method other than `POST` or `OPTIONS` | fail |
| 413 | `too_large` | body larger than 16 KiB | fail |
| 426 | `suite_required` | the server requires the suite named in `suite` (sealed) | renegotiate if allowed, else fail |
| 429 | `locked` | client locked out (§7.3) | fail; retry later |
| 429 | `rate_limited` | too many handshakes from this client (§7.4) | fail; retry later |

Error responses other than the `426` are JSON objects `{ "error": "<code>" }` and are not
encrypted; a server MAY be configured to send the status alone (§11). The server SHOULD send
`Cache-Control: no-store` on every response of both endpoints.

### 4.6 Configurable names

The outer surface of the protocol — the endpoint paths, where the session id travels, and the
member names of the handshake JSON — is configurable. A deployment MAY change
any of the following; each has a default, and the defaults are what this document, the known-answer
vectors (§9.1) and the interop tests (§9.2) use.

| setting | default | what it names |
|---|---|---|
| open path segment | `/open` | the handshake endpoint, appended to the base path (`/pq/open`) |
| call path segment | `/call` | the encrypted-call endpoint, appended to the base path (`/pq/call`) |
| channel path segment | `/ws` | the WebSocket endpoint, appended to the base path (`/pq/ws`, §13) |
| session header | none | when set, the request header that carries `sid` on the call endpoint, matched case-insensitively; when not set, `sid` is the first 16 bytes of the call body (§5.1) |
| handshake field names | `v`, `suites`, `suite`, `pk`, `sid`, `ct` | the member names of the `/open` request (§4.2) and response (§4.3) and of the `426` body (§4.4) |

These settings are **transport-cosmetic**. Renaming the path segments and strings changes nothing
about the bytes that carry secrets; it only varies the fixed paths and strings an observer of the
outer traffic would otherwise use to fingerprint Veilgate. What protects the data is the crypto
(§1–§3), the token (§2) and the TLS underneath (§8) — none of which these names touch. An
implementation MUST NOT treat a non-default name as a security measure.

Rules:

- **Client and server MUST share the same settings.** They are not negotiated: a client that sends
  its handshake to `/pq/open` reaches a server that serves `/pq/open`, and a server that renamed
  `pk` to `key` reads `key` only from a client that wrote `key`. A mismatch looks to each side like
  an ordinary failure — the handshake path is unrouted (`404`), a renamed field is absent
  (`400 bad_request`), or the session id is not where the server looks for it (`401 pq_session`).
  Two sides that both use the defaults always interoperate.
- The scope of the field-name map is exactly the three handshake JSON objects above. Since
  version 2 these are sealed (§4.1), so the names are no longer visible to an observer; the
  setting remains for deployments that already use it. It does **not** reach anything else.
- A session header puts a recognisable header on every call. The default, no header, is the
  less visible choice and SHOULD be kept unless an intermediary needs the header.

The following are **fixed** and MUST NOT be renamed or otherwise made configurable:

- the `error` member of every error body (§4.5, §11) and every error code string;
- the record layout (§3) and everything sealed inside a record, including the inner-request members
  `m`, `p`, `b`, `h` and the inner-response members `s`, `b`, `h` (§5), and the channel
  messages (§13);
- the cipher suites, key schedule and record protection (§1–§3).

The wire version value stays `2`: only the *name* of the `v` member may change, never its value.

## 5. Encrypted call: `POST /pq/call`

### 5.1 Request and response

Outer request:

```
body    sid(16) ‖ record          record sealed with c2s, AAD = "req"   (3 bytes, ASCII)
```

`sid(16)` is the session id as its 16 raw bytes (the base64url of §4.3, decoded). A deployment
that configured a session header (§4.6) sends `sid` as text in that header instead, and the body
is the record alone. The AAD, the record and the inner request below are fixed.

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
| `z` | no | `1`: the client can read a compressed response (§5.4) |

A request body that is not JSON — a file, a multipart form, any byte string — is sent as a frame
(§3.1): the object above without `b` is the head, the bytes are the body. Its `Content-Type`
travels in `h`.

Outer response, when the record was accepted:

```
status  200
header  Content-Type: application/octet-stream
body    record, sealed with s2c, AAD = "res" ‖ requestCounter(8)   (11 bytes)
```

Plaintext of the response record (the inner response):

```json
{ "s": 200, "b": { "any": "JSON value" }, "h": { "content-type": "application/json", "x-request-id": "7f3a" } }
```

- `s` is the status code of the inner response.
- `b` is the body of the inner response, carried according to its `Content-Type`:

  | the inner response | carried as |
  |---|---|
  | has no body | `b` omitted |
  | type contains `json`, or no type, and the body is valid UTF-8 | `b`: the JSON value the body parses to; the body as a string if it does not parse |
  | type starts with `text/` or contains `xml`, `javascript` or `x-www-form-urlencoded`, and the body is valid UTF-8 | `b`: the body as a string |
  | anything else, any body that is not valid UTF-8, and text in a charset other than UTF-8 | a frame (§3.1): `b` omitted, the body byte for byte |

  A client MUST accept all three forms for any response.
- `requestCounter` in the response AAD is the counter of the request record being answered. It
  binds each response to its request: a response sealed for one request does not open as the
  answer to another. The client MUST open the response with the counter of the request it sent,
  and MUST treat a response that does not open as a failure of the call, never as data.
- The response record carries its own counter from the server → client sequence of the session.
- `h` (optional) carries the headers of the inner response: an object of lower-case name → string,
  or → array of strings for a header sent more than once. A client that does not know `h` ignores
  it.
- The server MUST NOT copy a header of the inner response to the outer response, except the headers
  named by its *outer header list* and the CORS headers (`Vary`, `Access-Control-*`). The default
  list is `Set-Cookie`, because a browser stores a cookie only from a real response header. A
  deployment that does not use cookies SHOULD set the list to empty, so that no header of the
  application is visible outside the record.
- `Content-Length`, `Transfer-Encoding`, `Content-Encoding`, `Connection`, `Keep-Alive` and
  `Trailer` describe the inner hop and are neither carried in `h` nor copied.

### 5.2 Server processing

The server MUST process a call in this order. The first condition that applies ends processing.
The size check of step 5 MAY be made earlier, while the body is being read.

| # | condition | outer response |
|---|---|---|
| 1 | method is `OPTIONS` | `204` (CORS preflight) |
| 2 | method is not `POST` | `405 method_not_allowed` |
| 3 | the body is shorter than 16 bytes; or, with a session header (§4.6), the header is missing, empty or longer than 64 characters | `401 pq_session` |
| 4 | client locked out (§7.3) | `429 locked` |
| 5 | record longer than the maximum inner body size + 24 bytes (default maximum: 1 MiB) | `413 too_large` |
| 6 | no live session with this `sid` | `401 pq_session` |
| 7 | record shorter than 24 bytes | `400 bad_request` |
| 8 | the record does not open with `c2s` | `401 unauthorized`; see below |
| 9 | the counter was already accepted or is below the replay floor (§6) | `409 pq_replay` |
| 10 | the plaintext is not a JSON object or a well-formed frame (§3.1), `m` is not an allowed method, or `p` is invalid | `200`, sealed inner response `{ "s": 400, "b": { "error": "bad_request" } }` |
| 11 | otherwise | restore the inner request, pass it to the application, seal its response: `200` |

- Step 8: the record failed authentication, which means a modified record or a client that lost
  its keys. The server MUST count one failure against the client (§7.3) and, if the session has
  never accepted a record, MUST delete the session.
- Step 9 comes after step 8 on purpose: only a record that authenticates consumes a counter, so an
  attacker cannot exhaust counters or advance the replay window of someone else's session.
- Steps 3 to 9 answer with an unencrypted JSON object `{ "error": "<code>" }`, or with the status
  alone when the server is configured not to name errors (§11). From step 10 on, the outer status
  is always `200` and everything about the outcome is inside the record.

Restoring the inner request (step 11):

- Method, path and query string are those of `m` and `p`.
- Headers: start from the headers of the outer request, remove the session header if one is
  configured (§4.6), `Content-Length`, `Content-Type`, `Transfer-Encoding` and
  `Accept-Encoding`, then set every header of `h`. A server MAY be configured to start from
  nothing but `Host` instead (*strict headers*): then no cookie and no other header of the outer
  request reaches the application, and the client sends what the application needs in `h`.
  Names are case-insensitive. Members of `h` named
  `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Accept-Encoding` or the session
  header MUST be ignored, as MUST members whose value is `null`, an object or an array; they
  describe the outer hop, not the inner request.
- Body: if the message is a frame, the body is the frame's body, byte for byte, and
  `Content-Type` is `application/octet-stream` unless `h` set one. Otherwise, if `b` is present and
  not `null`, the body is the JSON serialization of `b` and `Content-Type` is `application/json`
  unless `h` set one. Otherwise the request has no body. `Content-Length` is set accordingly.
- The application MUST receive an ordinary request: a multipart upload is parsed by the
  application's own upload handling, as if it had arrived directly. A session header MUST NOT
  reach it.
- The response of the application is buffered completely and sealed as one record, and so is a
  request. A body larger than the configured maximum (§5.2 step 5) and a response that cannot be
  buffered (an event stream) are outside the scope of version 2; a deployment that moves large
  files raises the maximum, at the cost of holding each body in memory once.
- An outcome produced by the server itself after step 9, such as no matching route (`404`) or an
  application error (`5xx`), is still answered inside the tunnel as an inner response.

### 5.3 Client processing

| outer response | client |
|---|---|
| `200` | open the record; return `s`, the body and `h` |
| `401 pq_session`, or `401` without a code | discard the session, perform a new handshake and resend the call as a new record |
| `409` (`pq_replay`) | resend the call as a new record with a new counter |
| `401 unauthorized` | discard the session and report the failure |
| `401` from the handshake | report that the token was rejected |
| `429 locked` | report the lockout; do not retry immediately |
| `429` from the handshake, with any other code or none | report it; do not retry immediately |
| anything else | report the failure |

A server that does not name errors (§11) leaves the client the status alone, which is why the
table gives a meaning to `401` and `409` without a code.

- A client MUST bound automatic retries (the reference client resends a call at most twice).
- A resent call is always sealed again with a new counter. A client MUST NOT resend a record.
- A client handshakes lazily, on its first call, and MUST share one handshake among calls issued
  concurrently while no session exists. It MAY handshake earlier (for example while a page loads)
  so that the first call does not wait for it.

### 5.4 Compression

A record is not compressed by the HTTP layer: ciphertext does not compress. A server MAY instead
compress a response before sealing it.

- A server compresses a response only if the request carried `z: 1` **and** the path of the inner
  request, without its query string, matches a pattern the deployment listed for compression
  (pattern syntax of §10.3). The default list is empty.
- The compressed form is `0x00 ‖ length(4) ‖ deflate` (§3.1). A server SHOULD leave a message
  shorter than 1024 bytes, or one that does not shrink, as it is. Padding is applied after
  compression.
- Requests are never compressed.
- **A deployment MUST NOT list a path whose response contains both a secret and data an attacker
  can choose** (a reflected query parameter next to a session token, for example). The length of
  a compressed record depends on how much of the chosen data repeats the secret, which lets an
  attacker who can trigger requests and observe lengths recover the secret (the attack known as
  BREACH). Lists, catalogues and other responses without secrets are safe to compress.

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
- A server SHOULD end a session a fixed time after its handshake, however busy it is (reference
  default: 24 h). The client then receives `401 pq_session` and handshakes again, which replaces
  the keys.
- The client keeps session keys in memory only. It MUST discard them on logout, on a `401` other
  than `pq_session`, and when the application asks it to (`reset()`). Every handshake uses a fresh
  KEM key pair, so the keys of one session reveal nothing about another.

### 7.2 Storage

A server that runs as several instances MUST share sessions between them (keys, authenticated
flag, replay window, response counter), or route each client to one instance. Otherwise a call
that reaches another instance is answered `401 pq_session` and the client handshakes again.
Session keys are secrets: a shared store MUST be protected accordingly.

### 7.3 Lockout

- The server counts, per client, the handshakes whose envelope did not open (§4.4 step 4) and the
  records that failed to open (§5.2 step 8). The client is
  identified by the address of the peer of the outer connection unless the deployment configures
  another key. Behind a reverse proxy the deployment MUST configure the key so that it identifies
  the real client, or every client shares one counter.
- Failures are counted in a window of `lockout.duration` (default 15 minutes) that starts with the
  first failure. While the count is at or above `lockout.maxFailures` (default 10), `/pq/open`
  and `/pq/call` answer `429 locked` to that client. The lockout MAY be disabled by configuration.
- Only failed authentication counts. Replays, unknown sessions and malformed requests do not.

### 7.4 Handshake limits

A handshake without the token is refused before any KEM operation (§4.4 step 4) and counts against
the lockout. A handshake with the token costs the server a KEM operation and a stored session.

- A server SHOULD limit the handshakes it answers per client (the client key of §7.3). The
  reference default is 120 per minute. A handshake over the limit is answered `429 rate_limited`
  before any key operation. It counts nothing against the lockout.
- A server SHOULD bound the number of pending sessions it stores and drop the oldest pending
  session when the bound is reached (reference default: 10 000).

### 7.5 Token rotation

- A server MAY be configured with previous tokens in addition to the current one (the reference
  implementations accept up to four). It tries to open the envelope of a handshake with the keys
  of the current token, then of each previous token, in order (§4.4 step 4); the token that opens
  it is the client's, and the session keys are derived from that token alone. The client is
  unchanged: it holds one token.
- To rotate: add the old token to the previous tokens and set the new one as current; move the
  clients to the new token; remove the old token.
- A token MUST carry at least 128 bits of entropy: 16 or more bytes from a cryptographically
  secure random source, however they are encoded. A token is not a password. Anyone who records a
  single handshake holds an envelope that opens only with the right token, and can test guesses
  against it offline, at the cost of one hash and one AES-GCM operation per guess and without
  another message to the server. No lockout slows that search; only a token that cannot be
  guessed makes it pointless.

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
- **Hiding metadata.** The padded size and the timing of records, the session id at the front of a
  call, and the fact that an encrypted tunnel is in use are visible. So are the headers the
  client's HTTP stack adds to the outer request (`Cookie`, `User-Agent`, `Referer`, `Origin`); a
  client that must not send cookies on the outer request omits credentials there, and a server
  that must not accept them uses strict headers (§5.2).
- **Hiding traffic from the user of the client.** The person at the client holds the token and
  the keys, in the memory of a program under their control, and can read every call there. The
  protocol makes that harder than reading a network trace; it cannot make it impossible.
- **Per-user authentication.** The token is one shared secret. User authentication stays where it
  is; credentials such as `Authorization` travel inside the tunnel in `h`.
- **Recovery from a leaked token.** Anyone who holds the token can open a tunnel, and an attacker
  who holds it and sits in the middle of a handshake can impersonate either side. Limit the
  lifetime of the token and rotate it.
- **Rate limiting of valid clients.** The lockout (§7.3) covers failed authentication only.
- **Anything beyond the server.** After the server restores the request, the hop to the
  application is ordinary HTTP and is protected by whatever protects that hop.

## 9. Conformance

An implementation conforms to version 2 if it meets every MUST of this document. Two artifacts in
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

The member `open` holds one handshake envelope pair (§4.1) for the file's `token`: `okm` (the 64
bytes `open_c2s ‖ open_s2c`), `requestPlain` and `requestEnvelope`, `responsePlain` and
`responseEnvelope`. An implementation MUST derive `okm` byte for byte, open both envelopes to
their plaintexts (the response with the nonce of the request), and fail to open the response
against another request nonce.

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
   JSON, text, empty (`204`), error (`418`) and unrouted (`404`) responses come back intact; a
   session header does not reach the application; the application's response headers arrive
   inside the record and are not visible on the outer response.
2. The same with `hybrid-1024` first.
3. 25 concurrent calls share one handshake and each receives its own response.
4. A server with minimum level 5 makes a client that prefers `hybrid-768` renegotiate to
   `hybrid-1024`, and a client that accepts only `hybrid-768` fails.
5. Nothing of the token, paths, headers or bodies is readable in the outer traffic, and neither is
   anything of the handshake: no suite id and no member name.
6. A binary download arrives byte for byte; a raw upload and a multipart upload reach the
   application unchanged.
7. A response on a path listed for compression is compressed and reads the same.
8. A protected path is refused in plaintext with a bare `403` and served through the
   tunnel; unprotected paths remain reachable in plaintext.
9. A replayed record is refused with `409 pq_replay`; a modified record and an unknown session
   with `401`.
10. A client with the wrong token is refused at the handshake with `401 unauthorized`, and repeated
    failures lead to `429 locked`.

The runner applies this whole list twice to each target: once with the defaults, and once
with a non-default naming profile (§4.6) — a renamed open path and call path, the session id in a
request header instead of the body, and a full set of renamed handshake fields — configured
identically on the client and the server. The second pass proves that a conforming client and
server agree on the renamed wire.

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
  application) refuses a request to that path with a bare `403` (§10.3) unless it carries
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
- **Server, disabled:** the server exposes no endpoints: requests to `/pq/open` and `/pq/call`
  are not handled by Veilgate and are answered by whatever else serves those paths, normally
  `404`. It does not enforce protected paths: they are reachable in plaintext. It does not need a
  token.

Consequently, a disabled server in front of an enabled client makes every tunnelled call fail
(the handshake is answered `404`), and a disabled client in front of an enabled server is refused
on protected paths (`403`) and works in plaintext elsewhere. A deployment MUST
switch both sides together.

### 10.3 Protected paths

- A server MAY be configured with a list of path patterns that are reachable only through the
  tunnel. A plaintext request to a matching path MUST be refused with `403` and SHOULD be refused
  without a body: the answer then says nothing about why, or about what would be accepted. Paths
  that do not match remain reachable in plaintext.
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
   `Access-Control-Allow-Headers: Content-Type` (plus the session header if one is configured, §4.6).

## 11. Error codes

All codes, in one place. "Plain" responses are unencrypted JSON `{ "error": "<code>" }`.
"Sealed" responses are inner responses inside a record, with outer status `200`; "envelope" is
the handshake envelope of §4.1.

A server MAY be configured not to name errors: every plain response is then the status alone,
with an empty body, and an observer learns no more than the status. The statuses are unchanged,
and a client MUST work from them (§5.3).

| status | `error` | sent by | form | meaning | client action |
|---|---|---|---|---|---|
| 400 | `bad_request` | `/pq/open` | plain | body shorter than an envelope, malformed request, `v` ≠ 2, `suites` not an array, wrong `pk` length | fail |
| 400 | `bad_request` | `/pq/call` | plain | record shorter than 24 bytes | fail |
| 400 | `bad_request` | `/pq/call` | sealed | inner request invalid: not a JSON object, method not allowed, bad `p` | returned to the caller as inner status 400 |
| 401 | `unauthorized` | `/pq/open` | plain | the envelope did not open: wrong token | fail; the token was rejected |
| 401 | `pq_session` | `/pq/call` | plain | session id missing or malformed; session unknown or expired | new handshake, resend as a new record |
| 401 | `unauthorized` | `/pq/call` | plain | the record did not open: modified record or lost keys | discard the session; fail |
| 403 | (none) | protected paths | no body | plaintext request to a tunnel-only path (§10.3) | send it through the tunnel |
| 405 | `method_not_allowed` | both endpoints | plain | method other than `POST` or `OPTIONS` | fail |
| 409 | `pq_replay` | `/pq/call` | plain | counter already accepted or below the replay floor | resend as a new record |
| 413 | `too_large` | both endpoints | plain | `/pq/open` body over 16 KiB; `/pq/call` body over the configured maximum + 24 bytes | fail |
| 426 | `suite_required` | `/pq/open` | envelope, with `suite` | the server requires the named suite | renegotiate if the client allows the suite, else fail |
| 429 | `locked` | both endpoints | plain | too many failed handshakes or records from this client (§7.3) | fail; retry after the lockout |
| 429 | `rate_limited` | `/pq/open` | plain | too many handshakes from this client (§7.4) | fail; retry later |

The close codes of a channel are listed in §13.4.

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

Channels (§13) are implemented by `@veilgate-io/client`, `@veilgate-io/server`,
`veilgate-servlet` and `veilgate-webflux`. `veilgate-go` and `veilgate-proxy` do not serve them yet.

`@veilgate-io/core` together with `@veilgate-io/client` is the reference implementation: the vectors of
§9.1 are generated from it and the live test of §9.2 uses it as the client. Where this document
and the reference implementation disagree, that is a defect in one of them and is to be reported
against this repository.

## 13. Channels: WebSocket through the tunnel

A channel is one WebSocket between client and server that carries one application WebSocket.
Endpoint: `GET /pq/ws` with a WebSocket upgrade (the segment is configurable, §4.6). All outer messages are binary.

### 13.1 Keys

```
okm = HKDF-SHA256(ikm = chan, salt = sn ‖ cn, info = "veilgate v2 ws", length = 64)
wc2s = okm[0..32)     channel record key, client → server
ws2c = okm[32..64)    channel record key, server → client
```

- `chan` is the third key of the session (§2). `sn` and `cn` are 16 random bytes chosen by the
  server and the client for this connection. Both MUST be fresh for every connection.
- Channel records use the record format of §3 with AAD `"wsc"` (client → server) and `"wss"`
  (server → client). In each direction the first record has counter 1 and every record carries
  exactly the previous counter plus 1. A record with any other counter, or one that does not
  open, MUST end the connection.

### 13.2 Opening

1. The server accepts the upgrade and sends `sn` (16 bytes).
2. The client sends `cn(16) ‖ sidLength(1) ‖ sid ‖ record`, where `record` (counter 1) seals the
   JSON object `{ "p": "/chat?room=1", "h": { … }, "pr": ["proto"] }`: path and query of the
   application WebSocket, optional headers (same rules as `h` in §5.1) and optional subprotocols.
3. The server looks up the session. Locked client: close `4429`. Unknown session: close `4401`.
   It derives the keys and opens the record; if it does not open it counts one failure (§7.3) and
   closes with `4403`.
4. The server opens the application WebSocket named by `p` and answers with a record (counter 1)
   sealing `{ "s": 101, "pr": "proto" }`. If the application refuses, it answers `{ "s": <status> }`
   and closes with `4502`. A `p` that is invalid or names the channel endpoint itself: `{ "s": 400 }`
   and close `4400`.

The JSON plaintexts of steps 2 and 4 MAY be padded as in §3.

### 13.3 Messages

Every later record seals one frame:

```
frame = type(1) ‖ padLength(2) ‖ payload ‖ padLength × 0x00
```

| type | payload |
|---|---|
| 1 | a text message, UTF-8 |
| 2 | a binary message |
| 3 | close: `code(2) ‖ reason` (UTF-8). The receiver passes code and reason on and the outer connection is then closed with `1000` |

- One application message is one record. Fragmentation, ping and pong are left to the outer
  WebSocket and are not carried.
- A sender SHOULD pad frames to a multiple of its padding block.

### 13.4 Close codes of the outer connection

| code | meaning | client |
|---|---|---|
| 1000 | closed after a type 3 frame | report the code and reason of that frame |
| 4400 | malformed first message, record or frame | fail |
| 4401 | unknown or expired session | new handshake, connect once more |
| 4403 | the first record did not open | discard the session; fail |
| 4429 | client locked out | fail |
| 4502 | the application refused or dropped the connection | fail |

A channel does not renew or authenticate the session it was opened from, and it stays open when
that session expires. Each connection has its own keys; a recorded connection cannot be replayed
because `sn` is new every time.

### 13.5 The application side

How the server reaches the application WebSocket is not part of the wire protocol. The reference
servers open an ordinary WebSocket to the application, by default to the same server over loopback,
and relay messages in both directions, so the application's WebSocket endpoints need no changes.
A server that enforces protected paths (§10.3) MUST let its own relayed connection through to a
protected WebSocket path and MUST NOT accept a client's claim to be that relay.
