# HLSE HTTP API & Web Dashboard

`hlse-server` is a small, dependency-free HTTP/1.1 server (POSIX sockets +
libc + pthreads) that exposes the HLSE detection engine as a JSON API and
serves a local web dashboard. It links the same engine the CLI uses — no
separate detection logic, no third-party runtime.

## Running

```sh
make server                 # builds ./hlse-server
./hlse-server               # http://127.0.0.1:8080  (loopback only)
./hlse-server --host 127.0.0.1 --port 8080 --webroot ./web
```

Open `http://127.0.0.1:8080` for the dashboard, or call the API directly.

| Flag | Default | Meaning |
|------|---------|---------|
| `--host ADDR` | `127.0.0.1` | Bind address. Loopback by default; bind elsewhere only behind your own auth/TLS terminator. |
| `--port N` | `8080` | Listen port. |
| `--webroot DIR` | `./web` | Directory holding `index.html`, `app.js`, `style.css`. |

## Endpoints

All responses are `application/json; charset=utf-8` unless noted. Every
response carries hardening headers (`Content-Security-Policy`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`).

### `GET /api/v1/health`
```json
{ "status": "ok", "engine": "1.0.113", "server": "1.0.0" }
```

### `GET /api/v1/version`
```json
{ "version": "1.0.113" }
```

### `POST /api/v1/scan/url`
Body: `{ "url": "https://..." }`

```sh
curl -s localhost:8080/api/v1/scan/url \
  -d '{"url":"https://paypal.com@evil.xyz/login"}'
```
```json
{
  "kind": "url",
  "score": 100,
  "severity": 4,
  "action": "ISOLATE",
  "reasons": [
    "URL credential trick: @ in authority — displayed host is fake, real host follows @",
    "High-risk TLD: .xyz"
  ]
}
```

`severity` maps to `action`: `0 SAFE`, `1 LOG`, `2 ALERT`, `3 BLOCK`, `4 ISOLATE`.

### `POST /api/v1/scan/text`
Body: `{ "text": "..." }` — scans a message for scam/phishing language.
Same response shape as `/scan/url` with `"kind":"text"`.

### `POST /api/v1/scan/secrets`
Body: `{ "text": "..." }` — scans code/config for leaked credentials.
```json
{
  "kind": "secrets",
  "score": 100,
  "findings": [
    { "type": "AWS Access Key ID", "detail": "AWS Access Key ID found: AKIA2E3M..." }
  ]
}
```

### `POST /api/v1/scan/file`
Body: `{ "filename": "...", "content": "..." }` — combines name-based masquerade
detection (double extensions, RLO tricks) with a leaked-secret scan of the file
content. The client sends the claimed filename and the file text; nothing is
stored server-side.
```json
{
  "kind": "file",
  "filename": "invoice.pdf.exe",
  "score": 85,
  "severity": 4,
  "action": "ISOLATE",
  "reasons": ["F1: DOUBLE EXTENSION — '.pdf.exe' disguised as .pdf"],
  "secrets": [ { "type": "AWS Access Key ID", "detail": "..." } ]
}
```

## Errors

This table records the current implementation's wire behavior. Error bodies
are compact JSON objects with no whitespace; the exact body is shown in the
last column. For `HEAD`, the status and `Content-Length` are the same but the
body itself is suppressed. Every response ends the connection
(`Connection: close`).

| Status | Current condition | Exact error body |
|--------|-------------------|------------------|
| `400 Bad Request` | EOF after one or more request bytes but before the header-block terminator. | `{"error":"incomplete request headers"}` |
| `400 Bad Request` | EOF before the declared body bytes in a request where `Content-Length` is the operative framing, or before the terminal chunk/trailer sequence of a chunked body. | `{"error":"incomplete request body"}` |
| `400 Bad Request` | Malformed request line: not exactly method/target/version, invalid method or target octets, or a malformed HTTP-version token. | `{"error":"malformed request line"}` |
| `400 Bad Request` | Malformed header-field grammar, including a missing colon, whitespace before the colon, obsolete folding/a leading-whitespace line, an invalid field-name character, or a disallowed control octet. Malformed chunked-trailer fields use this same response. | `{"error":"malformed header field"}` |
| `400 Bad Request` | `Host` is absent on HTTP/1.1 or a later HTTP/1.x minor version, or any HTTP/1.x request carries duplicate or syntactically invalid `Host` fields. HTTP/1.0 may omit `Host`. | `{"error":"missing or invalid Host"}` |
| `400 Bad Request` | When `Content-Length` is the operative framing (no supported single `chunked` `Transfer-Encoding` overrides it), the field is empty or non-decimal, or it is duplicated (even with identical values). | `{"error":"invalid Content-Length"}` |
| `400 Bad Request` | Malformed or impossible `Transfer-Encoding` framing: a malformed coding list or transfer-coding parameter, chunked parameters, repeated or non-final `chunked`, no final `chunked`, any `Transfer-Encoding` in HTTP/1.0, malformed chunk-size/chunk-data framing, a chunk-size or trailer line over 1,023 bytes, or cumulative non-empty trailer lines over 8,192 bytes including their CRLF. | `{"error":"invalid Transfer-Encoding"}` |
| `400 Bad Request` | `/api/v1/scan/url` body has no extractable string field named `url` (absent, unterminated, or containing an invalid escape). | `{"error":"missing or invalid 'url' field"}` |
| `400 Bad Request` | `/api/v1/scan/text` or `/api/v1/scan/secrets` body has no extractable string field named `text`. | `{"error":"missing or invalid 'text' field"}` |
| `400 Bad Request` | `/api/v1/scan/file` body has no extractable string field named `filename`. The current message says `missing` even when the field is present but malformed. | `{"error":"missing 'filename' field"}` |
| `400 Bad Request` | `/api/v1/scan/file` body has an extractable `filename` but no extractable string field named `content`. The current message says `missing` even when the field is present but malformed. | `{"error":"missing 'content' field"}` |
| `404 Not Found` | `GET`/`HEAD` target is not one of the two GET API routes or the fixed static routes. | `{"error":"no such resource"}` |
| `404 Not Found` | `POST` target is not one of the four scan endpoints. | `{"error":"no such endpoint"}` |
| `404 Not Found` | A fixed static-route asset is absent (`open` fails with `ENOENT`). | `{"error":"asset not found (is --webroot correct?)"}` |
| `404 Not Found` | An opened fixed static-route asset is not a regular file or is over the 4 MiB cap. | `{"error":"asset unavailable"}` |
| `405 Method Not Allowed` | The method is a valid token of at most 7 octets but is not exactly `GET`, `HEAD`, or `POST` (method matching is case-sensitive). | `{"error":"only GET, HEAD and POST are supported"}` |
| `413 Payload Too Large` | When `Content-Length` is the operative framing (no supported single `chunked` `Transfer-Encoding` overrides it), its valid value is over 65,536 bytes; or the cumulative decoded chunked body exceeds 65,536 bytes. Exactly 65,536 bytes is accepted. | `{"error":"request body exceeds limit"}` |
| `414 URI Too Long` | The request-target token is 1,024 octets or longer, including any query string. The maximum accepted length is 1,023 octets. | `{"error":"request target exceeds limit"}` |
| `429 Too Many Requests` | A new connection arrives after 300 connections from the same source IP have already been counted in the current fixed 60-second rate-limit window. Includes `Retry-After: 60`. | `{"error":"rate limit exceeded, slow down"}` |
| `431 Request Header Fields Too Large` | The request line plus header fields through the terminating CRLFCRLF exceed 8,192 bytes. Exactly 8,192 bytes is accepted; an unterminated stream is rejected as soon as it crosses the cap. | `{"error":"request headers exceed limit"}` |
| `500 Internal Server Error` | A fixed static-route asset path cannot be assembled in the server's bounded buffer because the webroot is too long, opening the assembled path fails for a reason other than `ENOENT` (for example, permission denial), or `fstat` on the opened asset fails. | `{"error":"asset unreadable"}` |
| `500 Internal Server Error` | Memory for a fixed static-route asset's contents cannot be allocated. | `{"error":"oom"}` |
| `500 Internal Server Error` | Reading a fixed static-route asset fails or returns fewer bytes than its measured size. | `{"error":"read"}` |
| `501 Not Implemented` | A syntactically well-formed multi-coding `Transfer-Encoding` sequence ends in `chunked` but also contains an unsupported coding such as `gzip`; syntactically valid parameters on that unsupported coding do not change this classification (only a single `chunked` coding is implemented). | `{"error":"unsupported Transfer-Encoding"}` |
| `501 Not Implemented` | The syntactically valid method token is 8 octets or longer. | `{"error":"method not implemented"}` |
| `503 Service Unavailable` | 64 connections are already active when another connection is accepted. Includes `Retry-After: 1`. | `{"error":"server busy, try again shortly"}` |
| `505 HTTP Version Not Supported` | The HTTP-version token is syntactically valid but names a major version other than 1 (for example `HTTP/2.0`). Malformed version tokens are instead the malformed-request-line `400` above. | `{"error":"unsupported HTTP version"}` |

There is no `408 Request Timeout` response in the current implementation. A
zero-byte EOF is treated as no request, and a socket read failure while
reading the request — including the 10-second receive timeout — closes the
connection without a response. Failure to allocate the fixed per-connection
request buffer is likewise silent.

## Rate limiting

Each source IP is limited to `RATE_LIMIT_MAX` counted connections (default
300; normally one request each) per `RATE_LIMIT_WINDOW_S` seconds (default 60)
— a fixed-window counter in a small mutex-guarded table, checked in the accept
loop before the connection is read, a thread is spawned, or the detection
engine runs. Exceeding it returns `429` with `Retry-After: 60`; the source IP
is logged as `RATE-LIMIT <ip> -> 429`. This is a defense-in-depth limiter for
a single runaway or abusive source, not a precise multi-tenant quota system —
see `hlse_server.c` for the exact eviction behavior when many distinct IPs are
active at once.

## Concurrency

Each accepted connection is handled on its own detached thread, capped at 64
simultaneous connections (`MAX_CONCURRENT` in `hlse_server.c`). A connection
beyond the cap gets an immediate `503` from the accept loop — no thread is
spawned, so a burst can't exhaust memory or file descriptors. This is safe
because every request handler only reads `static const` engine tables
(`hlse_scan()` / `hlse_scan_secrets()` / `hlse_check_filename()` are
documented thread-safe) and all per-request state lives in a stack-allocated
context — there is no shared mutable state in the request path to race on.

## Security notes

- **Loopback by default.** The server binds `127.0.0.1`; it performs no
  authentication and is intended as a local tool. To expose it, place it
  behind a reverse proxy that terminates TLS and handles auth.
- **No path traversal.** Static assets are served through a fixed three-route
  allowlist (`/`, `/app.js`, `/style.css`); the request path is never used to
  build a filesystem path.
- **Bounded input.** Request bodies are capped at 64 KiB.
- **Per-IP rate limiting.** 300 counted connections per 60s per source IP;
  see above.
- **Single detection engine.** Verdicts come from `hlse_scan()` /
  `hlse_scan_secrets()` — identical to the CLI. Nothing is sent off-host.
- The JSON request parser, output escaper, and rate limiter are unit-tested
  (`tests/hlse_server_tests.c`); the running server is smoke-tested end-to-end
  by `tests/server_integration.sh` (`make server-check`). The JSON parser is
  also fuzzed (`tests/hlse_server_fuzz.c`, part of `make fuzz`/`make
  fuzz-asan`) — it is the only parser in HLSE that consumes bytes directly
  from a network peer, so it gets the same fuzzing rigor as the URL/text/
  secrets/supply/file modules.
- **Observability.** Every request is logged to stdout as
  `<iso-8601> METHOD path -> status`.
