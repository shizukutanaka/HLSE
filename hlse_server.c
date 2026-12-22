/*
 * hlse_server.c — HLSE local HTTP/JSON API + web dashboard server.
 *
 * A small, dependency-free HTTP/1.1 server (POSIX sockets + libc + pthreads)
 * that exposes the HLSE detection engine over a JSON API and serves the
 * bundled web dashboard. Consistent with HLSE's zero-third-party-dependency,
 * minimal-attack-surface design.
 *
 * Build (see Makefile target `hlse-server`):
 *   cc -DHLSE_CORE_AS_LIB -o hlse-server hlse_server.c \
 *      hlse_core.c hlse_text.c hlse_protect.c hlse_secrets.c \
 *      hlse_supply.c hlse_file.c hlse_audit.c hlse_util.c -I. -lm -lpthread
 *
 * Run:
 *   ./hlse-server --host 127.0.0.1 --port 8080 --webroot ./web
 *   open http://127.0.0.1:8080
 *
 * Endpoints (all responses are application/json unless static):
 *   GET  /                     -> web/index.html
 *   GET  /app.js /style.css    -> bundled static assets (exact-route allowlist)
 *   GET  /api/v1/health        -> {"status":"ok","version":"..."}
 *   GET  /api/v1/version       -> {"version":"..."}
 *   POST /api/v1/scan/url      {"url":"..."}              -> verdict
 *   POST /api/v1/scan/text     {"text":"..."}             -> verdict
 *   POST /api/v1/scan/secrets  {"text":"..."}             -> secret findings
 *   POST /api/v1/scan/file     {"filename":"","content":""} -> masquerade + secrets
 *
 * Concurrency model:
 *   One detached pthread per accepted connection, capped at MAX_CONCURRENT
 *   simultaneous connections (excess connections get an immediate 503 from
 *   the accept loop, no thread spawned). This is safe because every request
 *   handler is reentrant: hlse_scan() / hlse_scan_secrets() /
 *   hlse_check_filename() only read `static const` tables (documented
 *   thread-safe in hlse_core.h), and the server never calls the engine's
 *   non-thread-safe mutators (hlse_register_custom_secret_pattern() /
 *   hlse_register_custom_brand()). All per-request state lives in a
 *   stack-allocated ConnCtx — there are no shared mutable globals in the
 *   request path, so there is nothing for two threads to race on.
 *
 * Security posture:
 *   - Binds to 127.0.0.1 by default (loopback only).
 *   - Request header block capped (MAX_HEADER); oversized -> 431.
 *   - EOF before the complete header block is an explicit 400, not a
 *     truncated request dispatched as if it were complete.
 *   - Request-line and field-line grammar validated before routing or body
 *     framing: malformed/obsolete field syntax is an explicit 400, an
 *     unsupported HTTP major version is 505, and an overlong target is 414.
 *   - Host semantics validated before routing: HTTP/1.1-or-later requests
 *     must carry exactly one syntactically valid Host field. HTTP/1.0 keeps
 *     its historical absence exemption, but even there duplicate or malformed
 *     Host fields are explicit 400s rather than ambiguous input.
 *   - Request body capped (MAX_BODY); oversized -> 413.
 *   - Static files served ONLY via a fixed 3-route allowlist -- the request
 *     path is never concatenated into a filesystem path, so directory
 *     traversal is structurally impossible.
 *   - Security headers (CSP, X-Content-Type-Options, Referrer-Policy,
 *     X-Frame-Options) on every response.
 *   - Per-connection recv/send timeout; SIGPIPE ignored; graceful
 *     SIGINT/SIGTERM (new connections stop being accepted; in-flight
 *     threads finish naturally).
 *   - Bounded concurrency (MAX_CONCURRENT) guards against fork-bomb-style
 *     resource exhaustion from a burst of connections.
 *   - Per-IP rate limiting (RATE_LIMIT_MAX requests per RATE_LIMIT_WINDOW_S
 *     seconds) rejects a single source hammering the API with 429, checked
 *     before a thread is spawned or the detection engine is invoked.
 */

#define _POSIX_C_SOURCE 200809L
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <stdint.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>

#include "hlse_core.h"
#include "hlse_secrets.h"
#include "hlse_file.h"
#include "hlse_core_internal.h"

#define HLSE_SERVER_VERSION "1.1.0"

#define MAX_HEADER       8192    /* max request-line + headers */
#define MAX_BODY        65536    /* 64 KiB request body cap */
#define MAX_REQUEST     (MAX_HEADER + MAX_BODY)
#define RECV_TIMEOUT_S      10
#define BACKLOG            128
#define MAX_CONCURRENT      64   /* bounded thread-per-connection cap */

/* A connection can close with bytes outside the one allowed request still
 * unread: early rejections can precede the rest of their request, and even a
 * successful one-request connection can be followed by trailing or pipelined
 * bytes. Before the final close, discard at most one maximum-size request, for
 * at most a short bounded interval: enough for bytes already in flight on the
 * local socket, never an open-ended wait for a client that keeps streaming. */
#define CLOSE_DRAIN_QUIET_MS    50
#define CLOSE_DRAIN_TOTAL_MS   250
#define REJECT_CLOSE_QUEUE     128   /* bounded close-time handoff queue */

/* Overridden at install time (see Makefile `install` target) to bake in the
 * deployed asset path (e.g. $(PREFIX)/share/hlse/web), so an installed
 * hlse-server finds its dashboard regardless of the caller's cwd. The plain
 * `make server` / in-repo build leaves this at the repo-relative default. */
#ifndef HLSE_DEFAULT_WEBROOT
#define HLSE_DEFAULT_WEBROOT "./web"
#endif

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_stop_write_fd = -1;
static const char *g_webroot = HLSE_DEFAULT_WEBROOT;

/* Active-connection counter, adjusted with GCC/Clang atomic builtins so the
 * accept loop and every connection thread can update it without a mutex. */
static volatile int g_active_conns = 0;

static void
on_signal(int sig) {
    int saved_errno = errno;
    ssize_t written;
    (void)sig;
    g_stop = 1;
    if (g_stop_write_fd >= 0) {
        written = write((int)g_stop_write_fd, "x", 1);
        (void)written;
    }
    errno = saved_errno;
}

/* --------------------------- per-IP rate limiting --------------------------
 * Defense-in-depth against a single source hammering the API (accidental
 * runaway script, or abuse if the operator exposes the server beyond
 * loopback behind their own reverse proxy). Fixed-window counter per IP in a
 * small fixed-size table guarded by one mutex — O(RATE_LIMIT_BUCKETS) per
 * request, which is cheap at this connection scale (MAX_CONCURRENT callers
 * at a time) and keeps the logic auditable. Checked in the accept loop
 * before a thread is spawned, so a rate-limited request never touches
 * g_active_conns or the detection engine. */
#define RATE_LIMIT_BUCKETS   256
#define RATE_LIMIT_WINDOW_S   60   /* window length */
#define RATE_LIMIT_MAX       300   /* max requests per IP per window (~5/s) */

typedef struct {
    char   ip[INET_ADDRSTRLEN];
    time_t window_start;
    int    count;
    int    used;
} RateBucket;

static RateBucket      g_rate_buckets[RATE_LIMIT_BUCKETS];
static pthread_mutex_t g_rate_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Returns 1 if a request from `ip` is within its rate limit, 0 if it should
 * be rejected with 429. When the table is full of *other* IPs, evicts the
 * bucket with the oldest window_start (a fixed-size table can't grow, so an
 * LRU-by-window eviction just means a very active long tail of distinct
 * IPs resets each other's counters — acceptable for a defensive limiter,
 * not a precise multi-tenant quota system). */
static int
rate_limit_check(const char *ip) {
    time_t now = time(NULL);
    int i, free_idx = -1, oldest_idx = -1;
    time_t oldest = 0;
    int allowed = 1;

    pthread_mutex_lock(&g_rate_mutex);
    for (i = 0; i < RATE_LIMIT_BUCKETS; i++) {
        RateBucket *b = &g_rate_buckets[i];
        if (b->used && strcmp(b->ip, ip) == 0) {
            if (now - b->window_start >= RATE_LIMIT_WINDOW_S) {
                b->window_start = now;
                b->count = 1;
            } else if (b->count >= RATE_LIMIT_MAX) {
                allowed = 0;
            } else {
                b->count++;
            }
            pthread_mutex_unlock(&g_rate_mutex);
            return allowed;
        }
        if (!b->used && free_idx < 0) free_idx = i;
        if (b->used && (oldest_idx < 0 || b->window_start < oldest)) {
            oldest = b->window_start;
            oldest_idx = i;
        }
    }
    /* New IP: claim a free slot, or evict the bucket with the oldest window. */
    {
        int idx = free_idx >= 0 ? free_idx : oldest_idx;
        RateBucket *b = &g_rate_buckets[idx];
        snprintf(b->ip, sizeof(b->ip), "%s", ip);
        b->window_start = now;
        b->count = 1;
        b->used = 1;
    }
    pthread_mutex_unlock(&g_rate_mutex);
    return 1;
}

/* Per-connection state. Everything a request handler needs to read or write
 * lives here — nothing is a shared global, so concurrent connection threads
 * never touch each other's data. */
typedef struct {
    int  fd;
    int  suppress_body;   /* set for HEAD: emit headers, no body */
    int  status;          /* status of the most recent response (access log) */
    int  close_prepared;  /* write-side shutdown and input drain already done */
    char method[8];
    char path[1024];
} ConnCtx;

/* --------------------------- JSON helpers ---------------------------- */

/* Append `src` to `dst` (size cap `cap`, current length *len), JSON-escaping
 * control chars and quotes. Truncates safely if the buffer is exhausted. */
static void
json_escape_append(char *dst, size_t cap, size_t *len, const char *src) {
    size_t i;
    for (i = 0; src[i]; i++) {
        unsigned char c = (unsigned char)src[i];
        char buf[8];
        const char *rep = NULL;
        int n = 1;
        switch (c) {
            case '"':  rep = "\\\""; n = 2; break;
            case '\\': rep = "\\\\"; n = 2; break;
            case '\n': rep = "\\n";  n = 2; break;
            case '\r': rep = "\\r";  n = 2; break;
            case '\t': rep = "\\t";  n = 2; break;
            default:
                if (c < 0x20) {
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    rep = buf; n = 6;
                } else {
                    buf[0] = (char)c; buf[1] = '\0';
                    rep = buf; n = 1;
                }
        }
        if (*len + (size_t)n + 1 >= cap) return;  /* leave room for NUL */
        memcpy(dst + *len, rep, (size_t)n);
        *len += (size_t)n;
        dst[*len] = '\0';
    }
}

/* Extract a string field named `key` from the top level of a JSON object
 * into `out`. The object member list is walked at depth one only: strings are
 * skipped with their escapes intact, nested objects/arrays by bracket depth,
 * and numbers/literals as scalar values. A matching member's string value is
 * decoded as \" \\ \/ \n \r \t \b \f and \uXXXX (BMP, emitted as UTF-8).
 * Returns 1 on success, 0 if the body is not an object, the field is absent,
 * or the value is absent/invalid. This is deliberately tiny -- the only
 * untrusted parser in the server, so it is also exercised by unit tests. Pure
 * function of its arguments: no shared state, safe to call from any number of
 * threads concurrently. */
static const char *
json_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* Consume one JSON string token, returning its undecoded contents in
 * [start,end). Escapes are not interpreted here; skipping the octet after a
 * backslash is sufficient to keep escaped quotes inside the string. */
static int
json_scan_string_span(const char **pp, const char **start, const char **end) {
    const char *p = *pp;

    if (*p != '"') return 0;
    p++;
    *start = p;
    while (*p) {
        if (*p == '\\') {
            p++;
            if (*p == '\0') return 0;
            p++;
            continue;
        }
        if (*p == '"') {
            *end = p;
            *pp = p + 1;
            return 1;
        }
        p++;
    }
    return 0;
}

/* Skip a member value without allocating or recursing. Object/array values
 * are consumed by delimiter depth while honoring string boundaries; scalar
 * values end at the next member/object delimiter. */
static int
json_skip_value(const char **pp) {
    const char *p = json_skip_ws(*pp);

    if (*p == '"') {
        const char *start, *end;
        if (!json_scan_string_span(&p, &start, &end)) return 0;
        *pp = p;
        return 1;
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (*p) {
            if (*p == '"') {
                const char *start, *end;
                if (!json_scan_string_span(&p, &start, &end)) return 0;
                continue;
            }
            if (*p == '{' || *p == '[') {
                depth++;
            } else if (*p == '}' || *p == ']') {
                depth--;
                if (depth == 0) {
                    p++;
                    *pp = p;
                    return 1;
                }
                if (depth < 0) return 0;
            }
            p++;
        }
        return 0;
    }
    if (*p == '\0') return 0;
    {
        const char *q = p;

        if (strncmp(p, "true", 4) == 0) q = p + 4;
        else if (strncmp(p, "false", 5) == 0) q = p + 5;
        else if (strncmp(p, "null", 4) == 0) q = p + 4;
        else {
            if (*q == '-') q++;
            if (*q == '0') {
                q++;
            } else if (*q >= '1' && *q <= '9') {
                while (*q >= '0' && *q <= '9') q++;
            } else {
                return 0;
            }
            if (*q == '.') {
                q++;
                if (*q < '0' || *q > '9') return 0;
                while (*q >= '0' && *q <= '9') q++;
            }
            if (*q == 'e' || *q == 'E') {
                q++;
                if (*q == '+' || *q == '-') q++;
                if (*q < '0' || *q > '9') return 0;
                while (*q >= '0' && *q <= '9') q++;
            }
        }
        q = json_skip_ws(q);
        if (*q != ',' && *q != '}') return 0;
        *pp = q;
        return 1;
    }
}

/* Decode the string token beginning at `p` using the extractor's established
 * output semantics, including truncation to outsz rather than a size error. */
static int
json_decode_string(const char *p, char *out, size_t outsz) {
    size_t w = 0;

    if (*p != '"') return 0;
    p++;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c == '\\') {
            p++;
            switch (*p) {
                case '"':  if (w + 1 < outsz) out[w++] = '"';  break;
                case '\\': if (w + 1 < outsz) out[w++] = '\\'; break;
                case '/':  if (w + 1 < outsz) out[w++] = '/';  break;
                case 'n':  if (w + 1 < outsz) out[w++] = '\n'; break;
                case 'r':  if (w + 1 < outsz) out[w++] = '\r'; break;
                case 't':  if (w + 1 < outsz) out[w++] = '\t'; break;
                case 'b':  if (w + 1 < outsz) out[w++] = '\b'; break;
                case 'f':  if (w + 1 < outsz) out[w++] = '\f'; break;
                case 'u': {
                    /* \uXXXX -> UTF-8 (BMP only). */
                    unsigned int cp = 0;
                    int k, ok = 1;
                    for (k = 1; k <= 4; k++) {
                        char h = p[k];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                        else { ok = 0; break; }
                    }
                    if (!ok) { return 0; }
                    p += 4;
                    if (cp < 0x80) {
                        if (w + 1 < outsz) out[w++] = (char)cp;
                    } else if (cp < 0x800) {
                        if (w + 2 < outsz) {
                            out[w++] = (char)(0xC0 | (cp >> 6));
                            out[w++] = (char)(0x80 | (cp & 0x3F));
                        }
                    } else {
                        if (w + 3 < outsz) {
                            out[w++] = (char)(0xE0 | (cp >> 12));
                            out[w++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                            out[w++] = (char)(0x80 | (cp & 0x3F));
                        }
                    }
                    break;
                }
                default: return 0;  /* invalid escape */
            }
            if (*p) p++;
        } else {
            if (w + 1 < outsz) out[w++] = (char)c;
            p++;
        }
    }
    if (*p != '"') return 0;  /* unterminated string */
    out[w] = '\0';
    return 1;
}

static int
json_get_string(const char *json, const char *key, char *out, size_t outsz) {
    const char *p;
    size_t keylen;

    if (outsz == 0) return 0;
    out[0] = '\0';
    keylen = strlen(key);
    p = json_skip_ws(json);
    if (*p != '{') return 0;
    p++;

    for (;;) {
        const char *kstart, *kend;
        int match;

        p = json_skip_ws(p);
        if (*p == '}') return 0;  /* field absent */
        if (!json_scan_string_span(&p, &kstart, &kend)) return 0;
        match = ((size_t)(kend - kstart) == keylen
                 && memcmp(kstart, key, keylen) == 0);
        p = json_skip_ws(p);
        if (*p != ':') return 0;
        p++;
        p = json_skip_ws(p);
        if (match) return json_decode_string(p, out, outsz);
        if (!json_skip_value(&p)) return 0;
        p = json_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        }
        return 0;  /* field absent, or malformed object separator */
    }
}

/* --------------------------- HTTP writing ---------------------------- */

static const char *SECURITY_HEADERS =
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'\r\n";

static void
write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return;
        }
        off += (size_t)n;
    }
}

static long long
monotonic_ms(void) {
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long long)ts.tv_sec * 1000LL + (long long)ts.tv_nsec / 1000000LL;
}

/* Discard unread client input before the final close, returning the byte
 * count. The byte ceiling is the largest request this server accepts; the
 * quiet deadline catches up with bytes already in flight, while the total
 * deadline keeps a dribbling or non-stop sender from occupying a connection
 * thread. This is only a close-time hygiene pass: the response has already
 * been written, and the write side is half-closed first so the client sees
 * the response boundary before this wait begins. */
static size_t
drain_unread_input(int fd, size_t max_bytes, int quiet_ms, int total_ms) {
    char discard[4096];
    size_t drained = 0;
    long long start = monotonic_ms();
    long long last_activity = start;

    while (drained < max_bytes) {
        long long now = monotonic_ms();
        long long total_left = (long long)total_ms - (now - start);
        long long quiet_left = (long long)quiet_ms - (now - last_activity);
        long long wait = total_left < quiet_left ? total_left : quiet_left;
        struct pollfd pfd;
        ssize_t n;
        size_t want;
        int prc;

        if (wait <= 0) break;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        prc = poll(&pfd, 1, (int)wait);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) break;
        if (!(pfd.revents & (POLLIN | POLLHUP | POLLERR))) break;

        want = sizeof(discard);
        if (max_bytes - drained < want) want = max_bytes - drained;
        n = read(fd, discard, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;  /* peer half-closed: no later bytes can arrive */
        drained += (size_t)n;
        last_activity = monotonic_ms();
    }
    return drained;
}

/* Prepare a responded connection for an orderly final close, exactly once.
 * The server deliberately handles one request per connection: bytes after
 * that message are never re-read as another request, but merely closing while
 * they remain unread can turn into a reset that makes the already-written
 * response unusable to a client reading through end-of-file. Half-close the
 * write side first so the response boundary is visible, then discard only the
 * bounded remainder. This is close-time hygiene, not a second request-read. */
static void
prepare_connection_close(ConnCtx *cx) {
    if (cx->close_prepared) return;
    cx->close_prepared = 1;
    shutdown(cx->fd, SHUT_WR);
    (void)drain_unread_input(cx->fd, MAX_REQUEST,
                             CLOSE_DRAIN_QUIET_MS, CLOSE_DRAIN_TOTAL_MS);
}

/* Accept-loop rejections cannot drain in the accepting thread: even the
 * short bounded drain would delay every later accept while a client holds
 * its write side open. They are instead handed to one bounded cleanup
 * worker. The queue is fixed-size, so a rejection burst cannot turn close
 * hygiene into unbounded threads or memory; overflow falls back to the
 * previous immediate close after the response and write half-close. */
static int g_reject_close_fds[REJECT_CLOSE_QUEUE];
static size_t g_reject_close_head;
static size_t g_reject_close_len;
static pthread_mutex_t g_reject_close_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_reject_close_cond = PTHREAD_COND_INITIALIZER;
static int g_reject_close_worker_ready;

static void *
reject_close_worker(void *arg) {
    (void)arg;
    for (;;) {
        int fd;

        pthread_mutex_lock(&g_reject_close_mutex);
        while (g_reject_close_len == 0) {
            pthread_cond_wait(&g_reject_close_cond, &g_reject_close_mutex);
        }
        fd = g_reject_close_fds[g_reject_close_head];
        g_reject_close_head = (g_reject_close_head + 1) % REJECT_CLOSE_QUEUE;
        g_reject_close_len--;
        pthread_mutex_unlock(&g_reject_close_mutex);

        (void)drain_unread_input(fd, MAX_REQUEST,
                                 CLOSE_DRAIN_QUIET_MS, CLOSE_DRAIN_TOTAL_MS);
        close(fd);
    }
    return NULL;
}

static void
start_reject_close_worker(void) {
    pthread_t tid;
    pthread_attr_t attr;

    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&tid, &attr, reject_close_worker, NULL) == 0) {
        g_reject_close_worker_ready = 1;
    }
    pthread_attr_destroy(&attr);
}

/* Transfer ownership of `fd` to the cleanup worker. Returns 0 when no
 * bounded handoff slot is available, in which case the caller still owns
 * and must close the descriptor. */
static int
queue_rejected_close(int fd) {
    int queued = 0;

    if (!g_reject_close_worker_ready) return 0;
    pthread_mutex_lock(&g_reject_close_mutex);
    if (g_reject_close_len < REJECT_CLOSE_QUEUE) {
        size_t tail = (g_reject_close_head + g_reject_close_len) % REJECT_CLOSE_QUEUE;
        g_reject_close_fds[tail] = fd;
        g_reject_close_len++;
        queued = 1;
        pthread_cond_signal(&g_reject_close_cond);
    }
    pthread_mutex_unlock(&g_reject_close_mutex);
    return queued;
}

/* Complete an accept-loop rejection whose request bytes were never read.
 * The response and its FIN are produced synchronously, preserving the
 * immediate-rejection property; only the bounded input discard and final
 * close are deferred so the accept loop remains available. */
static void
finish_accept_rejection(int fd) {
    shutdown(fd, SHUT_WR);
    if (!queue_rejected_close(fd)) close(fd);
}

static void
send_response(ConnCtx *cx, int status, const char *status_text,
              const char *content_type, const char *body, size_t body_len) {
    char header[1024];
    int hn = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Server: hlse-server/%s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "%s"
        "\r\n",
        status, status_text, HLSE_SERVER_VERSION, content_type, body_len,
        SECURITY_HEADERS);
    if (hn < 0) return;
    cx->status = status;
    write_all(cx->fd, header, (size_t)hn);
    if (body_len && !cx->suppress_body) write_all(cx->fd, body, body_len);
}

static void
send_json(ConnCtx *cx, int status, const char *status_text, const char *json) {
    send_response(cx, status, status_text, "application/json; charset=utf-8",
                  json, strlen(json));
}

static void
send_error(ConnCtx *cx, int status, const char *status_text, const char *message) {
    char body[512];
    size_t len = 0;
    body[0] = '\0';
    strncpy(body, "{\"error\":\"", sizeof(body) - 1);
    len = strlen(body);
    json_escape_append(body, sizeof(body), &len, message);
    if (len + 2 < sizeof(body)) { strcpy(body + len, "\"}"); }
    send_json(cx, status, status_text, body);
}

/* --------------------------- verdict -> JSON ------------------------- */

static void
respond_scan(ConnCtx *cx, const char *input) {
    ScanResult r = hlse_scan(input);
    char body[8192];
    size_t len = 0;
    int i;
    int severity = hlse_severity_for_score(r.score);
    /* Ask the engine rather than re-deriving the bands here. This was a
     * private switch; had a band boundary ever moved, the CLI would have
     * followed and the server would silently have kept the old answer —
     * two components disagreeing about the same input. */
    const char *action = hlse_action_for_score(r.score);


    body[0] = '\0';
    snprintf(body, sizeof(body),
        "{\"kind\":\"%s\",\"score\":%d,\"severity\":%d,\"action\":\"%s\",\"reasons\":[",
        r.is_url ? "url" : "text", r.score, severity, action);
    len = strlen(body);
    for (i = 0; i < r.n_reasons; i++) {
        if (i > 0 && len + 1 < sizeof(body)) { body[len++] = ','; body[len] = '\0'; }
        if (len + 1 < sizeof(body)) { body[len++] = '"'; body[len] = '\0'; }
        json_escape_append(body, sizeof(body), &len, r.reasons[i]);
        if (len + 1 < sizeof(body)) { body[len++] = '"'; body[len] = '\0'; }
    }
    if (len + 2 < sizeof(body)) { body[len++] = ']'; body[len++] = '}'; body[len] = '\0'; }
    send_json(cx, 200, "OK", body);
}

static void
respond_secrets(ConnCtx *cx, const char *input) {
    SecretVerdict v = hlse_scan_secrets(input);
    char body[16384];
    size_t len = 0;
    int i;

    body[0] = '\0';
    snprintf(body, sizeof(body),
        "{\"kind\":\"secrets\",\"score\":%d,\"findings\":[", v.score);
    len = strlen(body);
    for (i = 0; i < v.n_findings; i++) {
        if (i > 0 && len + 1 < sizeof(body)) { body[len++] = ','; body[len] = '\0'; }
        if (len + 10 < sizeof(body)) {
            len += (size_t)snprintf(body + len, sizeof(body) - len, "{\"type\":\"");
        }
        json_escape_append(body, sizeof(body), &len, v.findings[i].type);
        if (len + 16 < sizeof(body)) {
            len += (size_t)snprintf(body + len, sizeof(body) - len, "\",\"detail\":\"");
        }
        json_escape_append(body, sizeof(body), &len, v.findings[i].description);
        if (len + 3 < sizeof(body)) { body[len++] = '"'; body[len++] = '}'; body[len] = '\0'; }
    }
    if (len + 2 < sizeof(body)) { body[len++] = ']'; body[len++] = '}'; body[len] = '\0'; }
    send_json(cx, 200, "OK", body);
}

/* Scan an uploaded file: name-based masquerade (hlse_check_filename) plus a
 * leaked-secret content scan (hlse_scan_secrets). No temp file / base64 — the
 * client sends the claimed filename and the file text. */
static void
respond_file(ConnCtx *cx, const char *filename, const char *content) {
    FileVerdict fv = hlse_check_filename(filename);
    SecretVerdict sv = hlse_scan_secrets(content);
    int score = fv.score > sv.score ? fv.score : sv.score;
    int severity = hlse_severity_for_score(score);
    const char *action;
    char body[16384];
    size_t len = 0;
    int i;
    char fn_esc[512];
    size_t fnlen = 0;
    fn_esc[0] = '\0';
    json_escape_append(fn_esc, sizeof(fn_esc), &fnlen, filename);

    action = hlse_action_for_score(score);
    len = (size_t)snprintf(body, sizeof(body),
        "{\"kind\":\"file\",\"filename\":\"%s\",\"score\":%d,\"severity\":%d,"
        "\"action\":\"%s\",\"reasons\":[", fn_esc, score, severity, action);
    for (i = 0; i < fv.n_reasons; i++) {
        if (i > 0 && len + 1 < sizeof(body)) { body[len++] = ','; body[len] = '\0'; }
        if (len + 1 < sizeof(body)) { body[len++] = '"'; body[len] = '\0'; }
        json_escape_append(body, sizeof(body), &len, fv.reasons[i]);
        if (len + 1 < sizeof(body)) { body[len++] = '"'; body[len] = '\0'; }
    }
    if (len + 14 < sizeof(body))
        len += (size_t)snprintf(body + len, sizeof(body) - len, "],\"secrets\":[");
    for (i = 0; i < sv.n_findings; i++) {
        if (i > 0 && len + 1 < sizeof(body)) { body[len++] = ','; body[len] = '\0'; }
        if (len + 10 < sizeof(body))
            len += (size_t)snprintf(body + len, sizeof(body) - len, "{\"type\":\"");
        json_escape_append(body, sizeof(body), &len, sv.findings[i].type);
        if (len + 12 < sizeof(body))
            len += (size_t)snprintf(body + len, sizeof(body) - len, "\",\"detail\":\"");
        json_escape_append(body, sizeof(body), &len, sv.findings[i].description);
        if (len + 3 < sizeof(body)) { body[len++] = '"'; body[len++] = '}'; body[len] = '\0'; }
    }
    if (len + 2 < sizeof(body)) { body[len++] = ']'; body[len++] = '}'; body[len] = '\0'; }
    send_json(cx, 200, "OK", body);
}

/* --------------------------- static assets --------------------------- */

/* Serve one of exactly three files from the webroot. The mapping is a fixed
 * allowlist: the request path is compared, never used to build a filesystem
 * path, so traversal is impossible. */
static int
serve_static(ConnCtx *cx, const char *path) {
    const char *fname = NULL;
    const char *ctype = NULL;
    char fullpath[1024];
    int ffd;
    struct stat st;
    char *contents;
    ssize_t rd;
    int path_len;

    if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
        fname = "index.html"; ctype = "text/html; charset=utf-8";
    } else if (strcmp(path, "/app.js") == 0) {
        fname = "app.js"; ctype = "application/javascript; charset=utf-8";
    } else if (strcmp(path, "/style.css") == 0) {
        fname = "style.css"; ctype = "text/css; charset=utf-8";
    } else {
        return 0;  /* not a static route */
    }

    path_len = snprintf(fullpath, sizeof(fullpath), "%s/%s", g_webroot, fname);
    if (path_len < 0 || (size_t)path_len >= sizeof(fullpath)) {
        send_error(cx, 500, "Internal Server Error", "asset unreadable");
        return 1;
    }
    ffd = open(fullpath, O_RDONLY);
    if (ffd < 0) {
        if (errno == ENOENT) {
            send_error(cx, 404, "Not Found", "asset not found (is --webroot correct?)");
        } else {
            send_error(cx, 500, "Internal Server Error", "asset unreadable");
        }
        return 1;
    }
    if (fstat(ffd, &st) != 0) {
        close(ffd);
        send_error(cx, 500, "Internal Server Error", "asset unreadable");
        return 1;
    }
    if (!S_ISREG(st.st_mode) || st.st_size > 4 * 1024 * 1024) {
        close(ffd);
        send_error(cx, 404, "Not Found", "asset unavailable");
        return 1;
    }
    contents = malloc((size_t)st.st_size);
    if (!contents) { close(ffd); send_error(cx, 500, "Internal Server Error", "oom"); return 1; }
    rd = read(ffd, contents, (size_t)st.st_size);
    close(ffd);
    if (rd != st.st_size) { free(contents); send_error(cx, 500, "Internal Server Error", "read"); return 1; }
    send_response(cx, 200, "OK", ctype, contents, (size_t)st.st_size);
    free(contents);
    return 1;
}

/* --------------------------- request handling ------------------------ */

enum {
    REQ_IO_ERROR = -1,
    REQ_TOO_LARGE = -2,
    REQ_BAD_CONTENT_LENGTH = -3,
    REQ_INCOMPLETE_BODY = -4,
    REQ_BAD_TRANSFER_ENCODING = -5,
    REQ_UNSUPPORTED_TRANSFER_ENCODING = -6,
    REQ_HEADER_TOO_LARGE = -7,
    REQ_INCOMPLETE_HEADERS = -8,
    REQ_BAD_REQUEST_LINE = -9,
    REQ_BAD_HEADER_SYNTAX = -10,
    REQ_UNSUPPORTED_HTTP_VERSION = -11,
    REQ_URI_TOO_LONG = -12,
    REQ_METHOD_NOT_IMPLEMENTED = -13,
    REQ_BAD_HOST = -14
};

/* RFC 9110 token characters, restricted to ASCII so the result is independent
 * of the process locale. Transfer-coding names use this alphabet. */
static int
is_token_char(unsigned char c) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9')) return 1;
    return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
           c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' ||
           c == '^' || c == '_' || c == '`' || c == '|' || c == '~';
}

/* Whitespace that RFC 9112 permits a lenient request-line parser to treat as
 * a separator: SP, HTAB, VT, FF, or bare CR. LF is deliberately absent --
 * it is not in that list, and treating it as whitespace makes line boundaries
 * ambiguous for downstream recipients. */
static int
is_request_line_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\r';
}

typedef struct {
    char method[8];
    char path[1024];
    int  http_minor;
} RequestLine;

/* Find the next CRLF in [pos, end). Returns 1 and stores its offset when
 * found. Header completeness has already been established by the caller, but
 * all parsing remains explicitly bounded because the input is attacker-controlled
 * octets, not a trusted C string. */
static int
find_crlf(const char *buf, size_t pos, size_t end, size_t *out) {
    while (pos + 1 < end) {
        if (buf[pos] == '\r' && buf[pos + 1] == '\n') {
            *out = pos;
            return 1;
        }
        pos++;
    }
    return 0;
}

/* Find the end of the header block in the first `len` received octets. This
 * deliberately does not use strstr: an attacker-controlled NUL earlier in the
 * head is malformed input to be classified by the grammar validators, not a
 * C-string terminator that hides the CRLFCRLF boundary behind it. Returns the
 * byte immediately after the terminator. */
static int
find_header_end(const char *buf, size_t len, size_t *out) {
    size_t pos = 0;

    while (pos + 3 < len) {
        if (buf[pos] == '\r' && buf[pos + 1] == '\n' &&
            buf[pos + 2] == '\r' && buf[pos + 3] == '\n') {
            *out = pos + 4;
            return 1;
        }
        pos++;
    }
    return 0;
}

/* Parse and validate the request line, using only the whitespace leniency
 * RFC 9112 explicitly permits. Unlike sscanf, this requires exactly three
 * whitespace-delimited words: method, request-target, and HTTP-version. That
 * prevents a missing version, an extra word, or whitespace embedded in the
 * target from being silently autocorrected into a different request. A valid
 * HTTP/1.x version is accepted; other syntactically valid major versions are
 * distinguished so the caller can answer 505 rather than execute an HTTP/1.x
 * route for a protocol it does not implement. */
static int
parse_request_line(const char *buf, size_t header_end, RequestLine *out) {
    size_t pos = 0;
    size_t line_end = 0;
    size_t end;
    size_t cursor;
    size_t token_start[3] = {0, 0, 0};
    size_t token_len[3] = {0, 0, 0};
    int tokens = 0;
    size_t i;

    /* RFC 9112 robustness exception: ignore empty CRLF lines before the
     * request-line. Only truly empty lines are skipped; whitespace-preceded
     * input is not a request line and is rejected below. */
    while (pos + 1 < header_end && buf[pos] == '\r' && buf[pos + 1] == '\n') pos += 2;
    if (!find_crlf(buf, pos, header_end, &line_end)) return REQ_BAD_REQUEST_LINE;
    end = line_end;
    cursor = pos;

    for (;;) {
        while (cursor < end && is_request_line_ws((unsigned char)buf[cursor])) cursor++;
        if (cursor >= end) break;
        if (tokens >= 3) return REQ_BAD_REQUEST_LINE;
        token_start[tokens] = cursor;
        while (cursor < end && !is_request_line_ws((unsigned char)buf[cursor])) cursor++;
        token_len[tokens] = cursor - token_start[tokens];
        tokens++;
    }
    if (tokens != 3) return REQ_BAD_REQUEST_LINE;

    /* method = token. A syntactically valid method longer than this server's
     * fixed method representation is explicitly unimplemented rather than
     * silently truncated into another token. */
    if (token_len[0] == 0) return REQ_BAD_REQUEST_LINE;
    for (i = 0; i < token_len[0]; i++) {
        if (!is_token_char((unsigned char)buf[token_start[0] + i]))
            return REQ_BAD_REQUEST_LINE;
    }
    if (token_len[0] >= sizeof(out->method)) return REQ_METHOD_NOT_IMPLEMENTED;

    /* No whitespace can occur inside the second token by construction. Control
     * characters other than the RFC-permitted separators are not part of a URI
     * request-target; in particular bare LF must never help delineate tokens. */
    if (token_len[1] == 0) return REQ_BAD_REQUEST_LINE;
    for (i = 0; i < token_len[1]; i++) {
        unsigned char c = (unsigned char)buf[token_start[1] + i];
        if (c < 0x20 || c == 0x7f) return REQ_BAD_REQUEST_LINE;
    }
    if (token_len[1] >= sizeof(out->path)) return REQ_URI_TOO_LONG;

    /* HTTP-version = HTTP-name "/" DIGIT "." DIGIT, case-sensitive. Same-major
     * HTTP/1.x versions share this wire syntax; a different major version is
     * a valid version token for a protocol this server does not implement. */
    if (token_len[2] != 8 ||
        memcmp(buf + token_start[2], "HTTP/", 5) != 0 ||
        buf[token_start[2] + 5] < '0' || buf[token_start[2] + 5] > '9' ||
        buf[token_start[2] + 6] != '.' ||
        buf[token_start[2] + 7] < '0' || buf[token_start[2] + 7] > '9')
        return REQ_BAD_REQUEST_LINE;
    if (buf[token_start[2] + 5] != '1') return REQ_UNSUPPORTED_HTTP_VERSION;

    memcpy(out->method, buf + token_start[0], token_len[0]);
    out->method[token_len[0]] = '\0';
    memcpy(out->path, buf + token_start[1], token_len[1]);
    out->path[token_len[1]] = '\0';
    out->http_minor = buf[token_start[2] + 7] - '0';
    return (int)(line_end + 2);
}

/* Validate the generic field-line grammar before any field value is interpreted
 * for framing. Each line must be token ':' value; whitespace before the colon,
 * obsolete line folding, missing colons, invalid field-name characters, and
 * control octets in the value are rejected instead of being ignored or read as
 * a different header. Rejecting all leading-whitespace lines is one of the two
 * behaviors RFC 9112 permits for both obs-fold and whitespace before the first
 * header field. The single-line helper is shared with chunked trailer parsing:
 * trailer values are discarded, but their field-line grammar still determines
 * whether the request itself is syntactically valid. */
static int
validate_one_field_line(const char *line, size_t len) {
    size_t i;
    size_t value_pos;

    if (len == 0 || line[0] == ' ' || line[0] == '\t') return REQ_BAD_HEADER_SYNTAX;

    i = 0;
    while (i < len && is_token_char((unsigned char)line[i])) i++;
    if (i == 0 || i >= len || line[i] != ':') return REQ_BAD_HEADER_SYNTAX;

    for (value_pos = i + 1; value_pos < len; value_pos++) {
        unsigned char c = (unsigned char)line[value_pos];
        if (c == '\t' || c == ' ' || (c >= 0x21 && c <= 0x7e) || c >= 0x80)
            continue;
        return REQ_BAD_HEADER_SYNTAX;
    }
    return 0;
}

static int
validate_field_lines(const char *buf, size_t header_end, size_t pos) {
    while (pos < header_end) {
        size_t eol;
        size_t line_len;
        int line_status;

        if (!find_crlf(buf, pos, header_end, &eol)) return REQ_BAD_HEADER_SYNTAX;
        line_len = eol - pos;
        if (line_len == 0) {
            if (eol + 2 == header_end) return 0;
            return REQ_BAD_HEADER_SYNTAX;
        }
        line_status = validate_one_field_line(buf + pos, line_len);
        if (line_status != 0) return line_status;
        pos = eol + 2;
    }
    return REQ_BAD_HEADER_SYNTAX;
}

static int
is_uri_hexdig(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int
is_uri_unreserved(unsigned char c) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9')) return 1;
    return c == '-' || c == '.' || c == '_' || c == '~';
}

static int
is_uri_sub_delim(unsigned char c) {
    return c == '!' || c == '$' || c == '&' || c == '\'' || c == '(' ||
           c == ')' || c == '*' || c == '+' || c == ',' || c == ';' ||
           c == '=';
}

/* RFC 3986 reg-name, including pct-encoding validation. The empty reg-name is
 * valid: RFC 9112 uses an empty Host value when the target URI has no authority
 * component, and RFC 9112's reconstruction rules allow a single-purpose server
 * to supply its configured default authority. */
static int
validate_uri_reg_name(const char *value, size_t len) {
    size_t i;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)value[i];
        if (is_uri_unreserved(c) || is_uri_sub_delim(c)) continue;
        if (c == '%' && i + 2 < len &&
            is_uri_hexdig((unsigned char)value[i + 1]) &&
            is_uri_hexdig((unsigned char)value[i + 2])) {
            i += 2;
            continue;
        }
        return 0;
    }
    return 1;
}

/* Validate the inside of an RFC 3986 IP-literal. inet_pton implements the
 * IPv6address grammar without performing a network lookup; IPvFuture has a
 * deliberately open-ended versioned form and is validated directly. Zone IDs
 * remain invalid because RFC 3986 excludes them from URI literals. */
static int
validate_ip_literal(const char *value, size_t len) {
    if (len > 0 && (value[0] == 'v' || value[0] == 'V')) {
        size_t pos = 1;

        while (pos < len && is_uri_hexdig((unsigned char)value[pos])) pos++;
        if (pos == 1 || pos >= len || value[pos] != '.') return 0;
        pos++;
        if (pos == len) return 0;
        for (; pos < len; pos++) {
            unsigned char c = (unsigned char)value[pos];
            if (!is_uri_unreserved(c) && !is_uri_sub_delim(c) && c != ':') return 0;
        }
        return 1;
    }

    {
        char literal[64];
        struct in6_addr addr;

        if (len == 0 || len >= sizeof(literal)) return 0;
        memcpy(literal, value, len);
        literal[len] = '\0';
        return inet_pton(AF_INET6, literal, &addr) == 1;
    }
}

/* Validate Host's RFC 9110 grammar, Host = uri-host [ ":" port ], where
 * uri-host is the RFC 3986 host rule and port is *DIGIT. Outer OWS has already
 * been removed by the caller. This is deliberately grammar validation rather
 * than virtual-host routing: the value is not compared with the bind address,
 * and numeric ports are not interpreted, so RFC-valid forms such as an empty
 * port stay valid. */
static int
validate_host_value(const char *value, size_t len) {
    size_t i;
    size_t colon = len;
    size_t colon_count = 0;
    size_t host_len;

    if (len == 0) return 1;

    if (value[0] == '[') {
        size_t close = 1;

        while (close < len && value[close] != ']') close++;
        if (close == len) return 0;
        if (!validate_ip_literal(value + 1, close - 1)) return 0;
        if (close + 1 == len) return 1;
        if (value[close + 1] != ':') return 0;
        for (i = close + 2; i < len; i++) {
            if (value[i] < '0' || value[i] > '9') return 0;
        }
        return 1;
    }

    for (i = 0; i < len; i++) {
        if (value[i] == ':') {
            if (colon_count == 0) colon = i;
            colon_count++;
        }
    }
    if (colon_count > 1) return 0;
    host_len = colon_count == 1 ? colon : len;
    if (!validate_uri_reg_name(value, host_len)) return 0;
    if (colon_count == 1) {
        for (i = colon + 1; i < len; i++) {
            if (value[i] < '0' || value[i] > '9') return 0;
        }
    }
    return 1;
}

/* Enforce the Host multiplicity and value requirements RFC 9112 makes explicit:
 * an HTTP/1.1 request must not lack Host, and no request may carry more than
 * one Host field line or a syntactically invalid Host value. HTTP/1.0 keeps its
 * historical absence exemption. Because this server already treats same-major
 * HTTP/1.x minor versions as compatible with this wire syntax, the presence
 * requirement applies to minor versions 1 and above rather than being tied to
 * the literal 1.1 token. */
static int
scan_host(const char *buf, size_t header_end, const RequestLine *request_line) {
    size_t pos = 0;
    size_t headers_end;
    int seen = 0;

    if (header_end < 4) return REQ_BAD_HOST;
    headers_end = header_end - 4;

    while (pos < headers_end) {
        size_t eol = pos;
        size_t line_len;
        while (eol + 1 < header_end && !(buf[eol] == '\r' && buf[eol + 1] == '\n')) eol++;
        if (eol + 1 >= header_end) break;
        line_len = eol - pos;

        if (line_len > 4 && strncasecmp(buf + pos, "Host", 4) == 0 &&
            buf[pos + 4] == ':') {
            const char *value = buf + pos + 5;
            size_t len = line_len - 5;
            size_t first = 0;
            size_t end = len;

            if (seen) return REQ_BAD_HOST;
            seen = 1;
            while (first < end && (value[first] == ' ' || value[first] == '\t')) first++;
            while (end > first && (value[end - 1] == ' ' || value[end - 1] == '\t')) end--;
            if (!validate_host_value(value + first, end - first)) return REQ_BAD_HOST;
        }
        pos = eol + 2;
    }

    if (!seen && request_line->http_minor >= 1) return REQ_BAD_HOST;
    return 0;
}

/* Validate the request head before framing fields are interpreted. Returns 0
 * on success and fills `request_line`, or a negative REQ_* classification. */
static int
validate_request_head(const char *buf, size_t header_end, RequestLine *request_line) {
    int fields_pos = parse_request_line(buf, header_end, request_line);
    int line_status;

    if (fields_pos < 0) return fields_pos;
    line_status = validate_field_lines(buf, header_end, (size_t)fields_pos);
    if (line_status != 0) return line_status;
    return scan_host(buf, header_end, request_line);
}

/* A comma inside a quoted parameter value is part of that value, not a list
 * delimiter. This scanner only balances quotes for boundary recognition; the
 * entry parser below remains responsible for accepting or rejecting the exact
 * quoted-string grammar. */
static size_t
find_transfer_list_comma(const char *value, size_t cursor, size_t end) {
    size_t pos;
    int in_quote = 0;
    int escaped = 0;

    for (pos = cursor; pos < end; pos++) {
        unsigned char c = (unsigned char)value[pos];
        if (escaped) {
            escaped = 0;
            continue;
        }
        if (in_quote && c == '\\') {
            escaped = 1;
            continue;
        }
        if (c == '"') in_quote = !in_quote;
        else if (!in_quote && c == ',') break;
    }
    return pos;
}

static int
is_qdtext(unsigned char c) {
    return c == '\t' || c == ' ' || c == 0x21 ||
           (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e) || c >= 0x80;
}

static int
is_quoted_pair_char(unsigned char c) {
    return c == '\t' || c == ' ' || (c >= 0x21 && c <= 0x7e) || c >= 0x80;
}

/* Parse one token / quoted-string value, advancing *pos past it. The value's
 * metadata is deliberately not interpreted; this parser only establishes
 * where the RFC grammar says the value ends and which octets may occur there.
 * Quoted-string is the difference between HTAB being valid inside quotes and
 * being malformed inside an unquoted token. Returns 1 on success. */
static int
parse_token_or_quoted_string(const char *text, size_t len, size_t *posp) {
    size_t pos = *posp;

    if (pos < len && text[pos] == '"') {
        int closed = 0;

        pos++;
        while (pos < len) {
            unsigned char c = (unsigned char)text[pos];
            if (c == '"') {
                pos++;
                closed = 1;
                break;
            }
            if (c == '\\') {
                pos++;
                if (pos >= len || !is_quoted_pair_char((unsigned char)text[pos]))
                    return 0;
                pos++;
                continue;
            }
            if (!is_qdtext(c)) return 0;
            pos++;
        }
        if (!closed) return 0;
    } else {
        size_t start = pos;

        while (pos < len && is_token_char((unsigned char)text[pos])) pos++;
        if (pos == start) return 0;
    }
    *posp = pos;
    return 1;
}

/* Parse one comma-separated transfer-coding entry. The entry has already had
 * outer optional whitespace trimmed. Parameters are not interpreted: they make
 * the chunked coding invalid, and any non-chunked coding is unsupported either
 * way. Their RFC 9110 grammar still decides whether the wire image is a
 * syntactically well-formed unsupported coding or a malformed coding list.
 * Returns 0 for a structurally recognizable coding and -1 for malformed list
 * syntax. */
static int
parse_transfer_coding_entry(const char *entry, size_t len,
                            int *is_chunked, int *has_params) {
    size_t pos = 0;

    *is_chunked = 0;
    *has_params = 0;
    while (pos < len && is_token_char((unsigned char)entry[pos])) pos++;
    if (pos == 0) return -1;
    if (pos == 7 && strncasecmp(entry, "chunked", 7) == 0) *is_chunked = 1;
    if (pos == len) return 0;

    for (;;) {
        while (pos < len && (entry[pos] == ' ' || entry[pos] == '\t')) pos++;
        if (pos == len || entry[pos] != ';') return -1;
        *has_params = 1;
        pos++;
        while (pos < len && (entry[pos] == ' ' || entry[pos] == '\t')) pos++;
        if (pos == len || !is_token_char((unsigned char)entry[pos])) return -1;
        while (pos < len && is_token_char((unsigned char)entry[pos])) pos++;
        while (pos < len && (entry[pos] == ' ' || entry[pos] == '\t')) pos++;
        if (pos == len || entry[pos] != '=') return -1;
        pos++;
        while (pos < len && (entry[pos] == ' ' || entry[pos] == '\t')) pos++;
        if (!parse_token_or_quoted_string(entry, len, &pos)) return -1;
        while (pos < len && (entry[pos] == ' ' || entry[pos] == '\t')) pos++;
        if (pos == len) return 0;
    }
}

/* Find Transfer-Encoding field lines in a complete header block and combine
 * them as the ordered list HTTP defines for a comma-valued field. Only a
 * single chunked coding is implemented. Returns 1 for that supported form, 0
 * when no Transfer-Encoding is present, REQ_BAD_TRANSFER_ENCODING for malformed
 * or impossible chunked framing, and REQ_UNSUPPORTED_TRANSFER_ENCODING for a
 * syntactically present coding this server does not implement. */
static int
scan_transfer_encoding(const char *buf, size_t header_end) {
    size_t pos = 0;
    size_t headers_end;
    int seen = 0;
    int entries = 0;
    int chunked_entries = 0;
    int other_entries = 0;
    int final_entry_chunked = 0;

    if (header_end < 4) return REQ_BAD_TRANSFER_ENCODING;
    headers_end = header_end - 4;

    while (pos < headers_end) {
        size_t eol = pos;
        size_t line_len;
        while (eol + 1 < header_end && !(buf[eol] == '\r' && buf[eol + 1] == '\n')) eol++;
        if (eol + 1 >= header_end) break;
        line_len = eol - pos;

        if (line_len > 17 && strncasecmp(buf + pos, "Transfer-Encoding", 17) == 0 &&
            buf[pos + 17] == ':') {
            const char *value = buf + pos + 18;
            size_t len = line_len - 18;
            size_t first = 0;
            size_t end = len;
            size_t cursor;

            seen = 1;
            while (first < end && (value[first] == ' ' || value[first] == '\t')) first++;
            while (end > first && (value[end - 1] == ' ' || value[end - 1] == '\t')) end--;
            if (first == end) return REQ_BAD_TRANSFER_ENCODING;

            cursor = first;
            while (cursor < end) {
                size_t comma = cursor;
                size_t seg_first;
                size_t seg_end;
                int is_chunked = 0;
                int has_params = 0;

                comma = find_transfer_list_comma(value, cursor, end);
                seg_first = cursor;
                seg_end = comma;
                while (seg_first < seg_end && (value[seg_first] == ' ' || value[seg_first] == '\t')) seg_first++;
                while (seg_end > seg_first && (value[seg_end - 1] == ' ' || value[seg_end - 1] == '\t')) seg_end--;
                if (seg_first == seg_end) return REQ_BAD_TRANSFER_ENCODING;
                if (parse_transfer_coding_entry(value + seg_first, seg_end - seg_first,
                                                &is_chunked, &has_params) != 0)
                    return REQ_BAD_TRANSFER_ENCODING;
                entries++;
                final_entry_chunked = is_chunked;
                if (is_chunked) {
                    if (has_params) return REQ_BAD_TRANSFER_ENCODING;
                    chunked_entries++;
                } else {
                    other_entries++;
                }
                if (comma == end) break;
                cursor = comma + 1;
                if (cursor == end) return REQ_BAD_TRANSFER_ENCODING;
            }
        }
        pos = eol + 2;
    }

    if (!seen) return 0;
    if (chunked_entries > 1) return REQ_BAD_TRANSFER_ENCODING;
    if (chunked_entries == 1 && !final_entry_chunked) return REQ_BAD_TRANSFER_ENCODING;
    /* In a request, a transfer coding sequence that does not end in chunked
     * has no reliable message length at all, so RFC 9112 requires 400 rather
     * than interpreting it as close-delimited. Unsupported inner codings are
     * a 501 only when the outer chunked framing itself is well-defined. */
    if (chunked_entries == 0) return REQ_BAD_TRANSFER_ENCODING;
    if (entries == 1 && chunked_entries == 1) return 1;
    if (entries > 1 && other_entries > 0) return REQ_UNSUPPORTED_TRANSFER_ENCODING;
    return REQ_BAD_TRANSFER_ENCODING;
}

/* Incremental input for the chunked decoder. Bytes that were coalesced with
 * the header read are consumed first; after that, network reads use a small
 * bounded staging buffer. The decoder never needs to retain encoded bytes it
 * has already consumed. */
#define CHUNK_IO_BUFSZ   1024
#define CHUNK_LINE_MAX   1024

typedef struct {
    int fd;
    char *wire;
    size_t wire_pos;
    size_t wire_end;
    unsigned char read_buf[CHUNK_IO_BUFSZ];
    size_t read_pos;
    size_t read_end;
    int eof;
} ChunkInput;

/* Return the next encoded byte: 1 on success, 0 at EOF, -1 on I/O error. */
static int
chunk_input_get(ChunkInput *in, unsigned char *out) {
    if (in->wire_pos < in->wire_end) {
        *out = (unsigned char)in->wire[in->wire_pos++];
        return 1;
    }
    if (in->read_pos < in->read_end) {
        *out = in->read_buf[in->read_pos++];
        return 1;
    }
    if (in->eof) return 0;

    for (;;) {
        ssize_t n = read(in->fd, in->read_buf, sizeof(in->read_buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            in->eof = 1;
            return 0;
        }
        in->read_pos = 0;
        in->read_end = (size_t)n;
        break;
    }
    *out = in->read_buf[in->read_pos++];
    return 1;
}

enum {
    CHUNK_LINE_IO = -2,
    CHUNK_LINE_BAD = -1,
    CHUNK_LINE_EOF = 0,
    CHUNK_LINE_OK = 1
};

/* Read one CRLF-terminated line from the chunked stream. Bare LF is not a
 * line ending. The fixed cap is an implementation limit on chunk extensions
 * and trailer lines; exceeding it is a client-framing error rather than a
 * reason to allocate memory. */
static int
read_chunk_line(ChunkInput *in, char *line, size_t cap, size_t *out_len) {
    size_t used = 0;

    for (;;) {
        unsigned char c;
        int rc = chunk_input_get(in, &c);
        if (rc < 0) return CHUNK_LINE_IO;
        if (rc == 0) return CHUNK_LINE_EOF;
        if (c == '\n') return CHUNK_LINE_BAD;
        if (c == '\r') {
            rc = chunk_input_get(in, &c);
            if (rc < 0) return CHUNK_LINE_IO;
            if (rc == 0) return CHUNK_LINE_EOF;
            if (c != '\n') return CHUNK_LINE_BAD;
            line[used] = '\0';
            *out_len = used;
            return CHUNK_LINE_OK;
        }
        if (used + 1 >= cap) return CHUNK_LINE_BAD;
        line[used++] = (char)c;
    }
}

static int
hex_digit_value(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

/* Validate chunk-ext's RFC 9112 grammar while still ignoring the extensions
 * themselves, as HTTP requires for unrecognized per-chunk metadata:
 * *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] ).
 * Without this structural pass a control octet after the first semicolon is
 * neither part of the ignored metadata nor rejected; it simply disappears
 * into a byte range nobody validated. */
static int
validate_chunk_ext(const char *line, size_t len, size_t pos) {
    while (pos < len) {
        size_t name_start;

        while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) pos++;
        if (pos >= len || line[pos] != ';') return 0;
        pos++;
        while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) pos++;

        name_start = pos;
        while (pos < len && is_token_char((unsigned char)line[pos])) pos++;
        if (pos == name_start) return 0;

        /* BWS after a bare extension name belongs to the next repetition only
         * when a semicolon actually follows it. Look past it for '=' without
         * consuming it otherwise, so trailing whitespace at end-of-line cannot
         * become part of no grammar production at all. */
        {
            size_t after_ws = pos;
            while (after_ws < len && (line[after_ws] == ' ' || line[after_ws] == '\t')) after_ws++;
            if (after_ws < len && line[after_ws] == '=') {
                pos = after_ws + 1;
                while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) pos++;
                if (!parse_token_or_quoted_string(line, len, &pos)) return 0;
            }
        }
    }
    return 1;
}

/* Parse a chunk-size line. Chunk extensions are ignored as HTTP requires, but
 * their grammar still has to be parsed in order to ignore the extension bytes
 * rather than arbitrary undiagnosed octets. The size itself must be hexadecimal
 * and representable within the server's body cap. Returns 0 on success, 1 when
 * the size is over MAX_BODY, and -1 for malformed syntax. */
static int
parse_chunk_size_line(const char *line, size_t len, size_t *out) {
    size_t pos = 0;
    size_t n = 0;
    int digits = 0;
    int too_large = 0;
    int saw_bws = 0;

    while (pos < len) {
        int digit = hex_digit_value((unsigned char)line[pos]);
        if (digit < 0) break;
        digits = 1;
        if (!too_large) {
            if (n > ((size_t)MAX_BODY - (size_t)digit) / 16) {
                too_large = 1;
            } else {
                n = n * 16 + (size_t)digit;
            }
        }
        pos++;
    }
    if (!digits) return -1;

    while (pos < len && (line[pos] == ' ' || line[pos] == '\t')) {
        saw_bws = 1;
        pos++;
    }
    if (pos == len) {
        if (saw_bws) return -1;
        if (too_large) return 1;
        *out = n;
        return 0;
    }
    if (line[pos] != ';') return -1;
    /* An already over-cap size determines the rejection before extension
     * metadata is examined. Preserving that precedence keeps doubly invalid
     * input on the existing 413 path; no extension byte is accepted either way. */
    if (too_large) return 1;
    if (!validate_chunk_ext(line, len, pos)) return -1;
    *out = n;
    return 0;
}

/* Decode a chunked request body in place at buf + header_end. The encoded
 * stream is always ahead of the decoded output because every chunk carries at
 * least its size and CRLF framing, so this compaction cannot overwrite bytes
 * that have not been consumed. Trailers are consumed and discarded: this
 * server handles exactly one request per connection and does not expose them
 * to the API. Returns the logical request length (header bytes plus decoded
 * body bytes) or a REQ_* negative status. */
static int
decode_chunked_body(int fd, char *buf, size_t cap,
                    size_t header_end, size_t wire_end) {
    ChunkInput in;
    size_t outpos = header_end;
    size_t decoded = 0;

    in.fd = fd;
    in.wire = buf;
    in.wire_pos = header_end;
    in.wire_end = wire_end;
    in.read_pos = 0;
    in.read_end = 0;
    in.eof = 0;

    for (;;) {
        char line[CHUNK_LINE_MAX];
        size_t line_len = 0;
        size_t chunk_size = 0;
        size_t i;
        int rc;
        int size_rc;

        rc = read_chunk_line(&in, line, sizeof(line), &line_len);
        if (rc == CHUNK_LINE_IO) return REQ_IO_ERROR;
        if (rc == CHUNK_LINE_EOF) return REQ_INCOMPLETE_BODY;
        if (rc != CHUNK_LINE_OK) return REQ_BAD_TRANSFER_ENCODING;

        size_rc = parse_chunk_size_line(line, line_len, &chunk_size);
        if (size_rc < 0) return REQ_BAD_TRANSFER_ENCODING;
        if (size_rc > 0) return REQ_TOO_LARGE;

        if (chunk_size == 0) {
            size_t trailer_total = 0;
            for (;;) {
                rc = read_chunk_line(&in, line, sizeof(line), &line_len);
                if (rc == CHUNK_LINE_IO) return REQ_IO_ERROR;
                if (rc == CHUNK_LINE_EOF) return REQ_INCOMPLETE_BODY;
                if (rc != CHUNK_LINE_OK) return REQ_BAD_TRANSFER_ENCODING;
                if (line_len == 0) {
                    buf[outpos] = '\0';
                    return (int)outpos;
                }
                if (validate_one_field_line(line, line_len) != 0)
                    return REQ_BAD_HEADER_SYNTAX;
                trailer_total += line_len + 2;
                if (trailer_total > (size_t)MAX_HEADER) return REQ_BAD_TRANSFER_ENCODING;
            }
        }

        if (chunk_size > (size_t)MAX_BODY - decoded) return REQ_TOO_LARGE;
        if (chunk_size > (cap - 1) - outpos) return REQ_TOO_LARGE;
        for (i = 0; i < chunk_size; i++) {
            unsigned char c;
            rc = chunk_input_get(&in, &c);
            if (rc < 0) return REQ_IO_ERROR;
            if (rc == 0) return REQ_INCOMPLETE_BODY;
            buf[outpos++] = (char)c;
            decoded++;
        }

        {
            unsigned char c;
            rc = chunk_input_get(&in, &c);
            if (rc < 0) return REQ_IO_ERROR;
            if (rc == 0) return REQ_INCOMPLETE_BODY;
            if (c != '\r') return REQ_BAD_TRANSFER_ENCODING;
            rc = chunk_input_get(&in, &c);
            if (rc < 0) return REQ_IO_ERROR;
            if (rc == 0) return REQ_INCOMPLETE_BODY;
            if (c != '\n') return REQ_BAD_TRANSFER_ENCODING;
        }
    }
}

/* Parse one Content-Length field value after trimming the optional whitespace
 * HTTP permits around field values. The value itself must be 1*DIGIT: unlike
 * strtol, no sign, prefix parse, embedded whitespace or suffix is accepted.
 * Returns 0 on success, 1 when the valid decimal value exceeds MAX_BODY, and
 * -1 when the field value is not a Content-Length at all. Values above the
 * server cap do not need exact representation: once the accumulation proves
 * the value is over MAX_BODY, the policy decision (413) is already fixed. */
static int
parse_content_length_value(const char *value, size_t len, size_t *out) {
    size_t first = 0;
    size_t end = len;
    size_t n = 0;
    int too_large = 0;

    while (first < end && (value[first] == ' ' || value[first] == '\t')) first++;
    while (end > first && (value[end - 1] == ' ' || value[end - 1] == '\t')) end--;
    if (first == end) return -1;

    for (; first < end; first++) {
        unsigned int digit;
        if (value[first] < '0' || value[first] > '9') return -1;
        digit = (unsigned int)(value[first] - '0');
        if (!too_large) {
            if (n > ((size_t)MAX_BODY - digit) / 10) {
                too_large = 1;
            } else {
                n = n * 10 + digit;
            }
        }
    }
    if (too_large) return 1;
    *out = n;
    return 0;
}

/* Find Content-Length field lines in a complete header block. Field names are
 * matched exactly (case-insensitively) at the start of a header line, so an
 * X-Content-Length header or text in the body cannot be mistaken for framing.
 * Any duplicate is invalid: RFC 9110 permits implementations to reject even
 * identical duplicates, and rejecting them avoids having two acceptable
 * interpretations of the same wire image. Returns 0 on success, 1 when the
 * value is over the server cap, and -1 for invalid/duplicate framing. */
static int
scan_content_length(const char *buf, size_t header_end, size_t *out) {
    size_t pos = 0;
    size_t headers_end;
    int seen = 0;

    *out = 0;
    if (header_end < 4) return -1;
    headers_end = header_end - 4;

    while (pos < headers_end) {
        size_t eol = pos;
        size_t line_len;
        while (eol + 1 < header_end && !(buf[eol] == '\r' && buf[eol + 1] == '\n')) eol++;
        if (eol + 1 >= header_end) break;
        line_len = eol - pos;

        if (line_len > 14 && strncasecmp(buf + pos, "Content-Length", 14) == 0 &&
            buf[pos + 14] == ':') {
            int rc;
            if (seen) return -1;
            seen = 1;
            rc = parse_content_length_value(buf + pos + 15, line_len - 15, out);
            if (rc != 0) return rc;
        }
        pos = eol + 2;
    }
    return 0;
}

/* Read one request (headers + the exact optional body) into buf. Returns
 * total bytes in the message, or negative on error/oversize/invalid framing.
 * On a positive return, body_offset is the first octet after the header
 * terminator, including when there is no body.
 * The header block is capped independently at MAX_HEADER bytes through its
 * terminating CRLFCRLF: without that separate ceiling the sum cap for header
 * plus body would let an unfinished or overlarge header occupy MAX_REQUEST
 * bytes and then be dispatched as if it were complete. For HTTP/1.1-or-later
 * requests, Transfer-Encoding is resolved first because it overrides
 * Content-Length: a single final chunked coding is decoded, other codings are
 * explicit errors. HTTP/1.0 predates Transfer-Encoding, so its presence there
 * is faulty framing regardless of how the coding list itself is formed.
 * Without Transfer-Encoding, reads are limited to the declared body length;
 * bytes already coalesced past that boundary are cut off before dispatch so the
 * parsed body can never be longer than Content-Length. With neither framing
 * field the request has no body, as HTTP framing specifies. The request line
 * and every field line are validated before Transfer-Encoding or
 * Content-Length is interpreted, so obsolete folding, whitespace before a
 * colon, embedded control octets, or a missing/garbage version cannot silently
 * change which request is dispatched. EOF before the header terminator is not
 * end-of-message: a nonempty partial header block is rejected explicitly,
 * while a zero-byte close still means no request was sent. */
static int
read_request(int fd, char *buf, size_t cap, RequestLine *request_line,
             size_t *body_offset) {
    size_t total = 0;
    size_t header_end = 0;
    size_t content_length = 0;
    size_t header_limit = (size_t)MAX_HEADER;
    int have_headers = 0;

    *body_offset = 0;
    while (total < cap - 1) {
        size_t want = cap - 1 - total;
        ssize_t n;

        if (have_headers) {
            size_t body_have = total - header_end;
            size_t remaining;
            if (body_have >= content_length) break;
            remaining = content_length - body_have;
            if (remaining < want) want = remaining;
        } else {
            size_t header_remaining;
            if (total >= header_limit) return REQ_HEADER_TOO_LARGE;
            header_remaining = header_limit - total;
            if (want > header_remaining) want = header_remaining;
        }

        n = read(fd, buf + total, want);
        if (n < 0) { if (errno == EINTR) continue; return REQ_IO_ERROR; }
        if (n == 0) {
            if (!have_headers) {
                if (total > 0) return REQ_INCOMPLETE_HEADERS;
                break;  /* client closed without sending a request */
            }
            if (total - header_end < content_length)
                return REQ_INCOMPLETE_BODY;
            break;  /* complete request; client closed */
        }
        total += (size_t)n;
        buf[total] = '\0';

        if (!have_headers) {
            size_t sep = 0;
            if (find_header_end(buf, total, &sep)) {
                int te_status;
                header_end = sep;
                *body_offset = sep;
                if (header_end > header_limit) return REQ_HEADER_TOO_LARGE;
                have_headers = 1;
                {
                    int head_status = validate_request_head(buf, header_end, request_line);
                    if (head_status != 0) return head_status;
                }
                te_status = scan_transfer_encoding(buf, header_end);
                /* RFC 9112 section 6.1: Transfer-Encoding was added in
                 * HTTP/1.1, and an HTTP/1.0 message carrying it must be
                 * treated as faulty framing even when Content-Length is
                 * present. That requirement takes precedence over the
                 * version-independent supported/unsupported coding split. */
                if (request_line->http_minor == 0 && te_status != 0)
                    return REQ_BAD_TRANSFER_ENCODING;
                if (te_status == REQ_BAD_TRANSFER_ENCODING) return REQ_BAD_TRANSFER_ENCODING;
                if (te_status == REQ_UNSUPPORTED_TRANSFER_ENCODING) return REQ_UNSUPPORTED_TRANSFER_ENCODING;
                if (te_status == 1) {
                    /* RFC 9112 makes Transfer-Encoding override Content-Length.
                     * Processing both according to TE alone is permitted here
                     * because this server handles one request per connection and
                     * then closes it, so no later request can inherit a framing
                     * disagreement. */
                    return decode_chunked_body(fd, buf, cap, header_end, total);
                } else {
                    int cl_status = scan_content_length(buf, header_end, &content_length);
                    if (cl_status < 0) return REQ_BAD_CONTENT_LENGTH;
                    if (cl_status > 0) return REQ_TOO_LARGE;
                }
            } else if (total >= header_limit) {
                return REQ_HEADER_TOO_LARGE;
            }
        }
        if (have_headers) {
            size_t body_have = total - header_end;
            if (body_have >= content_length) break;
        }
    }

    if (have_headers) {
        size_t logical_total = header_end + content_length;
        if (total < logical_total) return REQ_INCOMPLETE_BODY;
        if (total > logical_total) {
            total = logical_total;
            buf[total] = '\0';
        }
    }
    return (int)total;
}

/* Send a rejection produced before the request was necessarily consumed.
 * The shared close preparation removes the remaining input before the final
 * close; doing that only for rejections left the same reset race on successful
 * responses followed by trailing or pipelined bytes. */
static void
send_early_error(ConnCtx *cx, int status, const char *status_text,
                 const char *message) {
    send_error(cx, status, status_text, message);
    prepare_connection_close(cx);
}

static void
handle_connection(ConnCtx *cx) {
    char *buf = malloc(MAX_REQUEST + 1);
    RequestLine request_line;
    char method[8];
    char path[1024];
    const char *body;
    size_t body_offset = 0;
    int total;

    if (!buf) { return; }

    total = read_request(cx->fd, buf, MAX_REQUEST + 1, &request_line, &body_offset);
    if (total == REQ_TOO_LARGE) { send_early_error(cx, 413, "Payload Too Large", "request body exceeds limit"); free(buf); return; }
    if (total == REQ_HEADER_TOO_LARGE) { send_early_error(cx, 431, "Request Header Fields Too Large", "request headers exceed limit"); free(buf); return; }
    if (total == REQ_BAD_CONTENT_LENGTH) { send_early_error(cx, 400, "Bad Request", "invalid Content-Length"); free(buf); return; }
    if (total == REQ_BAD_TRANSFER_ENCODING) { send_early_error(cx, 400, "Bad Request", "invalid Transfer-Encoding"); free(buf); return; }
    if (total == REQ_UNSUPPORTED_TRANSFER_ENCODING) { send_early_error(cx, 501, "Not Implemented", "unsupported Transfer-Encoding"); free(buf); return; }
    if (total == REQ_INCOMPLETE_HEADERS) { send_early_error(cx, 400, "Bad Request", "incomplete request headers"); free(buf); return; }
    if (total == REQ_INCOMPLETE_BODY) { send_early_error(cx, 400, "Bad Request", "incomplete request body"); free(buf); return; }
    if (total == REQ_BAD_REQUEST_LINE) { send_early_error(cx, 400, "Bad Request", "malformed request line"); free(buf); return; }
    if (total == REQ_BAD_HEADER_SYNTAX) { send_early_error(cx, 400, "Bad Request", "malformed header field"); free(buf); return; }
    if (total == REQ_BAD_HOST) { send_early_error(cx, 400, "Bad Request", "missing or invalid Host"); free(buf); return; }
    if (total == REQ_UNSUPPORTED_HTTP_VERSION) { send_early_error(cx, 505, "HTTP Version Not Supported", "unsupported HTTP version"); free(buf); return; }
    if (total == REQ_URI_TOO_LONG) { send_early_error(cx, 414, "URI Too Long", "request target exceeds limit"); free(buf); return; }
    if (total == REQ_METHOD_NOT_IMPLEMENTED) { send_early_error(cx, 501, "Not Implemented", "method not implemented"); free(buf); return; }
    if (total <= 0) { free(buf); return; }

    snprintf(method, sizeof(method), "%s", request_line.method);
    snprintf(path, sizeof(path), "%s", request_line.path);

    /* Strip query string from path for routing. */
    { char *q = strchr(path, '?'); if (q) *q = '\0'; }

    /* Capture for the access log (emitted by the caller after this returns). */
    snprintf(cx->method, sizeof(cx->method), "%s", method);
    snprintf(cx->path, sizeof(cx->path), "%s", path);

    body = buf + body_offset;

    /* -- GET / HEAD routes (HEAD emits headers only) -- */
    cx->suppress_body = (strcmp(method, "HEAD") == 0);
    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        if (strcmp(path, "/api/v1/health") == 0) {
            char b[256];
            snprintf(b, sizeof(b), "{\"status\":\"ok\",\"engine\":\"%s\",\"server\":\"%s\"}",
                     hlse_version(), HLSE_SERVER_VERSION);
            send_json(cx, 200, "OK", b);
        } else if (strcmp(path, "/api/v1/version") == 0) {
            char b[128];
            snprintf(b, sizeof(b), "{\"version\":\"%s\"}", hlse_version());
            send_json(cx, 200, "OK", b);
        } else if (serve_static(cx, path)) {
            /* handled */
        } else {
            send_error(cx, 404, "Not Found", "no such resource");
        }
        free(buf); return;
    }

    /* -- POST routes -- */
    if (strcmp(method, "POST") == 0) {
        char value[MAX_BODY];
        if (strcmp(path, "/api/v1/scan/url") == 0) {
            if (!json_get_string(body, "url", value, sizeof(value))) {
                send_error(cx, 400, "Bad Request", "missing or invalid 'url' field");
            } else {
                respond_scan(cx, value);
            }
        } else if (strcmp(path, "/api/v1/scan/text") == 0) {
            if (!json_get_string(body, "text", value, sizeof(value))) {
                send_error(cx, 400, "Bad Request", "missing or invalid 'text' field");
            } else {
                respond_scan(cx, value);
            }
        } else if (strcmp(path, "/api/v1/scan/secrets") == 0) {
            if (!json_get_string(body, "text", value, sizeof(value))) {
                send_error(cx, 400, "Bad Request", "missing or invalid 'text' field");
            } else {
                respond_secrets(cx, value);
            }
        } else if (strcmp(path, "/api/v1/scan/file") == 0) {
            char fname[512];
            if (!json_get_string(body, "filename", fname, sizeof(fname))) {
                send_error(cx, 400, "Bad Request", "missing 'filename' field");
            } else if (!json_get_string(body, "content", value, sizeof(value))) {
                send_error(cx, 400, "Bad Request", "missing 'content' field");
            } else {
                respond_file(cx, fname, value);
            }
        } else {
            send_error(cx, 404, "Not Found", "no such endpoint");
        }
        free(buf); return;
    }

    send_error(cx, 405, "Method Not Allowed", "only GET, HEAD and POST are supported");
    free(buf);
}

/* Log one completed request. A single fprintf call produces the whole line,
 * and glibc serializes writes to the same FILE* internally, so concurrent
 * threads logging at once still yield whole, non-interleaved lines. */
static void
log_request(const ConnCtx *cx) {
    time_t now;
    char ts[32];
    struct tm tmv;

    if (!cx->method[0]) return;
    now = time(NULL);
    gmtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    printf("%s  %-4s %s -> %d\n", ts, cx->method, cx->path, cx->status);
    fflush(stdout);
}

/* Thread entry point: one per accepted connection. Decrements the shared
 * active-connection counter on every exit path (including early return). */
static void *
connection_thread(void *arg) {
    ConnCtx cx;
    struct timeval tv;

    memset(&cx, 0, sizeof(cx));
    cx.fd = (int)(intptr_t)arg;

    tv.tv_sec = RECV_TIMEOUT_S;
    tv.tv_usec = 0;
    setsockopt(cx.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cx.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    handle_connection(&cx);
    prepare_connection_close(&cx);
    close(cx.fd);
    log_request(&cx);

    __atomic_fetch_sub(&g_active_conns, 1, __ATOMIC_SEQ_CST);
    return NULL;
}

/* --------------------------- main / socket --------------------------- */

static void
usage(const char *prog) {
    printf("HLSE API + dashboard server %s (engine %s)\n\n", HLSE_SERVER_VERSION, hlse_version());
    printf("Usage: %s [--host ADDR] [--port N] [--webroot DIR]\n\n", prog);
    printf("Options:\n");
    printf("  --host ADDR     bind address (default 127.0.0.1; loopback-only)\n");
    printf("  --port N        listen port  (default 8080)\n");
    printf("  --webroot DIR   directory with index.html/app.js/style.css (default ./web)\n");
    printf("  --help          this help\n\n");
    printf("Endpoints: GET /  /api/v1/health  /api/v1/version\n");
    printf("           POST /api/v1/scan/{url,text,secrets,file}  (JSON body)\n");
    printf("Concurrency: up to %d simultaneous connections (thread per connection);\n",
           MAX_CONCURRENT);
    printf("             bursts beyond that get an immediate 503.\n");
    printf("Rate limit:  %d requests per %ds per source IP; over that gets a 429.\n",
           RATE_LIMIT_MAX, RATE_LIMIT_WINDOW_S);
}

#ifndef HLSE_SERVER_NO_MAIN
int
main(int argc, char **argv) {
    const char *host = "127.0.0.1";
    int port = 8080;
    int listen_fd;
    int stop_pipe[2];
    struct sockaddr_in addr;
    struct pollfd pfds[2];
    int opt = 1;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--host") == 0 || strcmp(argv[i], "--port") == 0 ||
            strcmp(argv[i], "--webroot") == 0) {
            const char *optname = argv[i];
            /* Lexical, not a list of known options: a misspelt option such
             * as `--webroot --bogus` must not become the literal webroot.
             * A dash-leading directory can still be supplied as `./--bogus`. */
            if (i + 1 >= argc ||
                (argv[i + 1][0] == '-' && argv[i + 1][1] != '\0') ||
                (strcmp(optname, "--webroot") == 0 && argv[i + 1][0] == '\0')) {
                fprintf(stderr, "%s requires a value\n", optname);
                return 2;
            }
            if (strcmp(optname, "--host") == 0) host = argv[++i];
            else if (strcmp(optname, "--webroot") == 0) g_webroot = argv[++i];
            else {
                const char *port_text = argv[++i];
                long n;
                if (!hlse_parse_long_range(port_text, 1, 65535, &n)) {
                    fprintf(stderr, "invalid port\n");
                    return 2;
                }
                port = (int)n;
            }
        }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) { usage(argv[0]); return 0; }
        else { fprintf(stderr, "unknown argument: %s\n", argv[i]); usage(argv[0]); return 2; }
    }
    if (port <= 0 || port > 65535) { fprintf(stderr, "invalid port\n"); return 2; }

    if (pipe(stop_pipe) < 0) { perror("pipe"); return 1; }
    {
        int flags = fcntl(stop_pipe[1], F_GETFL, 0);
        if (flags < 0 || fcntl(stop_pipe[1], F_SETFL, flags | O_NONBLOCK) < 0) {
            perror("fcntl");
            close(stop_pipe[0]);
            close(stop_pipe[1]);
            return 1;
        }
    }
    g_stop_write_fd = stop_pipe[1];

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "invalid host address: %s\n", host);
        close(listen_fd); return 2;
    }

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(listen_fd); return 1;
    }
    if (listen(listen_fd, BACKLOG) < 0) {
        perror("listen"); close(listen_fd); return 1;
    }

    printf("HLSE server %s (engine %s) listening on http://%s:%d  (webroot: %s)\n",
           HLSE_SERVER_VERSION, hlse_version(), host, port, g_webroot);
    printf("Concurrency: up to %d simultaneous connections. Rate limit: %d req/%ds per IP.\n"
           "Press Ctrl-C to stop.\n",
           MAX_CONCURRENT, RATE_LIMIT_MAX, RATE_LIMIT_WINDOW_S);
    fflush(stdout);

    start_reject_close_worker();

    pfds[0].fd = listen_fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = stop_pipe[0];
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;

    while (!g_stop) {
        struct sockaddr_in peer;
        socklen_t peerlen = sizeof(peer);
        char peer_ip[INET_ADDRSTRLEN];
        int cfd;

        if (poll(pfds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            continue;
        }
        if ((pfds[1].revents & POLLIN) != 0) break;
        if ((pfds[0].revents & POLLIN) == 0) continue;

        cfd = accept(listen_fd, (struct sockaddr *)&peer, &peerlen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            continue;
        }

        if (!inet_ntop(AF_INET, &peer.sin_addr, peer_ip, sizeof(peer_ip))) {
            snprintf(peer_ip, sizeof(peer_ip), "?.?.?.?");
        }

        if (!rate_limit_check(peer_ip)) {
            /* Per-IP limit exceeded: reject synchronously, no thread spawned,
             * g_active_conns untouched. */
            static const char *body = "{\"error\":\"rate limit exceeded, slow down\"}";
            char header[256];
            int hn = snprintf(header, sizeof(header),
                "HTTP/1.1 429 Too Many Requests\r\n"
                "Content-Type: application/json; charset=utf-8\r\n"
                "Content-Length: %zu\r\n"
                "Retry-After: %d\r\n"
                "Connection: close\r\n\r\n",
                strlen(body), RATE_LIMIT_WINDOW_S);
            if (hn > 0) write_all(cfd, header, (size_t)hn);
            write_all(cfd, body, strlen(body));
            finish_accept_rejection(cfd);
            {
                time_t now = time(NULL);
                char ts[32];
                struct tm tmv;
                gmtime_r(&now, &tmv);
                strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
                printf("%s  RATE-LIMIT %s -> 429\n", ts, peer_ip);
                fflush(stdout);
            }
            continue;
        }

        if (__atomic_fetch_add(&g_active_conns, 1, __ATOMIC_SEQ_CST) >= MAX_CONCURRENT) {
            /* Over capacity: reject synchronously, no thread spawned. */
            static const char *body = "{\"error\":\"server busy, try again shortly\"}";
            char header[256];
            int hn = snprintf(header, sizeof(header),
                "HTTP/1.1 503 Service Unavailable\r\n"
                "Content-Type: application/json; charset=utf-8\r\n"
                "Content-Length: %zu\r\n"
                "Retry-After: 1\r\n"
                "Connection: close\r\n\r\n",
                strlen(body));
            if (hn > 0) write_all(cfd, header, (size_t)hn);
            write_all(cfd, body, strlen(body));
            finish_accept_rejection(cfd);
            __atomic_fetch_sub(&g_active_conns, 1, __ATOMIC_SEQ_CST);
            continue;
        }

        {
            pthread_t tid;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&tid, &attr, connection_thread,
                                (void *)(intptr_t)cfd) != 0) {
                /* Thread creation failed (e.g. resource limits) — handle
                 * inline so the connection isn't silently dropped. */
                ConnCtx cx;
                memset(&cx, 0, sizeof(cx));
                cx.fd = cfd;
                handle_connection(&cx);
                close(cfd);
                log_request(&cx);
                __atomic_fetch_sub(&g_active_conns, 1, __ATOMIC_SEQ_CST);
            }
            pthread_attr_destroy(&attr);
        }
    }

    printf("\nShutting down (waiting is not performed for in-flight requests).\n");
    close(listen_fd);
    close(stop_pipe[0]);
    close(stop_pipe[1]);
    return 0;
}
#endif /* HLSE_SERVER_NO_MAIN */
