/*
 * tests/hlse_server_tests.c — Unit tests for the HLSE HTTP server's
 * untrusted-input surfaces: the JSON string extractor and the JSON output
 * escaper. The server's main() is compiled out (HLSE_SERVER_NO_MAIN) so we
 * can exercise its static helpers directly.
 *
 * Build (see Makefile `$(SERVER_TEST)`):
 *   cc -DHLSE_CORE_AS_LIB -DHLSE_SERVER_NO_MAIN -o tests/server_tests \
 *      tests/hlse_server_tests.c <core srcs> -I. -lm
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>

/* The segmentation property tests below need deterministic control over how
 * many bytes each read(2) into the request parser returns. Including the
 * server translation unit makes a test-local interposer sufficient: calls in
 * hlse_server.c resolve to this definition, while every inactive or foreign
 * fd is forwarded to the real syscall unchanged. The scripted source is still
 * a real socketpair; bytes are written into it on demand so a long wire image
 * cannot deadlock against a fixed socket buffer. */
typedef struct {
    int active;
    int fd;
    int write_fd;
    int shutdown_done;
    const unsigned char *wire;
    size_t len;
    size_t pos;
    size_t written;
    const size_t *cuts;
    size_t cut_count;
    size_t next_cut;
    int pump_failed;
    int short_read;
    size_t read_calls;
    size_t max_read;
} ScriptedRead;

static ScriptedRead g_scripted_read;

/* Static-asset failure tests need deterministic control over the one asset
 * allocation, fstat, and read inside serve_static(). The fault is armed only
 * around that direct call; the open interposer merely records which descriptor
 * the server received so the fstat/read interposers can distinguish the asset
 * from the response socketpair. */
typedef struct {
    int armed;
    int fd;
    int fstat_error;
    int malloc_error;
    int fatal_error;
    int eof_after_short;
    size_t short_len;
    size_t reads;
    size_t mallocs;
} StaticReadFault;

static StaticReadFault g_static_read_fault;

int
open(const char *path, int flags, ...) {
    mode_t mode = 0;
    int fd;

    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    fd = (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    if (g_static_read_fault.armed && fd >= 0 && g_static_read_fault.fd < 0)
        g_static_read_fault.fd = fd;
    return fd;
}

int
fstat(int fd, struct stat *st) {
    if (g_static_read_fault.armed && fd == g_static_read_fault.fd &&
        g_static_read_fault.fstat_error) {
        errno = EIO;
        return -1;
    }
    return (int)syscall(SYS_fstat, fd, st);
}

#define SCRIPT_READ_CHUNK 512

ssize_t
read(int fd, void *buf, size_t count) {
    ScriptedRead *sr = &g_scripted_read;
    size_t end;
    size_t limit;
    size_t target;
    ssize_t n;

    if (g_static_read_fault.armed && fd == g_static_read_fault.fd) {
        g_static_read_fault.reads++;
        if (g_static_read_fault.fatal_error) {
            errno = EIO;
            return -1;
        }
        if (g_static_read_fault.eof_after_short) {
            if (g_static_read_fault.reads > 1) return 0;
            if (g_static_read_fault.short_len > count)
                g_static_read_fault.short_len = count;
            memset(buf, 'A', g_static_read_fault.short_len);
            return (ssize_t)g_static_read_fault.short_len;
        }
    }
    if (!sr->active || fd != sr->fd)
        return syscall(SYS_read, fd, buf, count);
    if (count == 0) return 0;

    if (sr->pos >= sr->len) {
        if (!sr->shutdown_done) {
            shutdown(sr->write_fd, SHUT_WR);
            sr->shutdown_done = 1;
        }
        return syscall(SYS_read, fd, buf, count);
    }

    end = sr->len;
    while (sr->next_cut < sr->cut_count && sr->cuts[sr->next_cut] <= sr->pos)
        sr->next_cut++;
    if (sr->next_cut < sr->cut_count && sr->cuts[sr->next_cut] < end)
        end = sr->cuts[sr->next_cut];

    limit = end - sr->pos;
    if (limit > count) limit = count;
    if (limit > SCRIPT_READ_CHUNK) limit = SCRIPT_READ_CHUNK;
    target = sr->pos + limit;

    while (sr->written < target) {
        ssize_t nw = write(sr->write_fd, sr->wire + sr->written,
                           target - sr->written);
        if (nw <= 0) {
            if (nw < 0 && errno == EINTR) continue;
            sr->pump_failed = 1;
            errno = EIO;
            return -1;
        }
        sr->written += (size_t)nw;
    }
    if (sr->written == sr->len && !sr->shutdown_done) {
        shutdown(sr->write_fd, SHUT_WR);
        sr->shutdown_done = 1;
    }

    n = syscall(SYS_read, fd, buf, limit);
    if (n > 0) {
        sr->pos += (size_t)n;
        sr->read_calls++;
        if ((size_t)n > sr->max_read) sr->max_read = (size_t)n;
        if ((size_t)n < limit) sr->short_read = 1;
    }
    return n;
}

/* The server translation unit is included below, so a macro remap is enough
 * to fault only its allocation sites without interposing malloc for the C
 * library or the rest of this test binary. */
static void *
hlse_test_malloc(size_t size) {
    if (g_static_read_fault.armed && g_static_read_fault.malloc_error) {
        g_static_read_fault.mallocs++;
        errno = ENOMEM;
        return NULL;
    }
    return malloc(size);
}

#define malloc hlse_test_malloc
#include "../hlse_server.c"
#undef malloc

static int total = 0, passed = 0, failed = 0;
#define TEST(n) do { total++; printf("  %-56s", n); fflush(stdout); } while(0)
#define PASS()  do { passed++; printf("PASS\n"); } while(0)
#define FAIL(m) do { failed++; printf("FAIL — %s\n", m); } while(0)

static void t_json_basic(void) {
    char out[256];
    TEST("json: extract simple string field");
    if (json_get_string("{\"url\":\"https://x.com\"}", "url", out, sizeof(out))
        && strcmp(out, "https://x.com") == 0) PASS();
    else FAIL(out);
}

static void t_json_whitespace(void) {
    char out[256];
    TEST("json: tolerate whitespace around colon");
    if (json_get_string("{ \"text\" :   \"hi\" }", "text", out, sizeof(out))
        && strcmp(out, "hi") == 0) PASS();
    else FAIL(out);
}

static void t_json_escapes(void) {
    char out[256];
    TEST("json: decode \\n \\t \\\" \\\\ escapes");
    if (json_get_string("{\"text\":\"a\\nb\\tc\\\"d\\\\e\"}", "text", out, sizeof(out))
        && strcmp(out, "a\nb\tc\"d\\e") == 0) PASS();
    else FAIL(out);
}

static void t_json_unicode(void) {
    char out[256];
    TEST("json: decode \\u0041 -> 'A' and BMP UTF-8");
    if (json_get_string("{\"text\":\"\\u0041\\u00e9\"}", "text", out, sizeof(out))
        && (unsigned char)out[0] == 'A'
        && (unsigned char)out[1] == 0xC3 && (unsigned char)out[2] == 0xA9) PASS();
    else FAIL("bad decode");
}

static void t_json_missing(void) {
    char out[256];
    TEST("json: missing field -> failure");
    if (!json_get_string("{\"other\":\"x\"}", "url", out, sizeof(out))) PASS();
    else FAIL("should have failed");
}

static void t_json_unterminated(void) {
    char out[256];
    TEST("json: unterminated string -> failure");
    if (!json_get_string("{\"url\":\"abc", "url", out, sizeof(out))) PASS();
    else FAIL("should have failed");
}

static void t_json_bad_escape(void) {
    char out[256];
    TEST("json: invalid escape -> failure");
    if (!json_get_string("{\"url\":\"a\\qb\"}", "url", out, sizeof(out))) PASS();
    else FAIL("should have failed");
}

static void t_json_key_substring(void) {
    char out[256];
    /* "surl" must not match a search for "url" (needle includes quotes). */
    TEST("json: key match is quote-anchored");
    if (json_get_string("{\"surl\":\"no\",\"url\":\"yes\"}", "url", out, sizeof(out))
        && strcmp(out, "yes") == 0) PASS();
    else FAIL(out);
}

static void t_json_top_level_after_nested_benign(void) {
    char out[256];
    TEST("json: top-level key wins over nested benign value");
    if (json_get_string("{\"outer\":{\"url\":\"https://github.com\"},\"url\":\"https://paypal.com@evil.xyz/login\"}",
                        "url", out, sizeof(out))
        && strcmp(out, "https://paypal.com@evil.xyz/login") == 0) PASS();
    else FAIL(out);
}

static void t_json_top_level_after_nested_malicious(void) {
    char out[256];
    TEST("json: top-level benign key is not shadowed by nested value");
    if (json_get_string("{\"outer\":{\"url\":\"https://paypal.com@evil.xyz/login\"},\"url\":\"https://github.com\"}",
                        "url", out, sizeof(out))
        && strcmp(out, "https://github.com") == 0) PASS();
    else FAIL(out);
}

static void t_json_nonobject_bare_text_rejected(void) {
    char out[256];
    TEST("json: bare non-object body is rejected");
    if (!json_get_string("\"url\":\"https://paypal.com@evil.xyz/login\"", "url", out, sizeof(out))) PASS();
    else FAIL("a bare text fragment was accepted");
}

static void t_json_nonobject_array_rejected(void) {
    char out[256];
    TEST("json: array body is rejected");
    if (!json_get_string("[{\"url\":\"https://paypal.com@evil.xyz/login\"}]", "url", out, sizeof(out))) PASS();
    else FAIL("an array body was accepted");
}

static void t_json_nested_value_shapes_are_skipped(void) {
    char out[256];
    TEST("json: nested objects arrays and literals are skipped");
    if (json_get_string("{\"note\":\"brace } escaped \\\" end\",\"num\":-12.5e+2,\"ok\":true,\"nil\":null,\"outer\":{\"url\":\"nested\"},\"arr\":[\"}\",{\"url\":\"nested\"}],\"url\":\"top\"}",
                        "url", out, sizeof(out))
        && strcmp(out, "top") == 0) PASS();
    else FAIL(out);
}

static void t_json_malformed_scalar_fails_closed(void) {
    char out[256];
    int ok = 1;
    static const char *bodies[] = {
        "{\"bad\":tru,\"url\":\"top\"}",
        "{\"bad\":01,\"url\":\"top\"}",
        "{\"bad\":1e+,\"url\":\"top\"}"
    };
    size_t i;

    TEST("json: malformed scalar values fail closed");
    for (i = 0; i < sizeof(bodies) / sizeof(bodies[0]); i++) {
        if (json_get_string(bodies[i], "url", out, sizeof(out))) ok = 0;
    }
    if (ok) PASS();
    else FAIL("a malformed scalar was skipped as a valid value");
}

static void t_json_leading_whitespace_before_object(void) {
    char out[256];
    TEST("json: leading whitespace before top-level object");
    if (json_get_string(" \t\r\n{\"url\":\"yes\"}", "url", out, sizeof(out))
        && strcmp(out, "yes") == 0) PASS();
    else FAIL(out);
}

static void t_json_matching_nonstring_rejected_first_wins(void) {
    char out[256];
    TEST("json: first matching non-string value fails closed");
    if (!json_get_string("{\"url\":123,\"url\":\"later\"}", "url", out, sizeof(out))) PASS();
    else FAIL("a non-string first value was skipped");
}

static void t_json_duplicate_key_first_wins(void) {
    char out[256];
    TEST("json: duplicate top-level keys keep first value");
    if (json_get_string("{\"url\":\"first\",\"url\":\"second\"}", "url", out, sizeof(out))
        && strcmp(out, "first") == 0) PASS();
    else FAIL(out);
}

static void t_json_truncation_safe(void) {
    char out[8];
    TEST("json: output truncation stays in bounds");
    /* A long value into a tiny buffer must not overflow. */
    json_get_string("{\"url\":\"AAAAAAAAAAAAAAAAAAAA\"}", "url", out, sizeof(out));
    if (strlen(out) < sizeof(out)) PASS();
    else FAIL("overflow");
}

static void t_escape_output(void) {
    char buf[128]; size_t len = 0;
    buf[0] = '\0';
    TEST("json escape: quotes/newline/control escaped");
    json_escape_append(buf, sizeof(buf), &len, "a\"b\nc\x01");
    if (strcmp(buf, "a\\\"b\\nc\\u0001") == 0) PASS();
    else FAIL(buf);
}

static void t_escape_bound(void) {
    char buf[8]; size_t len = 0;
    buf[0] = '\0';
    TEST("json escape: respects buffer cap");
    json_escape_append(buf, sizeof(buf), &len, "aaaaaaaaaaaaaaaaaa");
    if (len < sizeof(buf)) PASS();
    else FAIL("overflow");
}

/* Write one small wire image through a socketpair, half-close the writing
 * side, then run the server's real request reader on the other end. The
 * half-close is part of the precondition for incomplete-body cases: the
 * server must distinguish EOF before Content-Length bytes from a complete
 * body, not treat whatever happened to arrive as the body. */
static int
read_wire_request_offset(const char *wire, size_t wire_len, char *buf,
                         size_t cap, size_t *body_offset) {
    int sv[2];
    size_t off = 0;
    int rc;
    RequestLine request_line;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -999;
    while (off < wire_len) {
        ssize_t n = write(sv[0], wire + off, wire_len - off);
        if (n <= 0) { close(sv[0]); close(sv[1]); return -999; }
        off += (size_t)n;
    }
    shutdown(sv[0], SHUT_WR);
    rc = read_request(sv[1], buf, cap, &request_line, body_offset);
    close(sv[0]);
    close(sv[1]);
    return rc;
}

static int
read_wire_request(const char *wire, size_t wire_len, char *buf, size_t cap) {
    size_t body_offset;

    return read_wire_request_offset(wire, wire_len, buf, cap, &body_offset);
}

/* Build a GET wire image of exactly `target` bytes before the body (there is
 * no body here). When `terminate` is true the final four bytes are the header
 * terminator, so `target` is also the complete header-block length. */
static size_t
build_padded_get(char *wire, size_t cap, size_t target, int terminate) {
    static const char prefix[] = "GET /api/v1/health HTTP/1.1\r\nHost: x\r\nX-Pad: ";
    size_t prefix_len = sizeof(prefix) - 1;
    size_t suffix_len = terminate ? 4u : 0u;
    size_t pad;

    if (target < prefix_len + suffix_len || target >= cap) return 0;
    pad = target - prefix_len - suffix_len;
    memcpy(wire, prefix, prefix_len);
    memset(wire + prefix_len, 'a', pad);
    if (terminate) memcpy(wire + prefix_len + pad, "\r\n\r\n", 4);
    wire[target] = '\0';
    return target;
}

static void t_header_cap_exact_boundary(void) {
    static char wire[MAX_HEADER + 16];
    static char buf[MAX_REQUEST + 1];
    size_t len = build_padded_get(wire, sizeof(wire), (size_t)MAX_HEADER, 1);
    int rc = read_wire_request(wire, len, buf, sizeof(buf));

    TEST("header cap: exactly MAX_HEADER bytes accepted");
    if (len == (size_t)MAX_HEADER && rc == (int)len) PASS();
    else FAIL("a boundary-valid header block was rejected");
}

static void t_header_cap_over_one_rejected(void) {
    static char wire[MAX_HEADER + 16];
    static char buf[MAX_REQUEST + 1];
    size_t len = build_padded_get(wire, sizeof(wire), (size_t)MAX_HEADER + 1, 1);
    int rc = read_wire_request(wire, len, buf, sizeof(buf));

    TEST("header cap: MAX_HEADER + 1 rejected");
    if (len == (size_t)MAX_HEADER + 1 && rc == REQ_HEADER_TOO_LARGE) PASS();
    else FAIL("an over-cap terminated header block was accepted");
}

static void t_header_cap_unterminated_rejected(void) {
    static char wire[MAX_HEADER + 16];
    static char buf[MAX_REQUEST + 1];
    size_t len = build_padded_get(wire, sizeof(wire), (size_t)MAX_HEADER, 0);
    int rc = read_wire_request(wire, len, buf, sizeof(buf));

    TEST("header cap: unterminated input stops at MAX_HEADER");
    if (len == (size_t)MAX_HEADER && rc == REQ_HEADER_TOO_LARGE) PASS();
    else FAIL("an unterminated over-cap header was dispatched");
}

static void t_header_eof_incomplete_rejected(void) {
    static const char *wires[] = {
        "GET /api",
        "GET /api/v1/health HTTP/1.1",
        "GET /api/v1/health HTTP/1.1\r\n",
        "GET /api/v1/health HTTP/1.1\r\nHost: x",
        "GET /api/v1/health HTTP/1.1\r\nHost: x\r\n",
        "GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r"
    };
    int ok = 1;
    size_t i;

    TEST("header EOF: partial header block is never dispatchable");
    for (i = 0; i < sizeof(wires) / sizeof(wires[0]); i++) {
        char buf[512];
        int rc = read_wire_request(wires[i], strlen(wires[i]), buf, sizeof(buf));
        if (rc != REQ_INCOMPLETE_HEADERS) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("EOF before CRLFCRLF was treated as end of request");
}

static void t_header_empty_eof_is_not_request(void) {
    char buf[512];

    TEST("header EOF: zero-byte close carries no request");
    if (read_wire_request("", 0, buf, sizeof(buf)) == 0) PASS();
    else FAIL("an empty close was turned into a request or an error response");
}

static void t_header_complete_get_eof_positive(void) {
    static const char wire[] =
        "GET /api/v1/health HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "\r\n";
    char buf[512];

    TEST("header EOF: complete GET header block remains valid");
    if (read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf)) == (int)(sizeof(wire) - 1)) PASS();
    else FAIL("a complete header block was rejected merely because EOF followed");
}

static void t_request_line_version_and_shape(void) {
    static const char *good[] = {
        "GET /api/v1/health HTTP/1.0\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/1.2\r\nHost: x\r\n\r\n",
        "GET  /api/v1/health  HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET\t/api/v1/health\tHTTP/1.1\r\nHost: x\r\n\r\n",
        "GET\v/api/v1/health\vHTTP/1.1\r\nHost: x\r\n\r\n",
        "GET\f/api/v1/health\fHTTP/1.1\r\nHost: x\r\n\r\n",
        "GET\r/api/v1/health\rHTTP/1.1\r\nHost: x\r\n\r\n",
        "\r\nGET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/1.1 \r\nHost: x\r\n\r\n"
    };
    static const char *bad[] = {
        "GET /api/v1/health\r\nHost: x\r\n\r\n",
        "GET /api/v1/health BOGUS\r\nHost: x\r\n\r\n",
        "GET /api/v1/health http/1.1\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/1.10\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/1.1 extra\r\nHost: x\r\n\r\n",
        "GET /api/v1/health junk HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET  HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET\n/api/v1/health\nHTTP/1.1\r\nHost: x\r\n\r\n",
        "G\x01" "ET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n"
    };
    static const char *unsupported[] = {
        "GET /api/v1/health HTTP/0.9\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/2.0\r\nHost: x\r\n\r\n",
        "GET /api/v1/health HTTP/9.9\r\nHost: x\r\n\r\n"
    };
    int ok = 1;
    size_t i;

    TEST("request line: valid versions and RFC leniency accepted");
    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        char buf[512];
        int rc = read_wire_request(good[i], strlen(good[i]), buf, sizeof(buf));
        if (rc != (int)strlen(good[i])) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("a valid request line or permitted whitespace form was rejected");

    TEST("request line: missing/garbage/extra version tokens rejected");
    ok = 1;
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char buf[512];
        int rc = read_wire_request(bad[i], strlen(bad[i]), buf, sizeof(buf));
        if (rc != REQ_BAD_REQUEST_LINE) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("an invalid request line was silently interpreted");

    TEST("request line: unsupported major versions distinguished");
    ok = 1;
    for (i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++) {
        char buf[512];
        int rc = read_wire_request(unsupported[i], strlen(unsupported[i]), buf, sizeof(buf));
        if (rc != REQ_UNSUPPORTED_HTTP_VERSION) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("an unsupported major version reached HTTP/1.x routing");
}

static void t_request_line_length_bounds(void) {
    char wire[1400];
    char buf[1500];
    int nw;
    int rc;

    TEST("request line: overlong target is explicit 414 family");
    snprintf(wire, sizeof(wire), "GET /");
    {
        size_t used = strlen(wire);
        memset(wire + used, 'a', 1100);
        used += 1100;
        snprintf(wire + used, sizeof(wire) - used, " HTTP/1.1\r\nHost: x\r\n\r\n");
    }
    rc = read_wire_request(wire, strlen(wire), buf, sizeof(buf));
    if (rc == REQ_URI_TOO_LONG) PASS();
    else FAIL("an overlong target was truncated and routed");

    TEST("request line: overlong method is explicit 501 family");
    nw = snprintf(wire, sizeof(wire), "ABCDEFGH /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n");
    rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
    if (rc == REQ_METHOD_NOT_IMPLEMENTED) PASS();
    else FAIL("an overlong method was truncated and routed");
}

static void t_header_field_syntax_validation(void) {
    static const char *bad_lines[] = {
        "X-Foo : bar\r\n",
        "X-Foo\t: bar\r\n",
        "Garbage\r\n",
        ": value\r\n",
        "X@Foo: bar\r\n",
        "X-Foo: a\nb\r\n",
        "X-Foo: a\vb\r\n",
        "X-Foo: a\x7f" "b\r\n",
        "X-Foo: a\rb\r\n",
        " X-Foo: bar\r\n",
        "X-Foo: a\r\n\tb\r\n"
    };
    static const char *good_lines[] = {
        "X-Foo: \t bar \t\r\n",
        "X-Empty:\r\n",
        "X-High: \x80\xff\r\n"
    };
    int ok = 1;
    size_t i;

    TEST("header grammar: malformed field lines rejected");
    for (i = 0; i < sizeof(bad_lines) / sizeof(bad_lines[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "GET /api/v1/health HTTP/1.1\r\n"
            "Host: x\r\n%s"
            "\r\n", bad_lines[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != REQ_BAD_HEADER_SYNTAX) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("a malformed field line was ignored or dispatched");

    TEST("header grammar: valid empty/OWS/obs-text values accepted");
    ok = 1;
    for (i = 0; i < sizeof(good_lines) / sizeof(good_lines[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "GET /api/v1/health HTTP/1.1\r\n"
            "Host: x\r\n%s"
            "\r\n", good_lines[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != nw) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("a syntactically valid field line was rejected");
}

static void t_header_syntax_precedes_framing(void) {
    static const char body[] = "{\"url\":\"https://github.com\"}";
    char cl_wire[512];
    char te_wire[512];
    char fold_wire[512];
    char lf_wire[512];
    char buf[512];
    int cl_n;
    int te_n;
    int fold_n;
    int lf_n;

    cl_n = snprintf(cl_wire, sizeof(cl_wire),
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length : %zu\r\n"
        "\r\n%s", strlen(body), body);
    te_n = snprintf(te_wire, sizeof(te_wire),
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding : chunked\r\n"
        "\r\n1c\r\n%s\r\n0\r\n\r\n", body);
    fold_n = snprintf(fold_wire, sizeof(fold_wire),
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\t;ext=x\r\n"
        "\r\n1c\r\n%s\r\n0\r\n\r\n", body);
    lf_n = snprintf(lf_wire, sizeof(lf_wire),
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "X-Foo: a\nContent-Length: %zu\r\n"
        "\r\n%s", strlen(body), body);

    TEST("header grammar: framing fields cannot hide in malformed lines");
    if (cl_n > 0 && te_n > 0 && fold_n > 0 && lf_n > 0 &&
        read_wire_request(cl_wire, (size_t)cl_n, buf, sizeof(buf)) == REQ_BAD_HEADER_SYNTAX &&
        read_wire_request(te_wire, (size_t)te_n, buf, sizeof(buf)) == REQ_BAD_HEADER_SYNTAX &&
        read_wire_request(fold_wire, (size_t)fold_n, buf, sizeof(buf)) == REQ_BAD_HEADER_SYNTAX &&
        read_wire_request(lf_wire, (size_t)lf_n, buf, sizeof(buf)) == REQ_BAD_HEADER_SYNTAX) PASS();
    else FAIL("a malformed framing header was silently interpreted as no body or plain chunked");
}

static void t_host_presence_by_version(void) {
    static const char missing11[] =
        "GET /api/v1/health HTTP/1.1\r\n"
        "\r\n";
    static const char missing12[] =
        "GET /api/v1/health HTTP/1.2\r\n"
        "\r\n";
    static const char missing10[] =
        "GET /api/v1/health HTTP/1.0\r\n"
        "\r\n";
    char buf[512];

    TEST("host: HTTP/1.1+ requires the field, HTTP/1.0 may omit it");
    if (read_wire_request(missing11, sizeof(missing11) - 1, buf, sizeof(buf)) == REQ_BAD_HOST &&
        read_wire_request(missing12, sizeof(missing12) - 1, buf, sizeof(buf)) == REQ_BAD_HOST &&
        read_wire_request(missing10, sizeof(missing10) - 1, buf, sizeof(buf)) == (int)(sizeof(missing10) - 1)) PASS();
    else FAIL("Host presence was not distinguished by HTTP minor version");
}

static void t_host_duplicates_rejected(void) {
    static const char duplicate11[] =
        "GET /api/v1/health HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "hOsT: example.com\r\n"
        "\r\n";
    static const char duplicate10[] =
        "GET /api/v1/health HTTP/1.0\r\n"
        "Host: example.com\r\n"
        "Host: other.example\r\n"
        "\r\n";
    static const char invalid10[] =
        "GET /api/v1/health HTTP/1.0\r\n"
        "Host: example.com/evil\r\n"
        "\r\n";
    char buf[512];

    TEST("host: duplicate/invalid field lines rejected even in HTTP/1.0");
    if (read_wire_request(duplicate11, sizeof(duplicate11) - 1, buf, sizeof(buf)) == REQ_BAD_HOST &&
        read_wire_request(duplicate10, sizeof(duplicate10) - 1, buf, sizeof(buf)) == REQ_BAD_HOST &&
        read_wire_request(invalid10, sizeof(invalid10) - 1, buf, sizeof(buf)) == REQ_BAD_HOST) PASS();
    else FAIL("duplicate or invalid Host fields were silently interpreted");
}

static void t_host_valid_values(void) {
    static const char *values[] = {
        "example.com",
        "example.com \t",
        "",
        "example.com:8080",
        "example.com:",
        "example.com:65536",
        "127.0.0.1:8080",
        "999.1.1.1",
        "[::1]",
        "[::1]:8080",
        "[::ffff:192.0.2.1]",
        "[v1.fe80::a+en1]",
        "ex%61mple.com",
        "bad_host.example",
        ".example.com",
        "example.com.",
        "!$&'()*+,;="
    };
    int ok = 1;
    size_t i;

    TEST("host: RFC-valid reg-name/port/IP-literal forms accepted");
    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "GET /api/v1/health HTTP/1.1\r\n"
            "Host: %s\r\n"
            "\r\n", values[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != nw) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("an RFC-valid Host field value was rejected");
}

static void t_host_invalid_values(void) {
    static const char *values[] = {
        "::1",
        "[::1",
        "::1]",
        "[::1]x",
        "[not-an-ip]",
        "[1::2::3]",
        "[fe80::1%25eth0]",
        "[v.]",
        "[v1.]",
        "example.com:abc",
        "example.com:12a",
        "ex%zzmple.com",
        "ex%6",
        "example.com/evil",
        "user@example.com",
        "example .com",
        "b\xC3\xBC" "cher.example"
    };
    int ok = 1;
    size_t i;

    TEST("host: malformed reg-name/port/IP-literal forms rejected");
    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "GET /api/v1/health HTTP/1.1\r\n"
            "Host: %s\r\n"
            "\r\n", values[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != REQ_BAD_HOST) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("an invalid Host field value was silently interpreted");
}

static void t_cl_exact_positive(void) {
    static const char body[] = "{\"url\":\"https://github.com\"}";
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Content-Length: 28\r\n"
        "\r\n"
        "{\"url\":\"https://github.com\"}";
    char buf[512];
    size_t header_len = (size_t)(strstr(wire, "\r\n\r\n") - wire) + 4;
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("content-length: exact valid request reads whole body");
    if (rc == (int)(sizeof(wire) - 1) && strcmp(buf + header_len, body) == 0) PASS();
    else FAIL("valid body was not preserved exactly");
}

static void t_cl_ows_positive(void) {
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "content-length:   2 \t\r\n"
        "\r\n"
        "{}";
    char buf[512];
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("content-length: lowercase name and outer OWS valid");
    if (rc == (int)(sizeof(wire) - 1)) PASS();
    else FAIL("RFC-permitted outer whitespace was rejected");
}

static void t_cl_boundary_is_exact(void) {
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 1\r\n"
        "\r\n"
        "{\"url\":\"https://github.com\"}";
    char buf[512];
    size_t header_len = (size_t)(strstr(wire, "\r\n\r\n") - wire) + 4;
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("content-length: bytes past declared length are excluded");
    if (rc == (int)(header_len + 1) && buf[header_len] == '{' &&
        buf[header_len + 1] == '\0') PASS();
    else FAIL("reader consumed beyond the declared body");
}

static void t_cl_invalid_forms(void) {
    static const char *bad[] = { "1x", "+1", "-1", "1 2", "1,1", "", " \t" };
    int ok = 1;
    size_t i;

    TEST("content-length: non-digit/sign/suffix forms rejected");
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "POST /api/v1/scan/url HTTP/1.1\r\n"
            "Host: x\r\n"
            "Content-Length: %s\r\n"
            "\r\n"
            "{}", bad[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != REQ_BAD_CONTENT_LENGTH) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("an invalid field value was silently interpreted");
}

static void t_cl_duplicates_rejected(void) {
    static const char wire_identical[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 2\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "{}";
    static const char wire_conflict[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 1\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "{}";
    char buf[512];

    TEST("content-length: duplicate field lines rejected");
    if (read_wire_request(wire_identical, sizeof(wire_identical) - 1, buf, sizeof(buf)) == REQ_BAD_CONTENT_LENGTH &&
        read_wire_request(wire_conflict, sizeof(wire_conflict) - 1, buf, sizeof(buf)) == REQ_BAD_CONTENT_LENGTH) PASS();
    else FAIL("duplicate framing was silently interpreted");
}

static void t_cl_decimal_boundaries(void) {
    size_t out = 0;
    int leading_ok, cap_ok, over_cap;

    TEST("content-length: leading zeros and cap boundary exact");
    leading_ok = parse_content_length_value("000000000000000000000000002", 27, &out) == 0 && out == 2;
    cap_ok = parse_content_length_value("65536", 5, &out) == 0 && out == (size_t)MAX_BODY;
    over_cap = parse_content_length_value("65537", 5, &out) == 1;
    if (leading_ok && cap_ok && over_cap) PASS();
    else FAIL("decimal boundary was truncated or misclassified");
}

static void t_cl_incomplete_rejected(void) {
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "{}";
    char buf[512];

    TEST("content-length: EOF before declared length rejected");
    if (read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf)) == REQ_INCOMPLETE_BODY) PASS();
    else FAIL("a short body was treated as complete");
}

static void t_cl_oversize_no_width_truncation(void) {
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 999999999999999999999999999\r\n"
        "\r\n"
        "{}";
    char buf[512];

    TEST("content-length: huge decimal cannot wrap into range");
    if (read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf)) == REQ_TOO_LARGE) PASS();
    else FAIL("a huge decimal was truncated or accepted");
}

static void t_cl_similar_header_not_framing(void) {
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "X-Content-Length: 1\r\n"
        "\r\n"
        "{}";
    char buf[512];
    size_t header_len = (size_t)(strstr(wire, "\r\n\r\n") - wire) + 4;
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("content-length: X-Content-Length is not framing");
    if (rc == (int)header_len && buf[header_len] == '\0') PASS();
    else FAIL("similarly named header controlled the body length");
}

static void t_te_chunked_decodes_body(void) {
    static const char body[] = "{\"url\":\"https://github.com\"}";
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "tRaNsFeR-EnCoDiNg:  cHuNkEd \t\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    char buf[512];
    size_t header_len = (size_t)(strstr(wire, "\r\n\r\n") - wire) + 4;
    size_t body_len = sizeof(body) - 1;
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("transfer-encoding: chunked body is decoded exactly");
    if (rc == (int)(header_len + body_len) &&
        memcmp(buf + header_len, body, body_len) == 0 &&
        buf[header_len + body_len] == '\0') PASS();
    else FAIL("chunked wire format reached the JSON parser");
}

static void t_te_chunked_split_extensions_trailers(void) {
    static const char body[] = "{\"url\":\"https://github.com\"}";
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "5\r\n"
        "{\"url\r\n"
        "17;ignored=yes\r\n"
        "\":\"https://github.com\"}\r\n"
        "000;last=yes\r\n"
        "X-Trailer: discarded\r\n"
        "\r\n";
    char buf[512];
    size_t header_len = (size_t)(strstr(wire, "\r\n\r\n") - wire) + 4;
    size_t body_len = sizeof(body) - 1;
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("transfer-encoding: split chunks/extensions/trailers decode");
    if (rc == (int)(header_len + body_len) &&
        memcmp(buf + header_len, body, body_len) == 0) PASS();
    else FAIL("valid split chunked body was not reassembled");
}

static void t_te_overrides_content_length(void) {
    static const char body[] = "{\"url\":\"https://github.com\"}";
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 65537\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    char buf[512];
    size_t header_len = (size_t)(strstr(wire, "\r\n\r\n") - wire) + 4;
    size_t body_len = sizeof(body) - 1;
    int rc = read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf));

    TEST("transfer-encoding: chunked overrides even overlarge CL");
    if (rc == (int)(header_len + body_len) &&
        memcmp(buf + header_len, body, body_len) == 0) PASS();
    else FAIL("Content-Length displaced Transfer-Encoding framing");
}

static void t_te_unsupported_codings_rejected(void) {
    static const char *values[] = { "gzip, chunked", "identity, chunked" };
    int ok = 1;
    size_t i;

    TEST("transfer-encoding: unsupported codings rejected with 501 family");
    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "POST /api/v1/scan/url HTTP/1.1\r\n"
            "Host: x\r\n"
            "Transfer-Encoding: %s\r\n"
            "\r\n"
            "0\r\n\r\n", values[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != REQ_UNSUPPORTED_TRANSFER_ENCODING) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("an unsupported transfer coding was interpreted");
}

static int
te_value_classification(const char *value) {
    char wire[768];
    char buf[512];
    int nw = snprintf(wire, sizeof(wire),
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: %s\r\n"
        "\r\n"
        "0\r\n\r\n", value);

    if (nw < 0 || (size_t)nw >= sizeof(wire)) return 0;
    return read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
}

static void t_te_parameter_syntax_classification(void) {
    static const char *unsupported_values[] = {
        "gzip; q=0.5, chunked",
        "x-coding; q=\"\", chunked",
        "x-coding; q=\"a,b\", chunked",
        "x-coding; q=\"a" "\\" "\",b\", chunked",
        "x-coding ; q = 0.5 , chunked",
        "x-coding;\tq=\"a\tb\", chunked",
        "x-coding; q=\"a\\zb\"; x=y, chunked",
        "X-Coding; Q=0.5, Chunked"
    };
    static const char *malformed_values[] = {
        "x-coding;, chunked",
        "x-coding; q, chunked",
        "x-coding; q=, chunked",
        "x-coding; q==x, chunked",
        "x-coding; q=a b, chunked",
        "x-coding; q=a\tb, chunked",
        "x-coding; q=\"abc, chunked",
        "x-coding; q=\"abc\\, chunked",
        "x-coding; q=\"a\"b, chunked",
        "x-coding;;q=x, chunked",
        "x-coding; q@=x, chunked"
    };
    int ok = 1;
    size_t i;

    TEST("transfer-encoding: parameter grammar controls 400/501 split");
    for (i = 0; i < sizeof(unsupported_values) / sizeof(unsupported_values[0]); i++) {
        if (te_value_classification(unsupported_values[i]) != REQ_UNSUPPORTED_TRANSFER_ENCODING) {
            ok = 0;
            break;
        }
    }
    if (ok) {
        for (i = 0; i < sizeof(malformed_values) / sizeof(malformed_values[0]); i++) {
            if (te_value_classification(malformed_values[i]) != REQ_BAD_TRANSFER_ENCODING) {
                ok = 0;
                break;
            }
        }
    }
    if (ok) PASS();
    else FAIL("a transfer-coding parameter crossed the malformed/unsupported boundary");
}

static void t_te_invalid_codings_rejected(void) {
    static const char wire_nonfinal[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked, gzip\r\n"
        "\r\n"
        "0\r\n\r\n";
    static const char wire_duplicate[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n\r\n";
    static const char wire_params[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked;ext=yes\r\n"
        "\r\n"
        "0\r\n\r\n";
    static const char wire_empty[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: \t\r\n"
        "\r\n"
        "0\r\n\r\n";
    static const char wire_gzip_only[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: gzip\r\n"
        "\r\n"
        "0\r\n\r\n";
    char buf[512];

    TEST("transfer-encoding: impossible/malformed coding lists rejected");
    if (read_wire_request(wire_nonfinal, sizeof(wire_nonfinal) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_duplicate, sizeof(wire_duplicate) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_params, sizeof(wire_params) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_empty, sizeof(wire_empty) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_gzip_only, sizeof(wire_gzip_only) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING) PASS();
    else FAIL("an invalid Transfer-Encoding was silently interpreted");
}

static void t_te_bad_chunk_framing_rejected(void) {
    static const char wire_bad_size[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "ZZ\r\n{}\r\n0\r\n\r\n";
    static const char wire_bad_data_end[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "2\r\n{}XX0\r\n\r\n";
    static const char wire_bare_lf[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "2\n{}\r\n0\r\n\r\n";
    char buf[512];

    TEST("transfer-encoding: malformed chunk framing rejected");
    if (read_wire_request(wire_bad_size, sizeof(wire_bad_size) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_bad_data_end, sizeof(wire_bad_data_end) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_bare_lf, sizeof(wire_bare_lf) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING) PASS();
    else FAIL("malformed chunk bytes were silently reinterpreted");
}

static void t_te_malformed_trailer_rejected(void) {
    static const char *trailer_lines[] = {
        "Garbage\r\n",
        "X-Trailer : discarded\r\n",
        " X-Trailer: discarded\r\n",
        "X-Trailer: a\vb\r\n"
    };
    int ok = 1;
    size_t i;

    TEST("transfer-encoding: malformed trailer field rejected");
    for (i = 0; i < sizeof(trailer_lines) / sizeof(trailer_lines[0]); i++) {
        char wire[512];
        char buf[512];
        int nw = snprintf(wire, sizeof(wire),
            "POST /api/v1/scan/url HTTP/1.1\r\n"
            "Host: x\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "2\r\n{}\r\n"
            "0\r\n"
            "%s"
            "\r\n", trailer_lines[i]);
        int rc;
        if (nw < 0 || (size_t)nw >= sizeof(wire)) { ok = 0; break; }
        rc = read_wire_request(wire, (size_t)nw, buf, sizeof(buf));
        if (rc != REQ_BAD_HEADER_SYNTAX) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("a malformed trailer field was silently discarded");
}

static void t_te_incomplete_chunk_rejected(void) {
    static const char wire_short_data[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url";
    static const char wire_short_trailer[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n"
        "X-Trailer: no-end\r\n";
    char buf[512];

    TEST("transfer-encoding: EOF before complete chunked body rejected");
    if (read_wire_request(wire_short_data, sizeof(wire_short_data) - 1, buf, sizeof(buf)) == REQ_INCOMPLETE_BODY &&
        read_wire_request(wire_short_trailer, sizeof(wire_short_trailer) - 1, buf, sizeof(buf)) == REQ_INCOMPLETE_BODY) PASS();
    else FAIL("a partial chunked stream was treated as complete");
}

static void t_te_chunk_cap(void) {
    static const char wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "10001\r\n"
        "x";
    static const char wire_huge[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\r\n"
        "x";
    static const char wire_bad_ext[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "10001;x \r\n"
        "x";
    char buf[512];

    TEST("transfer-encoding: chunk over decoded body cap rejected");
    if (read_wire_request(wire, sizeof(wire) - 1, buf, sizeof(buf)) == REQ_TOO_LARGE &&
        read_wire_request(wire_huge, sizeof(wire_huge) - 1, buf, sizeof(buf)) == REQ_TOO_LARGE &&
        read_wire_request(wire_bad_ext, sizeof(wire_bad_ext) - 1, buf, sizeof(buf)) == REQ_TOO_LARGE) PASS();
    else FAIL("an over-cap chunk size was accepted");
}

static void t_http10_transfer_encoding_is_faulty(void) {
    static const char wire_chunked[] =
        "POST /api/v1/scan/url HTTP/1.0\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    static const char wire_gzip_chunked[] =
        "POST /api/v1/scan/url HTTP/1.0\r\n"
        "Transfer-Encoding: gzip, chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    static const char wire_te_cl[] =
        "POST /api/v1/scan/url HTTP/1.0\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 28\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    static const char wire_cl[] =
        "POST /api/v1/scan/url HTTP/1.0\r\n"
        "Content-Length: 28\r\n"
        "\r\n"
        "{\"url\":\"https://github.com\"}";
    static const char body[] = "{\"url\":\"https://github.com\"}";
    char buf[512];
    size_t cl_header_len = (size_t)(strstr(wire_cl, "\r\n\r\n") - wire_cl) + 4;
    int cl_rc;

    TEST("http/1.0: any transfer-encoding is faulty framing");
    cl_rc = read_wire_request(wire_cl, sizeof(wire_cl) - 1, buf, sizeof(buf));
    if (cl_rc == (int)(cl_header_len + sizeof(body) - 1) &&
        memcmp(buf + cl_header_len, body, sizeof(body) - 1) == 0 &&
        read_wire_request(wire_chunked, sizeof(wire_chunked) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_gzip_chunked, sizeof(wire_gzip_chunked) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING &&
        read_wire_request(wire_te_cl, sizeof(wire_te_cl) - 1, buf, sizeof(buf)) == REQ_BAD_TRANSFER_ENCODING) PASS();
    else FAIL("HTTP/1.0 transfer-encoding was interpreted as valid framing");
}


/* Structural matrix coverage for request framing. The expected result is
 * derived from the already-fixed individual contracts rather than from the
 * implementation's if/else order: a complete head must first fit the header
 * cap and field grammar, Host semantics are validated before framing,
 * HTTP/1.0 rejects any Transfer-Encoding, otherwise TE precedes CL, and only
 * in TE's absence does CL determine the body extent. Each generated wire is
 * still executed through the real socketpair reader; the matrix only decides
 * which inputs exist and which fixed outcome they must produce. */
typedef enum {
    MV_10 = 0,
    MV_11 = 1,
    MV_12 = 2
} MatrixVersion;

typedef enum {
    MH_VALID = 0,
    MH_ABSENT = 1,
    MH_DUPLICATE = 2,
    MH_INVALID = 3
} MatrixHost;

typedef enum {
    MTE_NONE = 0,
    MTE_CHUNKED = 1,
    MTE_UNSUPPORTED = 2,
    MTE_NONFINAL = 3,
    MTE_GZIP_ONLY = 4,
    MTE_EMPTY = 5,
    MTE_PARAMS = 6,
    MTE_DUPLICATE = 7,
    MTE_FIELDS_UNSUPPORTED = 8,
    MTE_FIELDS_NONFINAL = 9,
    MTE_EMPTY_ELEMENT = 10,
    MTE_TRAILING_COMMA = 11
} MatrixTE;

typedef enum {
    MCL_NONE = 0,
    MCL_VALID = 1,
    MCL_DUPLICATE = 2,
    MCL_INVALID = 3,
    MCL_OVER = 4,
    MCL_ZERO = 5,
    MCL_LEADING_ZEROS = 6,
    MCL_DUP_CONFLICT = 7
} MatrixCL;

typedef enum {
    MHS_CLEAN = 0,
    MHS_MALFORMED = 1,
    MHS_OVERCAP = 2,
    MHS_EXACT_CAP = 3
} MatrixHeadShape;

typedef enum {
    MCW_VALID = 0,
    MCW_MALFORMED = 1,
    MCW_INCOMPLETE = 2
} MatrixChunkWire;

typedef struct {
    MatrixVersion version;
    MatrixHost host;
    MatrixTE te;
    MatrixCL cl;
    MatrixHeadShape shape;
    MatrixChunkWire chunk_wire;
    int expected;
    int got;
} MatrixMismatch;

static const char matrix_body[] = "{\"url\":\"https://github.com\"}";
static const char *const matrix_version_names[] = { "HTTP/1.0", "HTTP/1.1", "HTTP/1.2" };
static const char *const matrix_host_names[] = { "valid", "absent", "duplicate", "invalid" };
static const char *const matrix_te_names[] = {
    "none", "chunked", "gzip,chunked", "chunked,gzip",
    "gzip-only", "empty", "chunked-params", "duplicate-chunked",
    "fields-gzip-then-chunked", "fields-chunked-then-gzip",
    "empty-element", "trailing-comma"
};
static const char *const matrix_cl_names[] = {
    "none", "valid", "duplicate", "invalid", "over-cap",
    "zero", "leading-zeros", "conflicting-duplicate"
};
static const char *const matrix_shape_names[] = {
    "clean", "malformed-field", "over-cap", "exact-cap"
};
static const char *const matrix_chunk_names[] = { "valid", "malformed", "incomplete" };

static int
matrix_append_mem(char *wire, size_t cap, size_t *len, const char *text, size_t text_len) {
    if (*len >= cap || text_len > cap - 1 - *len) return 0;
    memcpy(wire + *len, text, text_len);
    *len += text_len;
    wire[*len] = '\0';
    return 1;
}

static int
matrix_append(char *wire, size_t cap, size_t *len, const char *text) {
    return matrix_append_mem(wire, cap, len, text, strlen(text));
}

static int
matrix_appendf(char *wire, size_t cap, size_t *len, const char *fmt, ...) {
    va_list ap;
    int n;

    if (*len >= cap) return 0;
    va_start(ap, fmt);
    n = vsnprintf(wire + *len, cap - *len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *len) return 0;
    *len += (size_t)n;
    return 1;
}

static int
build_matrix_wire(char *wire, size_t cap,
                  MatrixVersion version, MatrixHost host,
                  MatrixTE te, MatrixCL cl,
                  MatrixHeadShape shape, MatrixChunkWire chunk_wire,
                  size_t *header_len) {
    static const int minors[] = { 0, 1, 2 };
    size_t len = 0;
    size_t body_len = sizeof(matrix_body) - 1;

    wire[0] = '\0';
    if (!matrix_appendf(wire, cap, &len,
                        "POST /api/v1/scan/url HTTP/1.%d\r\n", minors[version]))
        return 0;

    if (host == MH_VALID) {
        if (!matrix_append(wire, cap, &len, "Host: x\r\n")) return 0;
    } else if (host == MH_DUPLICATE) {
        if (!matrix_append(wire, cap, &len, "Host: x\r\nHost: x\r\n")) return 0;
    } else if (host == MH_INVALID) {
        if (!matrix_append(wire, cap, &len, "Host: bad/host\r\n")) return 0;
    }

    if (te == MTE_CHUNKED) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: chunked\r\n")) return 0;
    } else if (te == MTE_UNSUPPORTED) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: gzip, chunked\r\n")) return 0;
    } else if (te == MTE_NONFINAL) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: chunked, gzip\r\n")) return 0;
    } else if (te == MTE_GZIP_ONLY) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: gzip\r\n")) return 0;
    } else if (te == MTE_EMPTY) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding:\r\n")) return 0;
    } else if (te == MTE_PARAMS) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: chunked;ext=yes\r\n")) return 0;
    } else if (te == MTE_DUPLICATE) {
        if (!matrix_append(wire, cap, &len,
                           "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"))
            return 0;
    } else if (te == MTE_FIELDS_UNSUPPORTED) {
        if (!matrix_append(wire, cap, &len,
                           "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n"))
            return 0;
    } else if (te == MTE_FIELDS_NONFINAL) {
        if (!matrix_append(wire, cap, &len,
                           "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n"))
            return 0;
    } else if (te == MTE_EMPTY_ELEMENT) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: gzip,, chunked\r\n")) return 0;
    } else if (te == MTE_TRAILING_COMMA) {
        if (!matrix_append(wire, cap, &len, "Transfer-Encoding: chunked,\r\n")) return 0;
    }

    if (cl == MCL_VALID) {
        if (!matrix_appendf(wire, cap, &len, "Content-Length: %zu\r\n", body_len)) return 0;
    } else if (cl == MCL_DUPLICATE) {
        if (!matrix_appendf(wire, cap, &len,
                            "Content-Length: %zu\r\nContent-Length: %zu\r\n",
                            body_len, body_len))
            return 0;
    } else if (cl == MCL_INVALID) {
        if (!matrix_append(wire, cap, &len, "Content-Length: 1x\r\n")) return 0;
    } else if (cl == MCL_OVER) {
        if (!matrix_appendf(wire, cap, &len, "Content-Length: %zu\r\n",
                            (size_t)MAX_BODY + 1))
            return 0;
    } else if (cl == MCL_ZERO) {
        if (!matrix_append(wire, cap, &len, "Content-Length: 0\r\n")) return 0;
    } else if (cl == MCL_LEADING_ZEROS) {
        if (!matrix_appendf(wire, cap, &len, "Content-Length: 000%zu\r\n", body_len)) return 0;
    } else if (cl == MCL_DUP_CONFLICT) {
        if (!matrix_appendf(wire, cap, &len,
                            "Content-Length: %zu\r\nContent-Length: %zu\r\n",
                            body_len, body_len + 1))
            return 0;
    }

    if (shape == MHS_MALFORMED) {
        if (!matrix_append(wire, cap, &len, "X-Matrix-Bad : yes\r\n")) return 0;
    } else if (shape == MHS_OVERCAP) {
        if (!matrix_append(wire, cap, &len, "X-Matrix-Pad: ")) return 0;
        if (len >= cap || (size_t)MAX_HEADER > cap - 1 - len) return 0;
        memset(wire + len, 'a', (size_t)MAX_HEADER);
        len += (size_t)MAX_HEADER;
        wire[len] = '\0';
        if (!matrix_append(wire, cap, &len, "\r\n")) return 0;
    } else if (shape == MHS_EXACT_CAP) {
        static const char pad_prefix[] = "X-Matrix-Pad: ";
        size_t fixed_suffix = 4;  /* padding line CRLF plus the header terminator */
        size_t pad_len;

        if ((size_t)MAX_HEADER < len + sizeof(pad_prefix) - 1 + fixed_suffix) return 0;
        pad_len = (size_t)MAX_HEADER - len - (sizeof(pad_prefix) - 1) - fixed_suffix;
        if (!matrix_append_mem(wire, cap, &len, pad_prefix, sizeof(pad_prefix) - 1)) return 0;
        if (len >= cap || pad_len > cap - 1 - len) return 0;
        memset(wire + len, 'a', pad_len);
        len += pad_len;
        wire[len] = '\0';
        if (!matrix_append(wire, cap, &len, "\r\n")) return 0;
    }

    if (!matrix_append(wire, cap, &len, "\r\n")) return 0;
    /* The shape axis is an independent precondition, not something inferred
     * from the server's response: exact means exactly MAX_HEADER including
     * the terminator, and over-cap means at least one byte beyond it. */
    if (shape == MHS_EXACT_CAP && len != (size_t)MAX_HEADER) return 0;
    if (shape == MHS_OVERCAP && len <= (size_t)MAX_HEADER) return 0;
    if ((shape == MHS_CLEAN || shape == MHS_MALFORMED) && len > (size_t)MAX_HEADER) return 0;
    *header_len = len;

    if (te != MTE_NONE) {
        if (chunk_wire == MCW_VALID) {
            if (!matrix_appendf(wire, cap, &len, "%zx\r\n", body_len) ||
                !matrix_append_mem(wire, cap, &len, matrix_body, body_len) ||
                !matrix_append(wire, cap, &len, "\r\n0\r\n\r\n"))
                return 0;
        } else if (chunk_wire == MCW_MALFORMED) {
            if (!matrix_append(wire, cap, &len, "ZZ\r\n") ||
                !matrix_append_mem(wire, cap, &len, matrix_body, body_len) ||
                !matrix_append(wire, cap, &len, "\r\n0\r\n\r\n"))
                return 0;
        } else {
            if (!matrix_appendf(wire, cap, &len, "%zx\r\n", body_len) ||
                !matrix_append_mem(wire, cap, &len, matrix_body, 5))
                return 0;
        }
    } else {
        /* Even a byte-for-byte JSON body is not part of the request when no
         * framing field exists; CL-framed cases declare exactly this length. */
        if (!matrix_append_mem(wire, cap, &len, matrix_body, body_len)) return 0;
    }
    return 1;
}

/* Return the fixed negative REQ_* outcome, or 1 for a request that must be
 * framed successfully. Positive outcomes are length-checked by the caller so
 * a correct status cannot hide a wrong body extent. */
static int
matrix_expected_status(MatrixVersion version, MatrixHost host,
                       MatrixTE te, MatrixCL cl,
                       MatrixHeadShape shape, MatrixChunkWire chunk_wire) {
    int minor = version == MV_10 ? 0 : 1;

    if (shape == MHS_OVERCAP) return REQ_HEADER_TOO_LARGE;
    if (shape == MHS_MALFORMED) return REQ_BAD_HEADER_SYNTAX;
    if (host == MH_DUPLICATE || host == MH_INVALID) return REQ_BAD_HOST;
    if (host == MH_ABSENT && minor >= 1) return REQ_BAD_HOST;

    if (minor == 0 && te != MTE_NONE) return REQ_BAD_TRANSFER_ENCODING;

    if (te == MTE_CHUNKED) {
        if (chunk_wire == MCW_MALFORMED) return REQ_BAD_TRANSFER_ENCODING;
        if (chunk_wire == MCW_INCOMPLETE) return REQ_INCOMPLETE_BODY;
        return 1;
    }
    if (te == MTE_UNSUPPORTED || te == MTE_FIELDS_UNSUPPORTED)
        return REQ_UNSUPPORTED_TRANSFER_ENCODING;
    if (te != MTE_NONE) return REQ_BAD_TRANSFER_ENCODING;

    if (cl == MCL_NONE || cl == MCL_VALID || cl == MCL_ZERO ||
        cl == MCL_LEADING_ZEROS) return 1;
    if (cl == MCL_OVER) return REQ_TOO_LARGE;
    return REQ_BAD_CONTENT_LENGTH;
}

static int
run_matrix_case(MatrixVersion version, MatrixHost host,
                MatrixTE te, MatrixCL cl,
                MatrixHeadShape shape, MatrixChunkWire chunk_wire,
                int *got) {
    static char wire[MAX_HEADER + 4096];
    static char buf[MAX_REQUEST + 1];
    size_t header_len = 0;
    size_t body_len = 0;
    size_t logical_len;
    int expected;
    int rc;

    if (!build_matrix_wire(wire, sizeof(wire), version, host, te, cl,
                           shape, chunk_wire, &header_len)) {
        *got = -999;
        return 0;
    }
    expected = matrix_expected_status(version, host, te, cl, shape, chunk_wire);
    rc = read_wire_request(wire, strlen(wire), buf, sizeof(buf));
    *got = rc;
    if (expected <= 0) return rc == expected;
    if (te == MTE_CHUNKED || cl == MCL_VALID || cl == MCL_LEADING_ZEROS)
        body_len = sizeof(matrix_body) - 1;
    logical_len = header_len + body_len;
    if (rc != (int)logical_len) return 0;
    if (body_len > 0 && memcmp(buf + header_len, matrix_body, body_len) != 0) return 0;
    return buf[logical_len] == '\0';
}

static size_t
run_matrix_group(MatrixHeadShape shape, MatrixChunkWire chunk_wire,
                 size_t expected_cases, MatrixMismatch *first) {
    size_t cases = 0;
    size_t mismatches = 0;
    int version;
    int host;
    int te;
    int cl;

    memset(first, 0, sizeof(*first));
    for (version = 0; version < 3; version++) {
        for (host = 0; host < 4; host++) {
            for (te = 0; te < 12; te++) {
                for (cl = 0; cl < 8; cl++) {
                    int got = 0;
                    cases++;
                    if (!run_matrix_case((MatrixVersion)version, (MatrixHost)host,
                                         (MatrixTE)te, (MatrixCL)cl,
                                         shape, chunk_wire, &got)) {
                        if (mismatches == 0) {
                            first->version = (MatrixVersion)version;
                            first->host = (MatrixHost)host;
                            first->te = (MatrixTE)te;
                            first->cl = (MatrixCL)cl;
                            first->shape = shape;
                            first->chunk_wire = chunk_wire;
                            first->expected = matrix_expected_status(first->version, first->host,
                                                                     first->te, first->cl,
                                                                     shape, chunk_wire);
                            first->got = got;
                        }
                        mismatches++;
                    }
                }
            }
        }
    }
    if (cases != expected_cases) mismatches++;
    return mismatches;
}

static void
print_matrix_mismatch(const MatrixMismatch *m, size_t mismatches) {
    printf("    first mismatch (%zu total): %s host=%s te=%s cl=%s shape=%s chunk=%s expected=%d got=%d\n",
           mismatches,
           matrix_version_names[m->version], matrix_host_names[m->host],
           matrix_te_names[m->te], matrix_cl_names[m->cl],
           matrix_shape_names[m->shape], matrix_chunk_names[m->chunk_wire],
           m->expected, m->got);
}

static void t_framing_core_matrix(void) {
    MatrixMismatch first;
    size_t mismatches;

    TEST("framing matrix: version x host x TE x CL (1152 cases)");
    mismatches = run_matrix_group(MHS_CLEAN, MCW_VALID, 1152, &first);
    if (mismatches == 0) PASS();
    else {
        FAIL("at least one framing combination diverged from the fixed table");
        print_matrix_mismatch(&first, mismatches);
    }
}

static void t_framing_head_precedence_matrix(void) {
    MatrixMismatch first_bad;
    MatrixMismatch first_cap;
    MatrixMismatch first_exact;
    size_t bad_mismatches;
    size_t cap_mismatches;
    size_t exact_mismatches;

    TEST("framing matrix: malformed/cap boundary head precedence (3456 cases)");
    bad_mismatches = run_matrix_group(MHS_MALFORMED, MCW_VALID, 1152, &first_bad);
    cap_mismatches = run_matrix_group(MHS_OVERCAP, MCW_VALID, 1152, &first_cap);
    exact_mismatches = run_matrix_group(MHS_EXACT_CAP, MCW_VALID, 1152, &first_exact);
    if (bad_mismatches == 0 && cap_mismatches == 0 && exact_mismatches == 0) PASS();
    else {
        FAIL("head validation did not precede framing uniformly");
        if (bad_mismatches != 0) print_matrix_mismatch(&first_bad, bad_mismatches);
        if (cap_mismatches != 0) print_matrix_mismatch(&first_cap, cap_mismatches);
        if (exact_mismatches != 0) print_matrix_mismatch(&first_exact, exact_mismatches);
    }
}

/* Valid chunked wires are already fully crossed in the 4,608 core/head
 * cases above. Only malformed and incomplete wires are repeated across the
 * validation axes here: a valid body cannot distinguish whether head/Host
 * validation truly preceded decoding, while these two cannot produce the
 * same outcome if the order is wrong. */
static void t_framing_chunk_wire_matrix(void) {
    size_t cases = 0;
    size_t mismatches = 0;
    MatrixMismatch first;
    int version;
    int host;
    int shape;
    int cl;
    int chunk_wire;

    TEST("framing matrix: malformed/incomplete chunk precedence (768 cases)");
    memset(&first, 0, sizeof(first));
    for (version = 0; version < 3; version++) {
        for (host = 0; host < 4; host++) {
            for (shape = 0; shape < 4; shape++) {
                for (cl = 0; cl < 8; cl++) {
                    for (chunk_wire = 1; chunk_wire < 3; chunk_wire++) {
                        int got = 0;
                        cases++;
                        if (!run_matrix_case((MatrixVersion)version, (MatrixHost)host,
                                             MTE_CHUNKED, (MatrixCL)cl,
                                             (MatrixHeadShape)shape,
                                             (MatrixChunkWire)chunk_wire,
                                             &got)) {
                            if (mismatches == 0) {
                                first.version = (MatrixVersion)version;
                                first.host = (MatrixHost)host;
                                first.te = MTE_CHUNKED;
                                first.cl = (MatrixCL)cl;
                                first.shape = (MatrixHeadShape)shape;
                                first.chunk_wire = (MatrixChunkWire)chunk_wire;
                                first.expected = matrix_expected_status(first.version, first.host,
                                                                        first.te, first.cl,
                                                                        first.shape,
                                                                        first.chunk_wire);
                                first.got = got;
                            }
                            mismatches++;
                        }
                    }
                }
            }
        }
    }
    if (cases == 768 && mismatches == 0) PASS();
    else {
        FAIL("chunk wire state did not keep the fixed validation/framing priority");
        print_matrix_mismatch(&first, mismatches + (cases == 768 ? 0 : 1));
    }
}

/* ---------------- read segmentation property tests ----------------
 *
 * The matrix above fixes what each complete wire image means. These tests fix
 * the orthogonal stream property: the meaning must not depend on how many of
 * those bytes a single read(2) happens to return. A bulk writer provides the
 * reference interpretation. Scripted reads then force exact segment boundaries
 * while the bytes themselves still traverse a socketpair. Small images use an
 * exhaustive single-cut sweep plus CRLF-boundary, byte-wise, and deterministic
 * random multi-cut patterns. Large cap images use structural focus windows and
 * random multi-cut patterns rather than a quadratic/exhaustive sweep. */
typedef struct {
    const char *name;
    unsigned char *wire;
    size_t len;
    size_t header_len;
    size_t focus[4];
    size_t focus_count;
    int expected_rc;       /* negative REQ_* value, or 1 for any positive */
    size_t expected_len;   /* logical positive length when expected_rc is 1 */
} SegCase;

typedef struct {
    int write_fd;
    const unsigned char *wire;
    size_t len;
} BulkWriterArgs;

static void *
bulk_writer_thread(void *argp) {
    BulkWriterArgs *arg = (BulkWriterArgs *)argp;
    size_t off = 0;

    while (off < arg->len) {
        ssize_t n = write(arg->write_fd, arg->wire + off, arg->len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
    shutdown(arg->write_fd, SHUT_WR);
    return NULL;
}

/* Reference read: the whole finite wire image is offered by one writer as
 * coalesced as the stream socket allows. The read end is closed before joining
 * so an early rejection cannot leave the writer blocked on unread body bytes. */
static int
read_bulk_wire_request(const unsigned char *wire, size_t wire_len,
                       char *buf, size_t cap, RequestLine *request_line) {
    int sv[2];
    pthread_t writer;
    BulkWriterArgs args;
    int rc;
    size_t body_offset;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -999;
    args.write_fd = sv[0];
    args.wire = wire;
    args.len = wire_len;
    g_scripted_read.active = 0;
    if (pthread_create(&writer, NULL, bulk_writer_thread, &args) != 0) {
        close(sv[0]);
        close(sv[1]);
        return -999;
    }
    rc = read_request(sv[1], buf, cap, request_line, &body_offset);
    close(sv[1]);
    pthread_join(writer, NULL);
    close(sv[0]);
    return rc;
}

/* Run one forced segmentation. `cuts` are absolute byte positions at which a
 * read must end. Positions are sorted, unique, and inside (0, len); the
 * interposer keeps those boundaries exactly and adds at most 512-byte read
 * chunks inside very long segments so the demand-driven writer cannot block. */
static int
read_segmented_wire_request(const unsigned char *wire, size_t wire_len,
                            const size_t *cuts, size_t cut_count,
                            char *buf, size_t cap,
                            RequestLine *request_line, int *pump_failed,
                            size_t *read_calls, size_t *max_read) {
    int sv[2];
    int rc;
    size_t body_offset;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -999;
    memset(&g_scripted_read, 0, sizeof(g_scripted_read));
    g_scripted_read.active = 1;
    g_scripted_read.fd = sv[1];
    g_scripted_read.write_fd = sv[0];
    g_scripted_read.wire = wire;
    g_scripted_read.len = wire_len;
    g_scripted_read.cuts = cuts;
    g_scripted_read.cut_count = cut_count;
    rc = read_request(sv[1], buf, cap, request_line, &body_offset);
    *pump_failed = g_scripted_read.pump_failed || g_scripted_read.short_read;
    *read_calls = g_scripted_read.read_calls;
    *max_read = g_scripted_read.max_read;
    g_scripted_read.active = 0;
    close(sv[0]);
    close(sv[1]);
    return rc;
}

static size_t
seg_find_header_end(const unsigned char *wire, size_t len) {
    size_t i;

    for (i = 0; i + 3 < len; i++) {
        if (wire[i] == '\r' && wire[i + 1] == '\n' &&
            wire[i + 2] == '\r' && wire[i + 3] == '\n')
            return i + 4;
    }
    return 0;
}

static void t_body_offset_is_parser_handoff(void) {
    static const char cl_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 12\r\n"
        "\r\n"
        "\0pre\r\n\r\npost";
    static const char te_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "c\r\n"
        "\0pre\r\n\r\npost"
        "\r\n0\r\n\r\n";
    static const char leading_wire[] =
        "\r\nGET /api/v1/health HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";
    static const char early_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n"
        "Content-Length: 12\r\n"
        "\r\n"
        "\0pre\r\n\r\npost";
    const size_t binary_len = 12;
    char buf[512];
    size_t body_offset = 0;
    size_t header_len;
    int rc;
    int ok = 1;

    TEST("body offset: parser handoff exact for binary/chunked shapes");
    header_len = seg_find_header_end((const unsigned char *)cl_wire, sizeof(cl_wire) - 1);
    rc = read_wire_request_offset(cl_wire, sizeof(cl_wire) - 1, buf, sizeof(buf), &body_offset);
    if (header_len == 0 || rc != (int)(header_len + binary_len) ||
        body_offset != header_len ||
        memcmp(buf + body_offset, "\0pre\r\n\r\npost", binary_len) != 0) ok = 0;

    header_len = seg_find_header_end((const unsigned char *)te_wire, sizeof(te_wire) - 1);
    rc = read_wire_request_offset(te_wire, sizeof(te_wire) - 1, buf, sizeof(buf), &body_offset);
    if (header_len == 0 || rc != (int)(header_len + binary_len) ||
        body_offset != header_len ||
        memcmp(buf + body_offset, "\0pre\r\n\r\npost", binary_len) != 0) ok = 0;

    header_len = seg_find_header_end((const unsigned char *)leading_wire, sizeof(leading_wire) - 1);
    rc = read_wire_request_offset(leading_wire, sizeof(leading_wire) - 1, buf, sizeof(buf), &body_offset);
    if (header_len != sizeof(leading_wire) - 1 || rc != (int)header_len ||
        body_offset != header_len) ok = 0;

    header_len = seg_find_header_end((const unsigned char *)early_wire, sizeof(early_wire) - 1);
    rc = read_wire_request_offset(early_wire, sizeof(early_wire) - 1, buf, sizeof(buf), &body_offset);
    if (header_len == 0 || header_len >= sizeof(early_wire) - 1 ||
        rc != (int)header_len || body_offset != header_len ||
        buf[body_offset] != '\0') ok = 0;

    if (ok) PASS();
    else FAIL("the parser-reported body start did not match the wire boundary");
}

static int
seg_append_mem(unsigned char *wire, size_t cap, size_t *len,
               const void *src, size_t n) {
    if (*len > cap || n > cap - *len) return 0;
    memcpy(wire + *len, src, n);
    *len += n;
    return 1;
}

static int
seg_appendf(unsigned char *wire, size_t cap, size_t *len,
            const char *fmt, ...) {
    va_list ap;
    int n;

    if (*len >= cap) return 0;
    va_start(ap, fmt);
    n = vsnprintf((char *)wire + *len, cap - *len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *len) return 0;
    *len += (size_t)n;
    return 1;
}

static int
seg_build_cl_wire(unsigned char *wire, size_t cap, size_t declared,
                  size_t payload_len, size_t *out_len, size_t *header_len) {
    size_t len = 0;

    if (!seg_appendf(wire, cap, &len,
                     "POST /api/v1/scan/url HTTP/1.1\r\n"
                     "Host: x\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n", declared))
        return 0;
    *header_len = len;
    while (payload_len-- > 0) {
        if (!seg_append_mem(wire, cap, &len, "a", 1)) return 0;
    }
    *out_len = len;
    return 1;
}

static int
seg_build_unframed_wire(unsigned char *wire, size_t cap, size_t payload_len,
                        size_t *out_len, size_t *header_len) {
    static const char head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";
    size_t len = 0;

    if (!seg_append_mem(wire, cap, &len, head, sizeof(head) - 1)) return 0;
    *header_len = len;
    while (payload_len-- > 0) {
        if (!seg_append_mem(wire, cap, &len, "a", 1)) return 0;
    }
    *out_len = len;
    return 1;
}

static int
seg_build_chunked_wire(unsigned char *wire, size_t cap, size_t decoded_len,
                       size_t *out_len, size_t *header_len) {
    static const char head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    size_t len = 0;
    size_t left = decoded_len;

    if (!seg_append_mem(wire, cap, &len, head, sizeof(head) - 1)) return 0;
    *header_len = len;
    while (left > 0) {
        size_t part = left > 4096 ? 4096 : left;
        size_t i;
        if (!seg_appendf(wire, cap, &len, "%zx\r\n", part)) return 0;
        for (i = 0; i < part; i++) {
            char c = (char)('a' + (i % 23));
            if (!seg_append_mem(wire, cap, &len, &c, 1)) return 0;
        }
        if (!seg_append_mem(wire, cap, &len, "\r\n", 2)) return 0;
        left -= part;
    }
    if (!seg_append_mem(wire, cap, &len, "0\r\n\r\n", 5)) return 0;
    *out_len = len;
    return 1;
}

static size_t
seg_copy_static(unsigned char *dst, size_t cap, const char *src, size_t n) {
    if (n >= cap) return 0;
    memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}

#define SEG_SMALL_LIMIT 512
#define SEG_FOCUS_RADIUS 12
#define SEG_RANDOM_SMALL 32
#define SEG_RANDOM_LARGE 24
#define SEG_MAX_CUTS (MAX_REQUEST + 1)

static void
seg_add_cut(size_t *cuts, size_t *count, size_t pos, size_t len) {
    size_t i;

    if (pos == 0 || pos >= len) return;
    for (i = 0; i < *count; i++) {
        if (cuts[i] == pos) return;
    }
    cuts[(*count)++] = pos;
}

static void
seg_sort_cuts(size_t *cuts, size_t count) {
    size_t i;

    for (i = 1; i < count; i++) {
        size_t v = cuts[i];
        size_t j = i;
        while (j > 0 && cuts[j - 1] > v) {
            cuts[j] = cuts[j - 1];
            j--;
        }
        cuts[j] = v;
    }
}

static uint32_t
seg_rand32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int
seg_same_request_line(const RequestLine *a, const RequestLine *b) {
    return strcmp(a->method, b->method) == 0 &&
           strcmp(a->path, b->path) == 0 &&
           a->http_minor == b->http_minor;
}

typedef struct {
    size_t comparisons;
    size_t mismatches;
    size_t harness_errors;
    const char *first_case;
    const char *first_pattern;
    size_t first_cut;
    int expected;
    int got;
} SegStats;

static void
seg_record_mismatch(SegStats *stats, const SegCase *sc, const char *pattern,
                    size_t first_cut, int expected, int got) {
    if (stats->mismatches == 0) {
        stats->first_case = sc->name;
        stats->first_pattern = pattern;
        stats->first_cut = first_cut;
        stats->expected = expected;
        stats->got = got;
    }
    stats->mismatches++;
}

static void
seg_run_pattern(const SegCase *sc, const size_t *cuts, size_t cut_count,
                const char *pattern, size_t first_cut,
                const char *refbuf, int refrc, const RequestLine *refrl,
                SegStats *stats) {
    static char buf[MAX_REQUEST + 1];
    RequestLine rl;
    int pump_failed = 0;
    size_t read_calls = 0;
    size_t max_read = 0;
    int rc;

    stats->comparisons++;
    memset(&rl, 0, sizeof(rl));
    rc = read_segmented_wire_request(sc->wire, sc->len, cuts, cut_count,
                                     buf, sizeof(buf), &rl, &pump_failed,
                                     &read_calls, &max_read);
    if (pump_failed || rc == -999) {
        stats->harness_errors++;
        return;
    }
    /* The byte-wise pattern is the extreme precondition this suite claims to
     * test. Verify it independently rather than inferring success from the
     * parser outcome: every positive scripted read really returned one byte. */
    if (strcmp(pattern, "byte-wise-focus") == 0 && sc->len <= 1024 &&
        (max_read != 1 || read_calls < 2)) {
        stats->harness_errors++;
        return;
    }
    if (rc != refrc) {
        seg_record_mismatch(stats, sc, pattern, first_cut, refrc, rc);
        return;
    }
    if (rc > 0) {
        if (memcmp(buf, refbuf, (size_t)rc) != 0 ||
            !seg_same_request_line(&rl, refrl)) {
            seg_record_mismatch(stats, sc, pattern, first_cut, refrc, rc);
        }
    }
}

static void
seg_run_case(const SegCase *sc, SegStats *stats) {
    static char refbuf[MAX_REQUEST + 1];
    static size_t cuts[SEG_MAX_CUTS];
    RequestLine refrl;
    size_t count;
    size_t i;
    int refrc;
    uint32_t rng;
    int random_rounds;
    int round;

    memset(&refrl, 0, sizeof(refrl));
    refrc = read_bulk_wire_request(sc->wire, sc->len, refbuf, sizeof(refbuf), &refrl);
    if (sc->expected_rc == 1) {
        if (refrc != (int)sc->expected_len) {
            stats->harness_errors++;
            return;
        }
    } else if (refrc != sc->expected_rc) {
        stats->harness_errors++;
        return;
    }

    /* Exhaustive one-cut sweep where the image is small enough for that to be
     * the meaningful complete split-point enumeration. */
    if (sc->len <= SEG_SMALL_LIMIT) {
        for (i = 1; i < sc->len; i++) {
            cuts[0] = i;
            seg_run_pattern(sc, cuts, 1, "single-cut", i,
                            refbuf, refrc, &refrl, stats);
        }
    }

    /* CRLF bytes are the grammar-bearing positions for both header termination
     * and chunk framing. Put boundaries before, between, and after every CRLF
     * pair in one multi-cut stream. */
    count = 0;
    for (i = 0; i + 1 < sc->len; i++) {
        if (sc->wire[i] == '\r' && sc->wire[i + 1] == '\n') {
            seg_add_cut(cuts, &count, i, sc->len);
            seg_add_cut(cuts, &count, i + 1, sc->len);
            seg_add_cut(cuts, &count, i + 2, sc->len);
        }
    }
    seg_sort_cuts(cuts, count);
    if (count > 0)
        seg_run_pattern(sc, cuts, count, "crlf-boundaries", count ? cuts[0] : 0,
                        refbuf, refrc, &refrl, stats);

    /* Small images also get the extreme one-byte stream. Large images get the
     * same one-byte resolution in windows around the framing-sensitive focus
     * positions, not through tens of thousands of identical body bytes. */
    count = 0;
    if (sc->len <= 1024) {
        for (i = 1; i < sc->len; i++) seg_add_cut(cuts, &count, i, sc->len);
    } else {
        for (i = 0; i < sc->focus_count; i++) {
            size_t center = sc->focus[i];
            size_t start = center > SEG_FOCUS_RADIUS ? center - SEG_FOCUS_RADIUS : 1;
            size_t end = center + SEG_FOCUS_RADIUS;
            size_t pos;
            if (end >= sc->len) end = sc->len - 1;
            for (pos = start; pos <= end; pos++)
                seg_add_cut(cuts, &count, pos, sc->len);
        }
    }
    seg_sort_cuts(cuts, count);
    if (count > 0)
        seg_run_pattern(sc, cuts, count, "byte-wise-focus", count ? cuts[0] : 0,
                        refbuf, refrc, &refrl, stats);

    /* Deterministic random multi-cut streams cover interactions between cuts
     * that the structural patterns can miss. The seed depends only on the case
     * name length and wire length, so the suite is reproducible. */
    rng = 0x9e3779b9U ^ (uint32_t)sc->len ^ ((uint32_t)strlen(sc->name) << 16);
    random_rounds = sc->len <= SEG_SMALL_LIMIT ? SEG_RANDOM_SMALL : SEG_RANDOM_LARGE;
    for (round = 0; round < random_rounds; round++) {
        size_t wanted = 1 + (size_t)(seg_rand32(&rng) % 8);
        count = 0;
        for (i = 0; i < wanted; i++) {
            size_t pos = 1 + (size_t)(seg_rand32(&rng) % (uint32_t)(sc->len - 1));
            seg_add_cut(cuts, &count, pos, sc->len);
        }
        seg_sort_cuts(cuts, count);
        seg_run_pattern(sc, cuts, count, "random-multicut", count ? cuts[0] : 0,
                        refbuf, refrc, &refrl, stats);
    }
}

static void t_read_segmentation_independence(void) {
    static unsigned char get_simple[256];
    static unsigned char cl_exact[256];
    static unsigned char cl_incomplete[256];
    static unsigned char partial_header[256];
    static unsigned char cl_extra[256];
    static unsigned char cl_duplicate[256];
    static unsigned char unframed_extra[256];
    static unsigned char te_simple[256];
    static unsigned char te_split[320];
    static unsigned char te_bad[256];
    static unsigned char te_incomplete[256];
    static unsigned char te_cl[256];
    static unsigned char te10[256];
    static unsigned char head_nul[256];
    static unsigned char te_trailer_nul[384];
    static unsigned char te_trailer_tab[384];
    static unsigned char te_trailer_boundary_nul[384];
    static unsigned char te_trailer_bare_lf[384];
    static unsigned char te_trailing_garbage[384];
    static unsigned char te_trailing_pipelined[512];
    static unsigned char header_exact[MAX_HEADER + 16];
    static unsigned char header_over[MAX_HEADER + 16];
    static unsigned char cl_cap[MAX_REQUEST + 128];
    static unsigned char cl_cap_short[MAX_REQUEST + 128];
    static unsigned char chunk_cap[MAX_REQUEST + 128];
    static unsigned char chunk_over[MAX_REQUEST + 128];
    SegCase cases[26];
    size_t ncase = 0;
    size_t len;
    size_t header_len;
    size_t i;
    SegStats stats;

    static const char get_wire[] =
        "GET /api/v1/health HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";
    static const char cl_exact_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 28\r\n"
        "\r\n"
        "{\"url\":\"https://github.com\"}";
    static const char cl_incomplete_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "{}";
    static const char partial_header_wire[] =
        "GET /api/v1/health HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r";
    static const char cl_duplicate_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 2\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "{}";
    static const char te_simple_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    static const char te_split_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "5\r\n"
        "{\"url\r\n"
        "17;ignored=yes\r\n"
        "\":\"https://github.com\"}\r\n"
        "000;last=yes\r\n"
        "X-Trailer: discarded\r\n"
        "\r\n";
    static const char te_bad_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "ZZ\r\n"
        "{}\r\n"
        "0\r\n\r\n";
    static const char te_incomplete_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url";
    static const char te_cl_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 65537\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n";
    static const char te10_wire[] =
        "POST /api/v1/scan/url HTTP/1.0\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "0\r\n\r\n";
    static const char head_nul_wire[] =
        "GET /api/v1/he\0"
        "alth HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";
    static const char te_trailer_nul_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "X-Control: va\0"
        "l\r\n"
        "\r\n";
    static const char te_trailer_tab_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "X-Control: va\t"
        "l\r\n"
        "\r\n";
    static const char te_trailer_boundary_nul_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "X-Control: v\r\n"
        "\r\0";
    static const char te_trailer_bare_lf_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "X-Control: v\n"
        "\r\n";
    static const char te_trailing_garbage_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n"
        "X";
    static const char te_trailing_pipelined_wire[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "1c\r\n"
        "{\"url\":\"https://github.com\"}\r\n"
        "0\r\n"
        "\r\n"
        "GET /api/v1/health HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";

#define ADD_STATIC_CASE(field, literal, case_name, expect, explen) do { \
        len = seg_copy_static(field, sizeof(field), (literal), sizeof(literal) - 1); \
        if (len != 0) { \
            cases[ncase].name = (case_name); \
            cases[ncase].wire = field; \
            cases[ncase].len = len; \
            cases[ncase].header_len = seg_find_header_end(field, len); \
            cases[ncase].expected_rc = (expect); \
            cases[ncase].expected_len = (explen); \
            cases[ncase].focus[0] = cases[ncase].header_len; \
            cases[ncase].focus[1] = len; \
            cases[ncase].focus_count = 2; \
            ncase++; \
        } \
    } while (0)

    memset(cases, 0, sizeof(cases));
    ADD_STATIC_CASE(get_simple, get_wire, "get-simple", 1, sizeof(get_wire) - 1);
    ADD_STATIC_CASE(cl_exact, cl_exact_wire, "cl-exact", 1, sizeof(cl_exact_wire) - 1);
    ADD_STATIC_CASE(cl_incomplete, cl_incomplete_wire, "cl-incomplete", REQ_INCOMPLETE_BODY, 0);
    ADD_STATIC_CASE(partial_header, partial_header_wire, "partial-header-eof", REQ_INCOMPLETE_HEADERS, 0);
    ADD_STATIC_CASE(cl_duplicate, cl_duplicate_wire, "cl-duplicate", REQ_BAD_CONTENT_LENGTH, 0);
    ADD_STATIC_CASE(te_simple, te_simple_wire, "te-simple", 1, 0);
    ADD_STATIC_CASE(te_split, te_split_wire, "te-split-trailer", 1, 0);
    ADD_STATIC_CASE(te_bad, te_bad_wire, "te-bad-size", REQ_BAD_TRANSFER_ENCODING, 0);
    ADD_STATIC_CASE(te_incomplete, te_incomplete_wire, "te-incomplete", REQ_INCOMPLETE_BODY, 0);
    ADD_STATIC_CASE(te_cl, te_cl_wire, "te-cl-precedence", 1, 0);
    ADD_STATIC_CASE(te10, te10_wire, "te-http10", REQ_BAD_TRANSFER_ENCODING, 0);
    ADD_STATIC_CASE(head_nul, head_nul_wire, "head-nul-target", REQ_BAD_REQUEST_LINE, 0);
    ADD_STATIC_CASE(te_trailer_nul, te_trailer_nul_wire, "te-trailer-nul-value", REQ_BAD_HEADER_SYNTAX, 0);
    ADD_STATIC_CASE(te_trailer_tab, te_trailer_tab_wire, "te-trailer-tab-value", 1, 0);
    ADD_STATIC_CASE(te_trailer_boundary_nul, te_trailer_boundary_nul_wire,
                    "te-trailer-boundary-nul", REQ_BAD_TRANSFER_ENCODING, 0);
    ADD_STATIC_CASE(te_trailer_bare_lf, te_trailer_bare_lf_wire,
                    "te-trailer-bare-lf", REQ_BAD_TRANSFER_ENCODING, 0);
    ADD_STATIC_CASE(te_trailing_garbage, te_trailing_garbage_wire,
                    "te-trailing-garbage", 1, 0);
    ADD_STATIC_CASE(te_trailing_pipelined, te_trailing_pipelined_wire,
                    "te-trailing-pipelined", 1, 0);
#undef ADD_STATIC_CASE

    /* The chunked positive logical length is the header plus the 28 decoded
     * JSON bytes, not the longer encoded wire length. */
    for (i = 0; i < ncase; i++) {
        if (strncmp(cases[i].name, "te-", 3) == 0 && cases[i].expected_rc == 1)
            cases[i].expected_len = cases[i].header_len + 28;
    }

    if (!seg_build_cl_wire(cl_extra, sizeof(cl_extra), 1, 28, &len, &header_len)) len = 0;
    if (len != 0) {
        cases[ncase].name = "cl-short-plus-extra";
        cases[ncase].wire = cl_extra;
        cases[ncase].len = len;
        cases[ncase].header_len = header_len;
        cases[ncase].expected_rc = 1;
        cases[ncase].expected_len = header_len + 1;
        cases[ncase].focus[0] = header_len;
        cases[ncase].focus[1] = len;
        cases[ncase].focus_count = 2;
        ncase++;
    }

    if (!seg_build_unframed_wire(unframed_extra, sizeof(unframed_extra), 28, &len, &header_len)) len = 0;
    if (len != 0) {
        cases[ncase].name = "unframed-extra";
        cases[ncase].wire = unframed_extra;
        cases[ncase].len = len;
        cases[ncase].header_len = header_len;
        cases[ncase].expected_rc = 1;
        cases[ncase].expected_len = header_len;
        cases[ncase].focus[0] = header_len;
        cases[ncase].focus[1] = len;
        cases[ncase].focus_count = 2;
        ncase++;
    }

    len = build_padded_get((char *)header_exact, sizeof(header_exact), (size_t)MAX_HEADER, 1);
    if (len != 0) {
        cases[ncase].name = "header-exact-cap";
        cases[ncase].wire = header_exact;
        cases[ncase].len = len;
        cases[ncase].header_len = len;
        cases[ncase].expected_rc = 1;
        cases[ncase].expected_len = len;
        cases[ncase].focus[0] = len - 4;
        cases[ncase].focus[1] = len;
        cases[ncase].focus[2] = (size_t)MAX_HEADER;
        cases[ncase].focus_count = 3;
        ncase++;
    }

    len = build_padded_get((char *)header_over, sizeof(header_over), (size_t)MAX_HEADER + 1, 1);
    if (len != 0) {
        cases[ncase].name = "header-over-cap";
        cases[ncase].wire = header_over;
        cases[ncase].len = len;
        cases[ncase].header_len = len;
        cases[ncase].expected_rc = REQ_HEADER_TOO_LARGE;
        cases[ncase].expected_len = 0;
        cases[ncase].focus[0] = (size_t)MAX_HEADER;
        cases[ncase].focus[1] = len - 4;
        cases[ncase].focus[2] = len;
        cases[ncase].focus_count = 3;
        ncase++;
    }

    if (!seg_build_cl_wire(cl_cap, sizeof(cl_cap), (size_t)MAX_BODY,
                           (size_t)MAX_BODY, &len, &header_len)) len = 0;
    if (len != 0) {
        cases[ncase].name = "cl-body-cap-exact";
        cases[ncase].wire = cl_cap;
        cases[ncase].len = len;
        cases[ncase].header_len = header_len;
        cases[ncase].expected_rc = 1;
        cases[ncase].expected_len = header_len + (size_t)MAX_BODY;
        cases[ncase].focus[0] = header_len;
        cases[ncase].focus[1] = header_len + (size_t)MAX_BODY;
        cases[ncase].focus[2] = len;
        cases[ncase].focus_count = 3;
        ncase++;
    }

    if (!seg_build_cl_wire(cl_cap_short, sizeof(cl_cap_short), (size_t)MAX_BODY,
                           (size_t)MAX_BODY - 1, &len, &header_len)) len = 0;
    if (len != 0) {
        cases[ncase].name = "cl-body-cap-short";
        cases[ncase].wire = cl_cap_short;
        cases[ncase].len = len;
        cases[ncase].header_len = header_len;
        cases[ncase].expected_rc = REQ_INCOMPLETE_BODY;
        cases[ncase].expected_len = 0;
        cases[ncase].focus[0] = header_len;
        cases[ncase].focus[1] = len;
        cases[ncase].focus_count = 2;
        ncase++;
    }

    if (!seg_build_chunked_wire(chunk_cap, sizeof(chunk_cap), (size_t)MAX_BODY,
                                &len, &header_len)) len = 0;
    if (len != 0) {
        cases[ncase].name = "chunk-body-cap-exact";
        cases[ncase].wire = chunk_cap;
        cases[ncase].len = len;
        cases[ncase].header_len = header_len;
        cases[ncase].expected_rc = 1;
        cases[ncase].expected_len = header_len + (size_t)MAX_BODY;
        cases[ncase].focus[0] = header_len;
        cases[ncase].focus[1] = len - 5;
        cases[ncase].focus[2] = len;
        cases[ncase].focus_count = 3;
        ncase++;
    }

    if (!seg_build_chunked_wire(chunk_over, sizeof(chunk_over), (size_t)MAX_BODY + 1,
                                &len, &header_len)) len = 0;
    if (len != 0) {
        cases[ncase].name = "chunk-body-cap-over";
        cases[ncase].wire = chunk_over;
        cases[ncase].len = len;
        cases[ncase].header_len = header_len;
        cases[ncase].expected_rc = REQ_TOO_LARGE;
        cases[ncase].expected_len = 0;
        cases[ncase].focus[0] = header_len;
        cases[ncase].focus[1] = len - 5;
        cases[ncase].focus[2] = len;
        cases[ncase].focus_count = 3;
        ncase++;
    }

    TEST("read segmentation: interpretation independent of read boundaries");
    memset(&stats, 0, sizeof(stats));
    if (ncase != 26) {
        stats.harness_errors++;
    } else {
        for (i = 0; i < ncase; i++) seg_run_case(&cases[i], &stats);
    }
    if (stats.mismatches == 0 && stats.harness_errors == 0) {
        PASS();
        printf("    segmentation comparisons: %zu across %zu wire images\n",
               stats.comparisons, ncase);
    } else {
        FAIL("a segmented stream diverged from the bulk reference");
        printf("    first mismatch: case=%s pattern=%s cut=%zu expected=%d got=%d "
               "(mismatches=%zu harness-errors=%zu comparisons=%zu)\n",
               stats.first_case ? stats.first_case : "none",
               stats.first_pattern ? stats.first_pattern : "none",
               stats.first_cut, stats.expected, stats.got,
               stats.mismatches, stats.harness_errors, stats.comparisons);
    }
}

/* NUL and the other control octets are not C string terminators or formatting
 * noise on the wire: they are input bytes with position-specific HTTP grammar.
 * These builders keep explicit lengths end-to-end so an embedded NUL cannot
 * make the test itself look at a shorter wire than the server received. */
typedef enum {
    CTL_HEAD_REQUEST_LINE = 0,
    CTL_HEAD_FIELD_NAME = 1,
    CTL_HEAD_FIELD_VALUE = 2
} CtlHeadKind;

typedef struct {
    const char *name;
    const char *prefix;
    const char *suffix;
    CtlHeadKind kind;
} CtlHeadPosition;

static int
ctl_build_insertion(unsigned char *wire, size_t cap,
                    const char *prefix, unsigned char c, const char *suffix,
                    size_t *out_len) {
    size_t len = 0;

    if (!seg_append_mem(wire, cap, &len, prefix, strlen(prefix))) return 0;
    if (!seg_append_mem(wire, cap, &len, &c, 1)) return 0;
    if (!seg_append_mem(wire, cap, &len, suffix, strlen(suffix))) return 0;
    *out_len = len;
    return 1;
}

static void t_control_head_matrix(void) {
    static const CtlHeadPosition positions[] = {
        { "method", "G", "T /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n", CTL_HEAD_REQUEST_LINE },
        { "target", "GET /api/v1/he", "alth HTTP/1.1\r\nHost: x\r\n\r\n", CTL_HEAD_REQUEST_LINE },
        { "version", "GET /api/v1/health HTTP/1.", "1\r\nHost: x\r\n\r\n", CTL_HEAD_REQUEST_LINE },
        { "field-name", "GET /api/v1/health HTTP/1.1\r\nHost: x\r\nX-Ctr", "ol: v\r\n\r\n", CTL_HEAD_FIELD_NAME },
        { "field-value", "GET /api/v1/health HTTP/1.1\r\nHost: x\r\nX-Control: va", "l\r\n\r\n", CTL_HEAD_FIELD_VALUE }
    };
    size_t pos;
    size_t cases = 0;
    size_t mismatches = 0;
    size_t first_pos = 0;
    unsigned int first_octet = 0;
    int first_expected = 0;
    int first_got = 0;
    unsigned int c;

    TEST("control matrix: head octets keep position-specific grammar");
    for (pos = 0; pos < sizeof(positions) / sizeof(positions[0]); pos++) {
        for (c = 0; c <= 0x7f; c++) {
            unsigned char wire[256];
            char buf[512];
            size_t len = 0;
            int expected;
            int rc;

            if (c > 0x1f && c != 0x7f) continue;
            if (!ctl_build_insertion(wire, sizeof(wire), positions[pos].prefix,
                                     (unsigned char)c, positions[pos].suffix, &len))
                break;
            if (positions[pos].kind == CTL_HEAD_FIELD_VALUE && c == '\t')
                expected = (int)len;
            else if (positions[pos].kind == CTL_HEAD_REQUEST_LINE)
                expected = REQ_BAD_REQUEST_LINE;
            else
                expected = REQ_BAD_HEADER_SYNTAX;
            rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
            cases++;
            if (rc != expected) {
                if (mismatches == 0) {
                    first_pos = pos;
                    first_octet = c;
                    first_expected = expected;
                    first_got = rc;
                }
                mismatches++;
            }
        }
    }
    if (cases == 165 && mismatches == 0) PASS();
    else {
        FAIL("a control octet in the head was not classified by its position");
        printf("    first mismatch: position=%s octet=%02x expected=%d got=%d "
               "(mismatches=%zu cases=%zu)\n",
               positions[first_pos].name, first_octet, first_expected, first_got,
               mismatches, cases);
    }
}

static int
ctl_build_chunked_wire(unsigned char *wire, size_t cap,
                       const unsigned char *size_line, size_t size_line_len,
                       size_t *out_len, size_t *header_len) {
    static const char head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    static const char tail[] = "\r\n{}\r\n0\r\n\r\n";
    size_t len = 0;

    if (!seg_append_mem(wire, cap, &len, head, sizeof(head) - 1)) return 0;
    *header_len = len;
    if (!seg_append_mem(wire, cap, &len, size_line, size_line_len)) return 0;
    if (!seg_append_mem(wire, cap, &len, tail, sizeof(tail) - 1)) return 0;
    *out_len = len;
    return 1;
}

static void t_control_chunk_size_matrix(void) {
    static const char *part_names[] = { "size", "extension-name", "extension-value" };
    size_t cases = 0;
    size_t mismatches = 0;
    unsigned int first_octet = 0;
    int first_part = 0;
    int first_got = 0;
    unsigned int c;
    int part;

    TEST("control matrix: chunk-size lines reject control octets");
    for (part = 0; part < 3; part++) {
        for (c = 0; c <= 0x7f; c++) {
            unsigned char line[64];
            unsigned char wire[512];
            char buf[512];
            size_t line_len = 0;
            size_t len = 0;
            size_t header_len = 0;
            const char *prefix;
            const char *suffix;
            int rc;

            if (c > 0x1f && c != 0x7f) continue;
            if (part == 0) {
                prefix = "2";
                suffix = "";
            } else if (part == 1) {
                prefix = "2;x";
                suffix = "y=z";
            } else {
                prefix = "2;x=a";
                suffix = "b";
            }
            {
                unsigned char ch = (unsigned char)c;
                if (!seg_append_mem(line, sizeof(line), &line_len, prefix, strlen(prefix)) ||
                    !seg_append_mem(line, sizeof(line), &line_len, &ch, 1) ||
                    !seg_append_mem(line, sizeof(line), &line_len, suffix, strlen(suffix)))
                    break;
            }
            if (!ctl_build_chunked_wire(wire, sizeof(wire), line, line_len,
                                        &len, &header_len))
                break;
            rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
            cases++;
            if (rc != REQ_BAD_TRANSFER_ENCODING) {
                if (mismatches == 0) {
                    first_octet = c;
                    first_part = part;
                    first_got = rc;
                }
                mismatches++;
            }
        }
    }
    if (cases == 99 && mismatches == 0) PASS();
    else {
        FAIL("a control octet in a chunk-size line reached decoding");
        printf("    first mismatch: part=%s octet=%02x expected=%d got=%d "
               "(mismatches=%zu cases=%zu)\n",
               part_names[first_part], first_octet,
               REQ_BAD_TRANSFER_ENCODING, first_got, mismatches, cases);
    }
}

static void t_chunk_extension_grammar_boundaries(void) {
    static const char *valid_lines[] = {
        "2;ignored=yes",
        "2;x",
        "2; x = \"a\tb\"",
        "2;x=\"a\\z\"",
        "2 \t;x;y=z"
    };
    static const char *invalid_lines[] = {
        "2;",
        "2;=x",
        "2;x=",
        "2;x=\"unterminated",
        "2;x=y z",
        "2;x "
    };
    int ok = 1;
    size_t i;

    TEST("chunk extensions: RFC-valid forms ignored, malformed forms rejected");
    for (i = 0; i < sizeof(valid_lines) / sizeof(valid_lines[0]); i++) {
        unsigned char wire[512];
        char buf[512];
        size_t len = 0;
        size_t header_len = 0;
        int rc;

        if (!ctl_build_chunked_wire(wire, sizeof(wire),
                                    (const unsigned char *)valid_lines[i],
                                    strlen(valid_lines[i]), &len, &header_len)) {
            ok = 0;
            break;
        }
        rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
        if (rc != (int)(header_len + 2) ||
            memcmp(buf + header_len, "{}", 2) != 0) {
            ok = 0;
            break;
        }
    }
    if (!ok) {
        FAIL("a valid unrecognized chunk extension was not ignored");
        return;
    }
    for (i = 0; i < sizeof(invalid_lines) / sizeof(invalid_lines[0]); i++) {
        unsigned char wire[512];
        char buf[512];
        size_t len = 0;
        size_t header_len = 0;

        if (!ctl_build_chunked_wire(wire, sizeof(wire),
                                    (const unsigned char *)invalid_lines[i],
                                    strlen(invalid_lines[i]), &len, &header_len) ||
            read_wire_request((const char *)wire, len, buf, sizeof(buf)) != REQ_BAD_TRANSFER_ENCODING) {
            ok = 0;
            break;
        }
    }
    if (ok) PASS();
    else FAIL("a malformed chunk extension was silently ignored");
}

typedef struct {
    const char *name;
    const char *prefix;
    const char *suffix;
    int tab_valid;
} CtlTrailerPosition;

/* Build a complete chunked wire whose trailer-section bytes are prefix, one
 * explicit control octet, then suffix. Keeping the octet outside C-string
 * operations is what lets NUL be measured as input rather than becoming the
 * end of the test fixture itself. */
static int
ctl_build_trailer_insertion(unsigned char *wire, size_t cap,
                            const char *prefix, unsigned char c,
                            const char *suffix,
                            size_t *out_len, size_t *header_len) {
    static const char head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    static const char chunk_prefix[] = "2\r\n{}\r\n0\r\n";
    size_t len = 0;

    if (!seg_append_mem(wire, cap, &len, head, sizeof(head) - 1)) return 0;
    *header_len = len;
    if (!seg_append_mem(wire, cap, &len, chunk_prefix, sizeof(chunk_prefix) - 1) ||
        !seg_append_mem(wire, cap, &len, prefix, strlen(prefix)) ||
        !seg_append_mem(wire, cap, &len, &c, 1) ||
        !seg_append_mem(wire, cap, &len, suffix, strlen(suffix)))
        return 0;
    *out_len = len;
    return 1;
}

static int
ctl_build_trailer_lines_wire(unsigned char *wire, size_t cap,
                             const size_t *line_lens, size_t line_count,
                             size_t *out_len, size_t *header_len) {
    static const char head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    static const char chunk_prefix[] = "2\r\n{}\r\n0\r\n";
    size_t len = 0;
    size_t line;

    if (!seg_append_mem(wire, cap, &len, head, sizeof(head) - 1)) return 0;
    *header_len = len;
    if (!seg_append_mem(wire, cap, &len, chunk_prefix, sizeof(chunk_prefix) - 1))
        return 0;
    for (line = 0; line < line_count; line++) {
        size_t line_len = line_lens[line];
        size_t pad;
        if (line_len < 3) return 0;
        if (!seg_append_mem(wire, cap, &len, "X: ", 3)) return 0;
        for (pad = 0; pad < line_len - 3; pad++) {
            if (!seg_append_mem(wire, cap, &len, "a", 1)) return 0;
        }
        if (!seg_append_mem(wire, cap, &len, "\r\n", 2)) return 0;
    }
    if (!seg_append_mem(wire, cap, &len, "\r\n", 2)) return 0;
    *out_len = len;
    return 1;
}

/* The chunked line cap and trailer-section total cap are hard input limits,
 * not scan windows after which the remainder can be reinterpreted. The exact
 * boundary forms remain valid; one byte past either form is rejected as
 * malformed chunked framing. */
static void t_trailer_scanning_caps_are_hard(void) {
    static unsigned char wire[16384];
    static char buf[16384];
    size_t exact_line[] = { (size_t)CHUNK_LINE_MAX - 1 };
    size_t over_line[] = { (size_t)CHUNK_LINE_MAX };
    size_t exact_total[8];
    size_t over_total[8];
    size_t len = 0;
    size_t header_len = 0;
    size_t trailer_bytes = 0;
    size_t i;
    int ok = 1;
    int rc;

    for (i = 0; i < 8; i++) {
        exact_total[i] = 1022;
        over_total[i] = 1022;
    }
    over_total[7] = 1023;
    for (i = 0; i < 8; i++) trailer_bytes += exact_total[i] + 2;
    if (trailer_bytes != (size_t)MAX_HEADER) ok = 0;
    trailer_bytes = 0;
    for (i = 0; i < 8; i++) trailer_bytes += over_total[i] + 2;
    if (trailer_bytes != (size_t)MAX_HEADER + 1) ok = 0;

    TEST("transfer-encoding: trailer scan caps are hard boundaries");
    if (!ctl_build_trailer_lines_wire(wire, sizeof(wire), exact_line, 1,
                                      &len, &header_len)) ok = 0;
    rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
    if (rc != (int)(header_len + 2) || memcmp(buf + header_len, "{}", 2) != 0) ok = 0;

    if (!ctl_build_trailer_lines_wire(wire, sizeof(wire), over_line, 1,
                                      &len, &header_len)) ok = 0;
    if (read_wire_request((const char *)wire, len, buf, sizeof(buf)) != REQ_BAD_TRANSFER_ENCODING) ok = 0;

    if (!ctl_build_trailer_lines_wire(wire, sizeof(wire), exact_total, 8,
                                      &len, &header_len)) ok = 0;
    rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
    if (rc != (int)(header_len + 2) || memcmp(buf + header_len, "{}", 2) != 0) ok = 0;

    if (!ctl_build_trailer_lines_wire(wire, sizeof(wire), over_total, 8,
                                      &len, &header_len)) ok = 0;
    if (read_wire_request((const char *)wire, len, buf, sizeof(buf)) != REQ_BAD_TRANSFER_ENCODING) ok = 0;

    if (ok) PASS();
    else FAIL("a trailer cap was silently treated as a scan cutoff");
}

static void t_control_trailer_matrix(void) {
    static const CtlTrailerPosition positions[] = {
        { "field-name", "X-Ctr", "ol: v\r\n\r\n", 0 },
        { "field-name-end", "X-Control", ": v\r\n\r\n", 0 },
        { "value-start", "X-Control:", " v\r\n\r\n", 1 },
        { "value", "X-Control: va", "l\r\n\r\n", 1 },
        { "line-start", "", "X-Control: v\r\n\r\n", 0 },
        { "line-end", "X-Control: v", "\r\n\r\n", 1 },
        { "terminator", "X-Control: v\r\n", "\r\n", 0 }
    };
    size_t pos;
    size_t cases = 0;
    size_t mismatches = 0;
    size_t first_pos = 0;
    unsigned int first_octet = 0;
    int first_expected = 0;
    int first_got = 0;
    unsigned int c;

    TEST("control matrix: trailer octets keep position-specific grammar");
    for (pos = 0; pos < sizeof(positions) / sizeof(positions[0]); pos++) {
        for (c = 0; c <= 0x7f; c++) {
            unsigned char wire[512];
            char buf[512];
            size_t len = 0;
            size_t header_len = 0;
            int expected;
            int rc;

            if (c > 0x1f && c != 0x7f) continue;
            if (!ctl_build_trailer_insertion(wire, sizeof(wire),
                                             positions[pos].prefix,
                                             (unsigned char)c,
                                             positions[pos].suffix,
                                             &len, &header_len))
                break;
            /* CR and LF are chunk-line structure before they can be trailer
             * field content: a bare LF or a CR not immediately followed by LF
             * is malformed chunked framing. Other octets reach the shared
             * field-line validator; HTAB is valid field content only in the
             * value positions. */
            if (c == '\r' || c == '\n')
                expected = REQ_BAD_TRANSFER_ENCODING;
            else if (positions[pos].tab_valid && c == '\t')
                expected = (int)(header_len + 2);
            else
                expected = REQ_BAD_HEADER_SYNTAX;
            rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
            cases++;
            if (rc != expected ||
                (rc > 0 && memcmp(buf + header_len, "{}", 2) != 0)) {
                if (mismatches == 0) {
                    first_pos = pos;
                    first_octet = c;
                    first_expected = expected;
                    first_got = rc;
                }
                mismatches++;
            }
        }
    }
    if (cases == 231 && mismatches == 0) PASS();
    else {
        FAIL("a control octet in a trailer was not classified by its position");
        printf("    first mismatch: position=%s octet=%02x expected=%d got=%d "
               "(mismatches=%zu cases=%zu)\n",
               positions[first_pos].name, first_octet, first_expected, first_got,
               mismatches, cases);
    }
}

/* Replace one exact CR or LF in the trailer-section structure. Unlike the
 * insertion matrix above, this fixes the interpretation of octets that occupy
 * the delimiter positions themselves: no replacement octet may move or widen
 * the interpreted body/trailer boundary. */
static void t_control_trailer_boundary_matrix(void) {
    static const unsigned char trailer[] = "X-Control: v\r\n\r\n";
    static const struct {
        const char *name;
        size_t offset;
        unsigned char original;
    } boundaries[] = {
        { "trailer-line-cr", 12, '\r' },
        { "trailer-line-lf", 13, '\n' },
        { "terminator-cr", 14, '\r' },
        { "terminator-lf", 15, '\n' }
    };
    size_t pos;
    size_t cases = 0;
    size_t mismatches = 0;
    size_t harness_errors = 0;
    size_t first_pos = 0;
    unsigned int first_octet = 0;
    int first_expected = 0;
    int first_got = 0;
    unsigned int c;

    TEST("control matrix: trailer CR/LF delimiter positions stay exact");
    for (pos = 0; pos < sizeof(boundaries) / sizeof(boundaries[0]); pos++) {
        if (boundaries[pos].offset >= sizeof(trailer) - 1 ||
            trailer[boundaries[pos].offset] != boundaries[pos].original) {
            harness_errors++;
            break;
        }
        for (c = 0; c <= 0x7f; c++) {
            static const char head[] =
                "POST /api/v1/scan/url HTTP/1.1\r\n"
                "Host: x\r\n"
                "Transfer-Encoding: chunked\r\n"
                "\r\n";
            static const char chunk_prefix[] = "2\r\n{}\r\n0\r\n";
            unsigned char wire[512];
            char buf[512];
            size_t len = 0;
            size_t header_len = 0;
            int expected;
            int rc;
            unsigned char ch = (unsigned char)c;

            if (c > 0x1f && c != 0x7f) continue;
            if (!seg_append_mem(wire, sizeof(wire), &len, head, sizeof(head) - 1))
                { harness_errors++; break; }
            header_len = len;
            if (!seg_append_mem(wire, sizeof(wire), &len, chunk_prefix, sizeof(chunk_prefix) - 1) ||
                !seg_append_mem(wire, sizeof(wire), &len, trailer, boundaries[pos].offset) ||
                !seg_append_mem(wire, sizeof(wire), &len, &ch, 1) ||
                !seg_append_mem(wire, sizeof(wire), &len,
                                trailer + boundaries[pos].offset + 1,
                                (sizeof(trailer) - 1) - boundaries[pos].offset - 1)) {
                harness_errors++;
                break;
            }

            if ((boundaries[pos].original == '\r' && c == '\r') ||
                (boundaries[pos].original == '\n' && c == '\n'))
                expected = (int)(header_len + 2);
            else
                expected = REQ_BAD_TRANSFER_ENCODING;
            rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
            cases++;
            if (rc != expected ||
                (rc > 0 && memcmp(buf + header_len, "{}", 2) != 0)) {
                if (mismatches == 0) {
                    first_pos = pos;
                    first_octet = c;
                    first_expected = expected;
                    first_got = rc;
                }
                mismatches++;
            }
        }
        if (harness_errors) break;
    }
    if (cases == 132 && mismatches == 0 && harness_errors == 0) PASS();
    else {
        FAIL("a control octet changed a trailer delimiter position");
        printf("    first mismatch: boundary=%s octet=%02x expected=%d got=%d "
               "(mismatches=%zu harness-errors=%zu cases=%zu)\n",
               boundaries[first_pos].name, first_octet, first_expected, first_got,
               mismatches, harness_errors, cases);
    }
}

static void t_control_body_framing_is_octet_exact(void) {
    static const char cl_head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Length: 1\r\n"
        "\r\n";
    static const char te_head[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
        "Host: x\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    static const char *encoding_names[] = { "content-length", "chunked" };
    size_t cases = 0;
    size_t mismatches = 0;
    unsigned int first_octet = 0;
    int first_encoding = 0;
    int first_got = 0;
    int harness_error = 0;
    unsigned int c;

    TEST("control matrix: message-body octets keep exact framing length");
    for (c = 0; c <= 0x7f; c++) {
        unsigned char body[1];
        unsigned char cl_wire[512];
        unsigned char te_wire[512];
        char buf[512];
        size_t len;
        size_t header_len;
        int encoding;

        if (c > 0x1f && c != 0x7f) continue;
        body[0] = (unsigned char)c;

        for (encoding = 0; encoding < 2; encoding++) {
            unsigned char *wire = encoding == 0 ? cl_wire : te_wire;
            size_t cap = encoding == 0 ? sizeof(cl_wire) : sizeof(te_wire);
            int rc;

            len = 0;
            if (!seg_append_mem(wire, cap, &len,
                                encoding == 0 ? cl_head : te_head,
                                encoding == 0 ? sizeof(cl_head) - 1 : sizeof(te_head) - 1)) {
                harness_error = 1;
                break;
            }
            header_len = len;
            if (encoding == 1 &&
                !seg_append_mem(wire, cap, &len, "1\r\n", 3)) {
                harness_error = 1;
                break;
            }
            if (!seg_append_mem(wire, cap, &len, body, sizeof(body))) {
                harness_error = 1;
                break;
            }
            if (encoding == 1 &&
                !seg_append_mem(wire, cap, &len, "\r\n0\r\n\r\n", 7)) {
                harness_error = 1;
                break;
            }

            rc = read_wire_request((const char *)wire, len, buf, sizeof(buf));
            cases++;
            if (rc != (int)(header_len + 1) || buf[header_len] != (char)c) {
                if (mismatches == 0) {
                    first_octet = c;
                    first_encoding = encoding;
                    first_got = rc;
                }
                mismatches++;
            }
        }
        if (harness_error) break;
    }
    if (!harness_error && cases == 66 && mismatches == 0) PASS();
    else {
        FAIL("NUL/control octets changed the framed body length or bytes");
        printf("    first mismatch: encoding=%s octet=%02x got=%d "
               "(mismatches=%zu cases=%zu)\n",
               encoding_names[first_encoding], first_octet, first_got,
               mismatches, cases);
    }
}

static void t_drain_consumes_until_peer_eof(void) {
    static const char input[] = "abcdef";
    int sv[2];
    size_t drained = 999;

    TEST("close drain: buffered input is consumed until EOF");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        write_all(sv[0], input, sizeof(input) - 1);
        shutdown(sv[0], SHUT_WR);
        drained = drain_unread_input(sv[1], 64, 100, 1000);
        close(sv[0]);
        close(sv[1]);
    }
    if (drained == sizeof(input) - 1) PASS();
    else FAIL("buffered input or peer EOF was not handled");
}

static void t_drain_byte_cap_is_hard(void) {
    static const char input[] = "abcdefgh";
    int sv[2];
    size_t drained = 999;

    TEST("close drain: byte ceiling is a hard bound");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        write_all(sv[0], input, sizeof(input) - 1);
        drained = drain_unread_input(sv[1], 4, 100, 1000);
        close(sv[0]);
        close(sv[1]);
    }
    if (drained == 4) PASS();
    else FAIL("the drain read beyond its byte ceiling");
}

static void t_drain_open_writer_is_time_bounded(void) {
    int sv[2];
    size_t drained = 999;
    long long started;
    long long elapsed = 999;

    TEST("close drain: open writer cannot suspend close indefinitely");
    started = monotonic_ms();
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        drained = drain_unread_input(sv[1], 64, 1, 5);
        elapsed = monotonic_ms() - started;
        close(sv[0]);
        close(sv[1]);
    }
    if (drained == 0 && elapsed >= 0 && elapsed < 500) PASS();
    else FAIL("an idle open writer was not bounded by the drain deadline");
}

typedef struct {
    int fd;
    volatile int stop;
    volatile int failed;
} DribbleWriter;

/* Keep activity arriving inside the quiet window. The drain's total deadline
 * is what prevents this shape from occupying a cleanup worker forever. */
static void *
dribble_writer_main(void *arg) {
    DribbleWriter *writer = (DribbleWriter *)arg;
    struct timespec pause_time;

    pause_time.tv_sec = 0;
    pause_time.tv_nsec = 1000000L;
    while (!__atomic_load_n(&writer->stop, __ATOMIC_SEQ_CST)) {
        ssize_t n = write(writer->fd, "x", 1);
        if (n < 0 && errno != EINTR) {
            writer->failed = 1;
            break;
        }
        nanosleep(&pause_time, NULL);
    }
    return NULL;
}

static void t_drain_continuous_input_hits_total_deadline(void) {
    int sv[2];
    int have_thread = 0;
    pthread_t tid;
    DribbleWriter writer;
    size_t drained = 999;
    long long started;
    long long elapsed = 999;

    TEST("close drain: continuous input still hits total deadline");
    memset(&writer, 0, sizeof(writer));
    started = monotonic_ms();
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        writer.fd = sv[0];
        if (pthread_create(&tid, NULL, dribble_writer_main, &writer) == 0) {
            have_thread = 1;
            drained = drain_unread_input(sv[1], 4096, 5, 30);
            elapsed = monotonic_ms() - started;
            __atomic_store_n(&writer.stop, 1, __ATOMIC_SEQ_CST);
            pthread_join(tid, NULL);
        }
        close(sv[0]);
        close(sv[1]);
    }
    if (have_thread && !writer.failed &&
        drained > 0 && elapsed >= 0 && elapsed < 500) PASS();
    else FAIL("continuous input was not bounded by the total drain deadline");
}

static int
write_static_fixture(const char *dir, size_t len) {
    char path[512];
    int fd;
    size_t off = 0;

    if (snprintf(path, sizeof(path), "%s/index.html", dir) >= (int)sizeof(path))
        return 0;
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return 0;
    while (off < len) {
        ssize_t n = write(fd, "abcdefghijklmnopqrstuvwxyz0123456789", len - off > 36 ? 36 : len - off);
        if (n <= 0) {
            close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    if (close(fd) != 0) return 0;
    return 1;
}

static int
static_response_frame_is_complete(const char *response, size_t len, int expected_status) {
    const char *head_end;
    const char *cl;
    long declared;
    char *endptr;
    size_t header_len;

    if (len < 12 || memcmp(response, "HTTP/1.1 ", 9) != 0) return 0;
    if (atoi(response + 9) != expected_status) return 0;
    head_end = strstr(response, "\r\n\r\n");
    if (!head_end) return 0;
    cl = strstr(response, "\r\nContent-Length: ");
    if (!cl || cl > head_end) return 0;
    errno = 0;
    declared = strtol(cl + 18, &endptr, 10);
    if (errno != 0 || endptr == cl + 18 || declared < 0) return 0;
    header_len = (size_t)(head_end + 4 - response);
    return len >= header_len && len - header_len == (size_t)declared;
}

/* Run serve_static() synchronously against a tiny fixture while the fault
 * interposers apply one externally controlled allocation or filesystem fault.
 * Return the captured wire length and report whether the asset descriptor is
 * closed after serve_static() returns. */
static size_t
serve_static_with_fault(int fstat_error, int malloc_error, int fatal_error,
                        int eof_after_short, size_t short_len, char *response,
                        size_t cap, int *asset_closed) {
    char dir_template[] = "/tmp/hlse-static-test-XXXXXX";
    char path[512];
    const char *old_webroot = g_webroot;
    int sv[2] = { -1, -1 };
    ConnCtx cx;
    size_t len = 0;
    int ok = 0;
    int asset_fd = -1;

    *asset_closed = 0;
    response[0] = '\0';
    if (!mkdtemp(dir_template)) return 0;
    if (write_static_fixture(dir_template, 64) &&
        snprintf(path, sizeof(path), "%s/index.html", dir_template) < (int)sizeof(path) &&
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        memset(&cx, 0, sizeof(cx));
        cx.fd = sv[1];
        memset(&g_static_read_fault, 0, sizeof(g_static_read_fault));
        g_static_read_fault.armed = 1;
        g_static_read_fault.fd = -1;
        g_static_read_fault.fstat_error = fstat_error;
        g_static_read_fault.malloc_error = malloc_error;
        g_static_read_fault.fatal_error = fatal_error;
        g_static_read_fault.eof_after_short = eof_after_short;
        g_static_read_fault.short_len = short_len;
        g_webroot = dir_template;
        ok = serve_static(&cx, "/index.html");
        g_webroot = old_webroot;
        g_static_read_fault.armed = 0;
        asset_fd = g_static_read_fault.fd;
        if (asset_fd >= 0) {
            errno = 0;
            *asset_closed = (fcntl(asset_fd, F_GETFD) < 0 && errno == EBADF);
        }
        while (len + 1 < cap) {
            ssize_t n = recv(sv[0], response + len, cap - len - 1, MSG_DONTWAIT);
            if (n <= 0) break;
            len += (size_t)n;
        }
        response[len] = '\0';
    }
    if (sv[0] >= 0) close(sv[0]);
    if (sv[1] >= 0) close(sv[1]);
    if (snprintf(path, sizeof(path), "%s/index.html", dir_template) < (int)sizeof(path))
        unlink(path);
    rmdir(dir_template);
    return ok ? len : 0;
}

static void t_static_fstat_error_is_unreadable_not_unavailable(void) {
    char response[1024];
    int asset_closed = 0;
    size_t len;

    TEST("static asset: fstat error is an unreadable 500 and closes fd");
    len = serve_static_with_fault(1, 0, 0, 0, 0, response, sizeof(response), &asset_closed);
    if (len && asset_closed &&
        static_response_frame_is_complete(response, len, 500) &&
        strstr(response, "\r\n\r\n{\"error\":\"asset unreadable\"}")) PASS();
    else FAIL("asset fstat failure was not reported as asset unreadable or the fd leaked");
}

static void t_static_malloc_error_is_oom_and_closes_fd(void) {
    char response[1024];
    int asset_closed = 0;
    size_t len;

    TEST("static asset: allocation failure is a complete oom 500 and closes fd");
    len = serve_static_with_fault(0, 1, 0, 0, 0, response, sizeof(response), &asset_closed);
    if (len && asset_closed && g_static_read_fault.mallocs == 1 &&
        static_response_frame_is_complete(response, len, 500) &&
        strstr(response, "\r\n\r\n{\"error\":\"oom\"}")) PASS();
    else FAIL("asset allocation failure was not reported as oom or the fd leaked");
}

static void t_static_fatal_read_error_is_not_served(void) {
    char response[1024];
    int asset_closed = 0;
    size_t len;

    TEST("static asset: fatal read error becomes a complete 500 and closes fd");
    len = serve_static_with_fault(0, 0, 1, 0, 0, response, sizeof(response), &asset_closed);
    if (len && asset_closed &&
        static_response_frame_is_complete(response, len, 500)) PASS();
    else FAIL("fatal asset read was not reported as a complete 500 or the fd leaked");
}

/* Exercise the same fault through the complete connection-close sequence,
 * with the client write side left open and a pipelined request following the
 * static request. Reading after the final close makes an input-reset visible
 * as a recv error instead of the complete frame plus EOF. */
static size_t
serve_static_connection_with_fault(char *response, size_t cap, int *asset_closed,
                                   int *saw_eof) {
    static const char request_wire[] =
        "GET /index.html HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";
    static const char pipelined_wire[] =
        "GET /api/v1/health HTTP/1.1\r\n"
        "Host: x\r\n"
        "\r\n";
    char dir_template[] = "/tmp/hlse-static-conn-test-XXXXXX";
    char path[512];
    const char *old_webroot = g_webroot;
    int sv[2] = { -1, -1 };
    ConnCtx cx;
    size_t len = 0;
    int asset_fd = -1;

    *asset_closed = 0;
    *saw_eof = 0;
    response[0] = '\0';
    if (!mkdtemp(dir_template)) return 0;
    if (write_static_fixture(dir_template, 64) &&
        snprintf(path, sizeof(path), "%s/index.html", dir_template) < (int)sizeof(path) &&
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        write_all(sv[0], request_wire, sizeof(request_wire) - 1);
        memset(&cx, 0, sizeof(cx));
        cx.fd = sv[1];
        memset(&g_static_read_fault, 0, sizeof(g_static_read_fault));
        g_static_read_fault.armed = 1;
        g_static_read_fault.fd = -1;
        g_static_read_fault.fatal_error = 1;
        g_webroot = dir_template;
        handle_connection(&cx);
        /* The trailing request is offered only after request parsing returns,
         * so it is deterministically unread socket input rather than bytes
         * already consumed into the first request's userspace buffer. */
        write_all(sv[0], pipelined_wire, sizeof(pipelined_wire) - 1);
        g_webroot = old_webroot;
        g_static_read_fault.armed = 0;
        asset_fd = g_static_read_fault.fd;
        if (asset_fd >= 0) {
            errno = 0;
            *asset_closed = (fcntl(asset_fd, F_GETFD) < 0 && errno == EBADF);
        }
        prepare_connection_close(&cx);
        close(sv[1]);
        sv[1] = -1;
        while (len + 1 < cap) {
            ssize_t n = recv(sv[0], response + len, cap - len - 1, 0);
            if (n == 0) {
                *saw_eof = 1;
                break;
            }
            if (n < 0) break;
            len += (size_t)n;
        }
        response[len] = '\0';
    }
    if (sv[0] >= 0) close(sv[0]);
    if (sv[1] >= 0) close(sv[1]);
    if (snprintf(path, sizeof(path), "%s/index.html", dir_template) < (int)sizeof(path))
        unlink(path);
    rmdir(dir_template);
    return len;
}

static void t_static_read_error_connection_closes_after_complete_error(void) {
    char response[1024];
    int asset_closed = 0;
    int saw_eof = 0;
    size_t len;

    TEST("static asset: read-error 500 closes without reset after pipelined bytes");
    len = serve_static_connection_with_fault(response, sizeof(response),
                                             &asset_closed, &saw_eof);
    if (len && asset_closed && saw_eof &&
        static_response_frame_is_complete(response, len, 500)) PASS();
    else FAIL("read-error response did not survive connection close completely");
}

static void t_static_short_read_is_not_served_as_full_asset(void) {
    char response[1024];
    int asset_closed = 0;
    size_t len;

    TEST("static asset: short read then EOF is not served as the full asset");
    len = serve_static_with_fault(0, 0, 0, 1, 7, response, sizeof(response), &asset_closed);
    if (len && asset_closed &&
        static_response_frame_is_complete(response, len, 500)) PASS();
    else FAIL("short asset read was not reported as a complete 500 or the fd leaked");
}

/* A webroot longer than serve_static()'s bounded assembly buffer would make
 * the formatted asset path truncate before the filename. Slash padding is a
 * real, resolvable spelling of the fixture directory, so without an assembly
 * length check the truncated prefix opens that directory and the internally
 * inaccessible asset is misreported as "unavailable". */
static void t_static_overlong_webroot_is_unreadable_not_unavailable(void) {
    char dir_template[] = "/tmp/hlse-static-trunc-XXXXXX";
    char long_webroot[1200];
    char path[512];
    char response[1024];
    const char *old_webroot = g_webroot;
    int sv[2] = { -1, -1 };
    ConnCtx cx;
    size_t len = 0;
    size_t base_len;
    size_t target_len = 1100;
    int invoked = 0;

    TEST("static asset: overlong webroot is an unreadable 500, not unavailable");
    response[0] = '\0';
    if (!mkdtemp(dir_template)) {
        FAIL("could not create static truncation fixture");
        return;
    }
    base_len = strlen(dir_template);
    if (write_static_fixture(dir_template, 64) && base_len < target_len &&
        snprintf(path, sizeof(path), "%s/index.html", dir_template) < (int)sizeof(path) &&
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        memcpy(long_webroot, dir_template, base_len);
        memset(long_webroot + base_len, '/', target_len - base_len);
        long_webroot[target_len] = '\0';
        memset(&cx, 0, sizeof(cx));
        cx.fd = sv[1];
        g_webroot = long_webroot;
        invoked = serve_static(&cx, "/index.html");
        g_webroot = old_webroot;
        while (len + 1 < sizeof(response)) {
            ssize_t n = recv(sv[0], response + len, sizeof(response) - len - 1,
                             MSG_DONTWAIT);
            if (n <= 0) break;
            len += (size_t)n;
        }
        response[len] = '\0';
    }
    if (sv[0] >= 0) close(sv[0]);
    if (sv[1] >= 0) close(sv[1]);
    if (snprintf(path, sizeof(path), "%s/index.html", dir_template) < (int)sizeof(path))
        unlink(path);
    rmdir(dir_template);

    if (invoked && len &&
        static_response_frame_is_complete(response, len, 500) &&
        strstr(response, "\r\n\r\n{\"error\":\"asset unreadable\"}")) PASS();
    else FAIL("a truncated static asset path was not reported as asset unreadable");
}

static void t_prepare_close_consumes_unread_input(void) {
    static const char input[] = "trailing";
    int sv[2];
    ConnCtx cx;
    char c = '?';
    ssize_t n = -1;
    int prepared = 0;

    TEST("connection close: unread trailing input is drained");
    memset(&cx, 0, sizeof(cx));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        write_all(sv[0], input, sizeof(input) - 1);
        shutdown(sv[0], SHUT_WR);
        cx.fd = sv[1];
        prepare_connection_close(&cx);
        prepared = cx.close_prepared;
        n = read(sv[1], &c, 1);
        close(sv[0]);
        close(sv[1]);
    }
    if (prepared && n == 0) PASS();
    else FAIL("close preparation left trailing input unread");
}

/* rate_limit_check() tests. Each test uses a distinct fake IP so the shared
 * g_rate_buckets table (module-global, since we #include hlse_server.c
 * directly) doesn't cross-contaminate between tests. */

static void t_rate_fresh_ip_allowed(void) {
    TEST("rate limit: fresh IP allowed");
    if (rate_limit_check("10.0.0.1")) PASS();
    else FAIL("first request from a new IP was rejected");
}

static void t_rate_burst_within_limit(void) {
    int i, ok = 1;
    TEST("rate limit: RATE_LIMIT_MAX requests all allowed");
    for (i = 0; i < RATE_LIMIT_MAX; i++) {
        if (!rate_limit_check("10.0.0.2")) { ok = 0; break; }
    }
    if (ok) PASS();
    else FAIL("a request within the limit was rejected");
}

static void t_rate_exceeds_limit(void) {
    int i;
    TEST("rate limit: request beyond RATE_LIMIT_MAX is rejected");
    for (i = 0; i < RATE_LIMIT_MAX; i++) rate_limit_check("10.0.0.3");
    if (!rate_limit_check("10.0.0.3")) PASS();
    else FAIL("the over-limit request was allowed");
}

static void t_rate_per_ip_isolation(void) {
    int i;
    TEST("rate limit: exhausting one IP doesn't affect another");
    for (i = 0; i < RATE_LIMIT_MAX; i++) rate_limit_check("10.0.0.4");
    (void)rate_limit_check("10.0.0.4"); /* exhaust it */
    if (rate_limit_check("10.0.0.5")) PASS();
    else FAIL("a different IP was incorrectly rate-limited");
}

int main(void) {
    /* The real server ignores SIGPIPE for the same reason the bulk-writer
     * threads in these tests must: an early-rejected request can close its
     * read end while the finite writer is still emptying the socket buffer. */
    signal(SIGPIPE, SIG_IGN);
    printf("HLSE Server — JSON parser / escaper / rate-limit tests\n");
    printf("══════════════════════════════════════════\n\n");
    t_json_basic();
    t_json_whitespace();
    t_json_escapes();
    t_json_unicode();
    t_json_missing();
    t_json_unterminated();
    t_json_bad_escape();
    t_json_key_substring();
    t_json_top_level_after_nested_benign();
    t_json_top_level_after_nested_malicious();
    t_json_nonobject_bare_text_rejected();
    t_json_nonobject_array_rejected();
    t_json_nested_value_shapes_are_skipped();
    t_json_malformed_scalar_fails_closed();
    t_json_matching_nonstring_rejected_first_wins();
    t_json_leading_whitespace_before_object();
    t_json_duplicate_key_first_wins();
    t_json_truncation_safe();
    t_escape_output();
    t_escape_bound();
    t_header_cap_exact_boundary();
    t_header_cap_over_one_rejected();
    t_header_cap_unterminated_rejected();
    t_header_eof_incomplete_rejected();
    t_header_empty_eof_is_not_request();
    t_header_complete_get_eof_positive();
    t_request_line_version_and_shape();
    t_request_line_length_bounds();
    t_header_field_syntax_validation();
    t_header_syntax_precedes_framing();
    t_host_presence_by_version();
    t_host_duplicates_rejected();
    t_host_valid_values();
    t_host_invalid_values();
    t_cl_exact_positive();
    t_cl_ows_positive();
    t_cl_boundary_is_exact();
    t_cl_invalid_forms();
    t_cl_duplicates_rejected();
    t_cl_decimal_boundaries();
    t_cl_incomplete_rejected();
    t_cl_oversize_no_width_truncation();
    t_cl_similar_header_not_framing();
    t_te_chunked_decodes_body();
    t_te_chunked_split_extensions_trailers();
    t_te_overrides_content_length();
    t_te_unsupported_codings_rejected();
    t_te_parameter_syntax_classification();
    t_te_invalid_codings_rejected();
    t_te_bad_chunk_framing_rejected();
    t_te_malformed_trailer_rejected();
    t_te_incomplete_chunk_rejected();
    t_te_chunk_cap();
    t_http10_transfer_encoding_is_faulty();
    t_framing_core_matrix();
    t_framing_head_precedence_matrix();
    t_framing_chunk_wire_matrix();
    t_read_segmentation_independence();
    t_control_head_matrix();
    t_control_chunk_size_matrix();
    t_chunk_extension_grammar_boundaries();
    t_trailer_scanning_caps_are_hard();
    t_control_trailer_matrix();
    t_control_trailer_boundary_matrix();
    t_control_body_framing_is_octet_exact();
    t_body_offset_is_parser_handoff();
    t_drain_consumes_until_peer_eof();
    t_drain_byte_cap_is_hard();
    t_drain_open_writer_is_time_bounded();
    t_drain_continuous_input_hits_total_deadline();
    t_static_fstat_error_is_unreadable_not_unavailable();
    t_static_malloc_error_is_oom_and_closes_fd();
    t_static_fatal_read_error_is_not_served();
    t_static_read_error_connection_closes_after_complete_error();
    t_static_short_read_is_not_served_as_full_asset();
    t_static_overlong_webroot_is_unreadable_not_unavailable();
    t_prepare_close_consumes_unread_input();
    t_rate_fresh_ip_allowed();
    t_rate_burst_within_limit();
    t_rate_exceeds_limit();
    t_rate_per_ip_isolation();
    printf("\n══════════════════════════════════════════\n");
    printf("Server tests: %d/%d passed", passed, total);
    if (failed) printf(", %d FAILED", failed);
    printf("\n══════════════════════════════════════════\n");
    return failed ? 1 : 0;
}
