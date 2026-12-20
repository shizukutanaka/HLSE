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

#include "../hlse_server.c"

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
read_wire_request(const char *wire, size_t wire_len, char *buf, size_t cap) {
    int sv[2];
    size_t off = 0;
    int rc;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -999;
    while (off < wire_len) {
        ssize_t n = write(sv[0], wire + off, wire_len - off);
        if (n <= 0) { close(sv[0]); close(sv[1]); return -999; }
        off += (size_t)n;
    }
    shutdown(sv[0], SHUT_WR);
    rc = read_request(sv[1], buf, cap);
    close(sv[0]);
    close(sv[1]);
    return rc;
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
        "Content-Length: 2\r\n"
        "Content-Length: 2\r\n"
        "\r\n"
        "{}";
    static const char wire_conflict[] =
        "POST /api/v1/scan/url HTTP/1.1\r\n"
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
    t_json_truncation_safe();
    t_escape_output();
    t_escape_bound();
    t_cl_exact_positive();
    t_cl_ows_positive();
    t_cl_boundary_is_exact();
    t_cl_invalid_forms();
    t_cl_duplicates_rejected();
    t_cl_decimal_boundaries();
    t_cl_incomplete_rejected();
    t_cl_oversize_no_width_truncation();
    t_cl_similar_header_not_framing();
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
