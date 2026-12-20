/*
 * tests/hlse_server_fuzz.c
 *
 * Fuzz harness for hlse-server's untrusted-input surface: the JSON request
 * parser (json_get_string), JSON output escaper (json_escape_append), and
 * HTTP Content-Length / Transfer-Encoding framing parsers. These are the
 * parsers in HLSE that consume bytes from a network peer, so they get the
 * same fuzzing rigor as the URL/text/secrets/supply/file modules.
 *
 * Uses the same portable smoke-fuzzer approach as hlse_secrets_fuzz.c:
 * deterministic PRNG, signal-handler crash detection, invariant checks
 * (output always NUL-terminated within the caller's buffer).
 *
 * Functions exercised:
 *   json_get_string(json, key, out, outsz)
 *   json_escape_append(dst, cap, len, src)
 *   parse_content_length_value(value, len, out)
 *   scan_content_length(header, header_end, out)
 *   parse_chunk_size_line(line, len, out)
 *   scan_transfer_encoding(header, header_end)
 *   validate_host_value(value, len)
 *   validate_request_head(header, header_end, &request_line)
 *
 * Build (plain):
 *   gcc -O0 -g -Wall -Wextra -D_POSIX_C_SOURCE=200809L -DHLSE_CORE_AS_LIB \
 *       -DHLSE_SERVER_NO_MAIN -o tests/fuzz_server tests/hlse_server_fuzz.c \
 *       hlse_core.c hlse_text.c hlse_protect.c hlse_secrets.c hlse_supply.c \
 *       hlse_file.c hlse_audit.c hlse_util.c -I. -lm -lpthread
 * Build (ASan):
 *   (same, +-fsanitize=address,undefined, -o tests/fuzz_server_asan)
 *
 * Usage: ./tests/fuzz_server [iterations] [seed]
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#include <time.h>

#include "../hlse_server.c"

static jmp_buf crash_jmp;
static char    last_input[4096];
static size_t  last_input_len;

static void crash_handler(int sig) { (void)sig; longjmp(crash_jmp, 1); }

static unsigned long xorshift(unsigned long *s) {
    unsigned long x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *s = x; return x;
}

/* ── Input generators ─────────────────────────────────────────────────── */

static size_t gen_random(char *buf, size_t cap, unsigned long *rng) {
    size_t len = xorshift(rng) % (cap - 1);
    size_t i;
    for (i = 0; i < len; i++) buf[i] = (char)(xorshift(rng) & 0xFF);
    buf[len] = '\0';
    return len;
}

/* Syntactically-plausible JSON: balanced/unbalanced braces, valid and
 * invalid escapes, truncated strings — the shapes the parser must survive
 * without crashing even when it correctly rejects them. */
static size_t gen_json_like(char *buf, size_t cap, unsigned long *rng) {
    static const char *frags[] = {
        "{\"url\":\"", "{\"text\":\"", "{\"filename\":\"", "{\"content\":\"",
        "\"}", "\",\"other\":\"x\"}", "\\\"", "\\\\", "\\n", "\\t", "\\u",
        "\\u00", "\\uZZZZ", "\\q", "{", "}", "[", "]", ":", ",",
        "https://paypal.com@evil.xyz", "AKIA2E3MWORQXYZ4567PQ",
        "\xC3\xA9\xE2\x80\x94", /* multi-byte UTF-8 */
        NULL
    };
    int n = 0; while (frags[n]) n++;
    size_t pos = 0;
    int rounds = (int)(xorshift(rng) % 12) + 1, r;
    for (r = 0; r < rounds && pos < cap - 32; r++) {
        const char *f = frags[xorshift(rng) % (unsigned long)n];
        size_t fl = strlen(f);
        if (pos + fl >= cap) break;
        memcpy(buf + pos, f, fl); pos += fl;
    }
    buf[pos] = '\0';
    return pos;
}

/* Well-formed {"<key>":"<random text>"} so the happy path is exercised too,
 * not just malformed/adversarial input. */
static size_t gen_valid_json(char *buf, size_t cap, unsigned long *rng) {
    static const char *keys[] = { "url", "text", "filename", "content" };
    const char *key = keys[xorshift(rng) % 4];
    char value[256];
    size_t vlen = xorshift(rng) % 200;
    size_t i;
    static const char printable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ./@-_";
    for (i = 0; i < vlen; i++)
        value[i] = printable[xorshift(rng) % (sizeof(printable) - 1)];
    value[vlen] = '\0';
    return (size_t)snprintf(buf, cap, "{\"%s\":\"%s\"}", key, value);
}

/* Host-shaped fragments: valid reg-names, ports, IP literals, malformed
 * percent-encoding, and delimiter/obs-text bytes. Concatenating them exercises
 * both acceptance paths and the bounded rejection paths of the Host grammar. */
static size_t gen_host_like(char *buf, size_t cap, unsigned long *rng) {
    static const char *frags[] = {
        "example.com", "localhost", "bad_host", "ex%61mple", "%zz", "%6",
        ":", ":8080", ":abc", "[", "]", "::1", "1::2::3", "not-an-ip",
        "[::1]", "[v1.fe80::a+en1]", "[fe80::1%25eth0]", "/", "@", " ",
        "\xC3\xBC", "999.1.1.1", NULL
    };
    int n = 0; while (frags[n]) n++;
    size_t pos = 0;
    int rounds = (int)(xorshift(rng) % 5) + 1, r;
    for (r = 0; r < rounds && pos < cap - 32; r++) {
        const char *f = frags[xorshift(rng) % (unsigned long)n];
        size_t fl = strlen(f);
        if (pos + fl >= cap) break;
        memcpy(buf + pos, f, fl); pos += fl;
    }
    buf[pos] = '\0';
    return pos;
}

/* ── Main ─────────────────────────────────────────────────────────────── */

typedef size_t (*gen_fn)(char *, size_t, unsigned long *);

int main(int argc, char **argv) {
    long iterations = (argc > 1) ? atol(argv[1]) : 100000;
    unsigned long seed = (argc > 2) ? (unsigned long)atol(argv[2]) : 0xFEEDFACEUL;
    if (seed == 0) seed = (unsigned long)time(NULL);

    printf("HLSE Server Fuzz Harness (JSON + HTTP framing parsers)\n");
    printf("  iterations: %ld\n  seed:       0x%lx\n\n", iterations, seed);

    struct sigaction sa;
    sa.sa_handler = crash_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS,  &sa, NULL);
    sigaction(SIGFPE,  &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);

    gen_fn generators[] = { gen_random, gen_json_like, gen_valid_json, gen_host_like };
    const int n_gen = (int)(sizeof(generators) / sizeof(generators[0]));
    const char *gen_names[] = { "random bytes", "json-like adversarial", "valid json", "host-like adversarial" };
    static const char *keys[] = { "url", "text", "filename", "content" };

    long crashes = 0, invariant_fail = 0, ok = 0;
    long stats[4] = {0, 0, 0, 0};
    char buf[4096];
    char out[4096];
    char esc[4096];
    unsigned long rng = seed;

    long i;
    for (i = 0; i < iterations; i++) {
        int g = (int)(xorshift(&rng) % (unsigned long)n_gen);
        size_t len = generators[g](buf, sizeof(buf), &rng);
        (void)len;
        stats[g]++;

        last_input_len = strlen(buf);
        if (last_input_len < sizeof(last_input))
            memcpy(last_input, buf, last_input_len + 1);

        if (setjmp(crash_jmp) == 0) {
            const char *key = keys[xorshift(&rng) % 4];
            int found;
            size_t esc_len = 0;

            out[0] = '\0';
            found = json_get_string(buf, key, out, sizeof(out));

            /* Invariant: on success, `out` must be a proper C string that
             * fits within the buffer we gave it — the parser must never
             * report success while leaving out[] unterminated. */
            if (found && strnlen(out, sizeof(out)) >= sizeof(out)) {
                invariant_fail++;
                printf("  INVARIANT FAIL (unterminated) gen=%s\n", gen_names[g]);
            } else {
                ok++;
            }

            /* Also fuzz the escaper directly on the same random bytes. */
            esc[0] = '\0';
            json_escape_append(esc, sizeof(esc), &esc_len, buf);
            if (esc_len >= sizeof(esc) || strnlen(esc, sizeof(esc)) >= sizeof(esc)) {
                invariant_fail++;
                printf("  INVARIANT FAIL (escaper overflow) gen=%s\n", gen_names[g]);
            }

            /* Exercise the bounded numeric parser on the raw bytes (including
             * NULs: it receives an explicit length) and the header-line scanner
             * with those bytes embedded as an adversarial field value. Random
             * CR/LF bytes may split or duplicate lines; that is desirable input
             * shape coverage. Neither parser may return success outside the
             * server body cap or an out-of-family status code. */
            {
                size_t cl_value = 0;
                int clrc = parse_content_length_value(buf, len, &cl_value);
                if ((clrc != -1 && clrc != 0 && clrc != 1) ||
                    (clrc == 0 && cl_value > (size_t)MAX_BODY)) {
                    invariant_fail++;
                    printf("  INVARIANT FAIL (content-length value parser) gen=%s\n", gen_names[g]);
                }
            }
            {
                char hdr[2048];
                static const char prefix[] =
                    "POST /api/v1/scan/url HTTP/1.1\r\nContent-Length: ";
                static const char suffix[] = "\r\n\r\n";
                size_t pos = sizeof(prefix) - 1;
                size_t copy = len;
                size_t scan_value = 0;
                int src;
                if (copy > sizeof(hdr) - pos - (sizeof(suffix) - 1) - 1)
                    copy = sizeof(hdr) - pos - (sizeof(suffix) - 1) - 1;
                memcpy(hdr, prefix, pos);
                memcpy(hdr + pos, buf, copy);
                pos += copy;
                memcpy(hdr + pos, suffix, sizeof(suffix) - 1);
                pos += sizeof(suffix) - 1;
                hdr[pos] = '\0';
                src = scan_content_length(hdr, pos, &scan_value);
                if ((src != -1 && src != 0 && src != 1) ||
                    (src == 0 && scan_value > (size_t)MAX_BODY)) {
                    invariant_fail++;
                    printf("  INVARIANT FAIL (content-length header scanner) gen=%s\n", gen_names[g]);
                }
                {
                    RequestLine request_line;
                    int vrc = validate_request_head(hdr, pos, &request_line);
                    if ((vrc != 0 && vrc != REQ_BAD_HEADER_SYNTAX && vrc != REQ_BAD_HOST) ||
                        (vrc == 0 &&
                         (strnlen(request_line.method, sizeof(request_line.method)) >= sizeof(request_line.method) ||
                          strnlen(request_line.path, sizeof(request_line.path)) >= sizeof(request_line.path)))) {
                        invariant_fail++;
                        printf("  INVARIANT FAIL (request-head validator) gen=%s\n", gen_names[g]);
                    }
                }
            }
            {
                int hrc = validate_host_value(buf, len);
                if (hrc != 0 && hrc != 1) {
                    invariant_fail++;
                    printf("  INVARIANT FAIL (host value parser) gen=%s\n", gen_names[g]);
                }
            }
            {
                size_t chunk_value = 0;
                int qrc = parse_chunk_size_line(buf, len, &chunk_value);
                if ((qrc != -1 && qrc != 0 && qrc != 1) ||
                    (qrc == 0 && chunk_value > (size_t)MAX_BODY)) {
                    invariant_fail++;
                    printf("  INVARIANT FAIL (chunk-size parser) gen=%s\n", gen_names[g]);
                }
            }
            {
                char hdr[2048];
                static const char prefix[] =
                    "POST /api/v1/scan/url HTTP/1.1\r\nTransfer-Encoding: ";
                static const char suffix[] = "\r\n\r\n";
                size_t pos = sizeof(prefix) - 1;
                size_t copy = len;
                int trc;
                if (copy > sizeof(hdr) - pos - (sizeof(suffix) - 1) - 1)
                    copy = sizeof(hdr) - pos - (sizeof(suffix) - 1) - 1;
                memcpy(hdr, prefix, pos);
                memcpy(hdr + pos, buf, copy);
                pos += copy;
                memcpy(hdr + pos, suffix, sizeof(suffix) - 1);
                pos += sizeof(suffix) - 1;
                hdr[pos] = '\0';
                trc = scan_transfer_encoding(hdr, pos);
                if (trc != 0 && trc != 1 &&
                    trc != REQ_BAD_TRANSFER_ENCODING &&
                    trc != REQ_UNSUPPORTED_TRANSFER_ENCODING) {
                    invariant_fail++;
                    printf("  INVARIANT FAIL (transfer-encoding scanner) gen=%s\n", gen_names[g]);
                }
            }
        } else {
            crashes++;
            printf("  CRASH on iter %ld, generator=%s, input_len=%zu\n",
                   i, gen_names[g], last_input_len);
            printf("  First 64 bytes: ");
            size_t k;
            for (k = 0; k < 64 && k < last_input_len; k++)
                printf("%02x", (unsigned char)last_input[k]);
            printf("\n");
            if (crashes >= 5) { printf("  Too many crashes, aborting.\n"); return 1; }
        }

        if (i > 0 && i % 10000 == 0)
            printf("  ... %ld iters, ok=%ld crashes=%ld inv_fail=%ld\n",
                   i, ok, crashes, invariant_fail);
    }

    printf("\n=== Fuzz results ===\n");
    printf("  total iterations:   %ld\n", iterations);
    printf("  ok:                 %ld (%.1f%%)\n", ok, 100.0 * ok / iterations);
    printf("  invariant failures: %ld\n", invariant_fail);
    printf("  crashes:            %ld\n", crashes);
    printf("\n  Generator distribution:\n");
    int gi;
    for (gi = 0; gi < n_gen; gi++)
        printf("    %-24s  %ld\n", gen_names[gi], stats[gi]);
    printf("\n");

    if (crashes > 0 || invariant_fail > 0) { printf("FUZZ FAILED\n"); return 1; }
    printf("FUZZ PASSED\n");
    return 0;
}
