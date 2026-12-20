/* hlse_core_internal.h -- internals shared by the engine and product binaries.
 * NOT part of the public API (that is hlse_core.h): nothing here is stable,
 * and library users must not include it. */
#ifndef HLSE_CORE_INTERNAL_H
#define HLSE_CORE_INTERNAL_H

#include "hlse_core.h"   /* Verdict */

#define MAX_URL    2048
#define MAX_HOST    256
#define MAX_PATH   1024

/* The URL engine entry point the CLI's per-line and scan paths call directly
 * (hlse_scan wraps it with text handling). */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("hidden")))
#endif
Verdict check_url(const char *raw_url);

/* Strict decimal parser shared by command-line numeric options and config
 * values: no prefix-only acceptance, no silent integer truncation, and no
 * out-of-range result. Leading whitespace/sign handling is strtol's. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("hidden")))
#endif
int hlse_parse_long_range(const char *token, long min, long max, long *out);

#endif /* HLSE_CORE_INTERNAL_H */
