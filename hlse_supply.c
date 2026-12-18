/*
 * hlse_supply.c — Supply Chain Defense Module
 *
 * Protects against three human-layer supply chain attack vectors:
 *
 *   S1. Package typosquatting  — "pip install reqeusts" (→ requests)
 *   S2. Pastejacking           — hostile commands hidden in copied text
 *   S3. Dependency confusion   — internal package names leaking to public
 *
 * Key insight: typosquatting detection reuses the same Damerau-Levenshtein
 * algorithm used for URL typosquat detection in hlse_core.c. Package
 * registries are just another namespace where humans mistype names.
 *
 * All detection is pure functions. Zero network access. Zero dependencies
 * beyond libc.
 *
 * Build: gcc -O2 -c hlse_supply.c -I.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>
#include <arpa/inet.h>

#include "hlse_supply.h"
#include "hlse_util.h"

/* ═══════════════════════════════════════════════════════════════════════
 * Damerau-Levenshtein distance — delegates to shared hlse_util.
 * ═══════════════════════════════════════════════════════════════════════ */

static int
dl_distance(const char *a, const char *b) {
    return hlse_edit_distance(a, b);
}

/* Map common ecosystem aliases to the canonical registry label used in
 * REGISTRIES ("pip", "npm", "cargo", "go", "gem"). Users say "pypi" or
 * "python" for pip, "crates" for cargo, "rubygems" for gem, etc. — and the
 * CLI help itself advertises "pypi".
 *
 * Returns the canonical label, or NULL when the alias is unknown. A NULL
 * result makes the caller scan ALL registries: a security check must never
 * silently pass just because the caller spelled the ecosystem differently
 * than the internal label (that would be a false-negative — the user thinks
 * they checked the package and got a clean result). */
static const char *
canonical_ecosystem(const char *eco) {
    char low[32];
    size_t i;
    if (!eco || !eco[0]) return NULL;       /* unspecified → scan all       */
    for (i = 0; eco[i] && i < sizeof(low) - 1; i++) {
        char c = eco[i];
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
    }
    low[i] = '\0';

    if (!strcmp(low, "pip")    || !strcmp(low, "pypi")   ||
        !strcmp(low, "python") || !strcmp(low, "pip3")   ||
        !strcmp(low, "pypi.org"))                          return "pip";
    if (!strcmp(low, "npm")    || !strcmp(low, "node")   ||
        !strcmp(low, "nodejs") || !strcmp(low, "yarn")   ||
        !strcmp(low, "pnpm")   || !strcmp(low, "npmjs"))   return "npm";
    if (!strcmp(low, "cargo")  || !strcmp(low, "crates") ||
        !strcmp(low, "crates.io") || !strcmp(low, "rust"))  return "cargo";
    if (!strcmp(low, "go")     || !strcmp(low, "golang") ||
        !strcmp(low, "gomod")  || !strcmp(low, "go.mod"))   return "go";
    if (!strcmp(low, "gem")    || !strcmp(low, "rubygems") ||
        !strcmp(low, "ruby")   || !strcmp(low, "bundler"))  return "gem";
    return NULL;                            /* unknown → fail safe, scan all */
}

/* ═══════════════════════════════════════════════════════════════════════
 * S1: Package Typosquatting Detection
 *
 * Top packages for each ecosystem. Only the most popular are needed —
 * attackers target typosquats of high-download packages.
 * ═══════════════════════════════════════════════════════════════════════ */

static const char *PIP_TOP[] = {
    "requests", "numpy", "pandas", "flask", "django", "boto3",
    "tensorflow", "torch", "pytorch", "scipy", "matplotlib",
    "pillow", "cryptography", "pyyaml", "sqlalchemy", "jinja2",
    "beautifulsoup4", "selenium", "scrapy", "celery",
    "fastapi", "uvicorn", "pydantic", "httpx", "aiohttp",
    "pytest", "setuptools", "wheel", "pip", "virtualenv",
    "black", "mypy", "ruff", "isort", "flake8",
    "paramiko", "fabric", "ansible", "docker", "kubernetes",
    "stripe", "twilio", "sendgrid", "openai", "anthropic",
    "transformers", "langchain", "chromadb", "pinecone",
    "scikit-learn", "xgboost", "lightgbm", "huggingface-hub", "datasets",
    "wandb", "mlflow", "click", "rich", "typer",
    /* High-growth data / infrastructure — active typosquat targets */
    "polars", "dask", "numba", "sympy", "statsmodels",
    "gunicorn", "psycopg2", "redis", "python-dotenv", "pycryptodome",
    /* AI/LLM ecosystem 2024 — active typosquat campaigns */
    "llama-index", "llama_index", "autogen", "crewai", "litellm",
    "qdrant-client", "weaviate-client", "instructor", "haystack-ai",
    /* Azure SDK — targeted due to enterprise credential access */
    "azure-core", "azure-storage-blob", "azure-identity",
    "azure-keyvault-secrets", "azure-mgmt-core",
    /* Monitoring / observability */
    "sentry-sdk", "opentelemetry-api",
    /* Web3 / crypto — typosquat targets for seed-phrase-stealing payloads */
    "web3", "eth-account", "eth-utils", "web3py", "solana", "bitcoinlib",
    NULL
};

static const char *NPM_TOP[] = {
    "express", "react", "vue", "angular", "next", "lodash",
    "axios", "moment", "webpack", "typescript", "eslint",
    "prettier", "jest", "mocha", "chai", "cypress",
    "socket.io", "mongoose", "sequelize", "prisma",
    "tailwindcss", "postcss", "autoprefixer", "vite",
    "nodemon", "pm2", "dotenv", "cors", "helmet",
    "jsonwebtoken", "bcrypt", "passport", "uuid",
    "chalk", "commander", "inquirer", "yargs", "debug",
    "fs-extra", "glob", "rimraf", "cross-env", "concurrently",
    "openai", "langchain", "firebase", "stripe", "aws-sdk",
    "underscore", "rxjs", "date-fns", "zod", "three",
    "d3", "svelte", "nuxt", "graphql", "webpack-cli",
    /* Modern tooling — high-value typosquat targets */
    "vitest", "playwright", "dayjs", "turbo", "esbuild",
    "framer-motion", "storybook", "remix", "astro", "typeorm",
    /* AI/LLM and cloud tooling 2024 */
    "chromadb", "anthropic", "wrangler", "drizzle-orm", "hono",
    "react-query", "better-sqlite3", "sharp", "ioredis", "bullmq",
    "trpc", "next-auth", "nuxt-auth", "lucia", "pocketbase",
    /* High-download utility packages — frequent typosquat campaign targets */
    "semver", "minimist", "node-fetch", "cross-fetch",
    "node-cache", "winston", "morgan", "multer",
    "socket.io-client", "ws", "got", "supertest",
    /* Cloud providers and infra */
    "aws-cdk", "serverless", "netlify-cli", "vercel",
    /* Web3 / crypto — wallet-drainer malware ships as fake ethers/web3 pkgs */
    "ethers", "web3", "wagmi", "viem", "hardhat",
    "@solana/web3.js", "@walletconnect/client", "web3modal",
    NULL
};

static const char *CARGO_TOP[] = {
    "serde", "tokio", "reqwest", "clap", "rand", "regex",
    "chrono", "log", "env_logger", "anyhow", "thiserror",
    "serde_json", "hyper", "actix-web", "axum", "warp",
    "diesel", "sqlx", "rusqlite", "redis",
    "rayon", "crossbeam", "parking_lot", "dashmap",
    "tracing", "tower", "tonic", "prost",
    "sha2", "aes", "ring", "rustls",
    "nom", "syn", "bytes", "futures", "async-trait",
    "serde_yaml", "toml", "indexmap", "itertools", "uuid",
    /* Additional popular crates */
    "rocket", "jsonwebtoken", "mongodb", "openssl", "curve25519-dalek",
    /* 2024 high-growth / high-value typosquat targets */
    "tauri", "leptos", "dioxus", "bevy", "embassy",
    "tokio-tungstenite", "axum-core", "tower-http",
    "sea-orm", "sea-query", "dotenvy",
    /* ML / AI inference — HuggingFace candle, burn, ONNX runtime */
    "candle-core", "candle-nn", "candle-transformers",
    "burn", "burn-core", "burn-tensor",
    "ort", "ndarray", "linfa",
    /* Cryptography / PKI */
    "rcgen", "webpki", "x509-parser", "p256", "ed25519-dalek",
    "chacha20poly1305", "argon2", "pbkdf2",
    NULL
};

static const char *GO_TOP[] = {
    "gin", "echo", "fiber", "chi", "gorilla",
    "gorm", "sqlx", "pgx", "mongo-driver",
    "grpc", "protobuf", "wire", "fx",
    "zap", "logrus", "zerolog", "viper", "cobra",
    "testify", "gomock", "ginkgo",
    "aws-sdk-go", "azure-sdk-for-go", "google-cloud-go",
    "redis", "jwt-go", "validator", "cron", "migrate",
    /* High-value additions 2024 */
    "mux", "httprouter", "negroni", "iris",
    "urfave", "spf13", "hashicorp",
    "golang-jwt", "paseto", "casbin",
    "sarama", "confluent-kafka-go", "nats",
    "docker", "kubernetes", "helm",
    /* Security / crypto — targeted due to credential access */
    "go-jose", "golang-jwt", "oauth2",
    /* Secrets management — SOPS, Vault client */
    "sops", "vault",
    /* AI/LLM tooling 2024 */
    "langchaingo", "go-openai",
    NULL
};

static const char *GEM_TOP[] = {
    "rails", "rake", "bundler", "rspec", "devise", "sidekiq",
    "puma", "unicorn", "sinatra", "activerecord", "activesupport",
    "capistrano", "pundit", "cancancan", "kaminari", "paperclip",
    "carrierwave", "omniauth", "warden", "bcrypt", "dotenv-rails",
    "faraday", "httparty", "rest-client", "aws-sdk-ruby",
    "stripe", "twilio-ruby", "sendgrid-ruby",
    "nokogiri", "pg", "mysql2", "sqlite3", "redis",
    "rswag", "factory_bot_rails", "shoulda-matchers",
    /* High-value targets — active typosquat campaigns */
    "dry-validation", "dry-monads", "sorbet", "rubocop",
    /* Audit / security gems */
    "paper_trail", "brakeman",
    /* Background job / caching */
    "delayed_job", "whenever",
    NULL
};

typedef struct {
    const char        *name;
    const char *const *packages;
} Registry;

static const Registry REGISTRIES[] = {
    { "pip",   PIP_TOP },
    { "npm",   NPM_TOP },
    { "cargo", CARGO_TOP },
    { "go",    GO_TOP },
    { "gem",   GEM_TOP },
    { NULL, NULL }
};

/* Known typosquat attack patterns:
 * - Character swap: requsets → requests
 * - Missing char: reqests → requests
 * - Extra char: requestss → requests
 * - Hyphen confusion: python-dateutil vs python_dateutil
 * - Scope confusion: @types/lodash vs types-lodash              */
static int
normalize_pkg_name(const char *src, char *dst, size_t cap) {
    size_t i, j = 0;
    for (i = 0; src[i] && j < cap - 1; i++) {
        char c = src[i];
        /* Normalize: underscore → hyphen, strip whitespace */
        if (c == '_') c = '-';
        if (c == ' ' || c == '\t') continue;
        dst[j++] = (c >= 'A' && c <= 'Z') ? c + 32 : c;
    }
    dst[j] = '\0';
    return (int)j;
}

PackageVerdict
hlse_check_package(const char *pkg_name, const char *ecosystem) {
    PackageVerdict v;
    char norm[128];
    int ri;
    const char *eco_canon;

    memset(&v, 0, sizeof(v));

    if (!pkg_name || !pkg_name[0]) return v;
    normalize_pkg_name(pkg_name, norm, sizeof(norm));
    eco_canon = canonical_ecosystem(ecosystem);

    for (ri = 0; REGISTRIES[ri].name; ri++) {
        const char *const *pkgs;
        int pi;

        /* Filter by ecosystem when the caller named a recognized one. An
         * unrecognized alias yields eco_canon == NULL → scan every registry
         * (fail safe) rather than silently matching nothing.              */
        if (eco_canon && strcmp(eco_canon, REGISTRIES[ri].name) != 0)
            continue;

        pkgs = REGISTRIES[ri].packages;
        for (pi = 0; pkgs[pi]; pi++) {
            char norm_ref[128];
            int dist;

            normalize_pkg_name(pkgs[pi], norm_ref, sizeof(norm_ref));

            /* Exact match → safe. Record WHICH registry recognised it: the
             * caller uses a non-empty reason here to tell "known-good name"
             * apart from "name I have never heard of". Both are score 0 with
             * 0 matches, but they carry very different residual risk — see the
             * package blind-spot text in hlse_core.c. */
            if (strcmp(norm, norm_ref) == 0) {
                v.score = 0;
                v.n_matches = 0;
                snprintf(v.reason, sizeof(v.reason),
                         "Known package: '%s' is a recognised %s package.",
                         pkgs[pi], REGISTRIES[ri].name);
                return v;
            }

            dist = dl_distance(norm, norm_ref);
            if (dist <= 2 && dist > 0 &&
                v.n_matches < HLSE_SUPPLY_MAX_MATCHES)
            {
                int score_add = (dist == 1) ? 50 : 35;
                snprintf(v.matches[v.n_matches].legit_name,
                         sizeof(v.matches[0].legit_name), "%s", pkgs[pi]);
                snprintf(v.matches[v.n_matches].registry,
                         sizeof(v.matches[0].registry), "%s",
                         REGISTRIES[ri].name);
                v.matches[v.n_matches].distance = dist;
                v.n_matches++;

                if (score_add > v.score) v.score = score_add;
            }
        }
    }

    /* Amplifier: if exactly 1 match with distance 1, very likely typosquat */
    if (v.n_matches == 1 && v.matches[0].distance == 1) {
        v.score = 70;
        snprintf(v.reason, sizeof(v.reason),
                 "Typosquat alert: '%s' is 1 edit from '%s' (%s). "
                 "Did you mean '%s'?",
                 pkg_name, v.matches[0].legit_name,
                 v.matches[0].registry, v.matches[0].legit_name);
    } else if (v.n_matches > 0) {
        snprintf(v.reason, sizeof(v.reason),
                 "Possible typosquat: '%s' is close to %d known package(s)",
                 pkg_name, v.n_matches);
    }

    if (v.score > 100) v.score = 100;
    /* Neutralize terminal control bytes: reason text embeds attacker-controlled
     * package names (from a manifest) that are printed to a terminal (CWE-150). */
    hlse_sanitize_terminal(v.reason);
    return v;
}

/* ═══════════════════════════════════════════════════════════════════════
 * S2: Pastejacking Detection
 *
 * Detects hostile content in text that a user copies from the web:
 *
 *   P1. Hidden newlines    — executes before user can review
 *   P2. curl|bash patterns — remote code execution
 *   P3. Unicode control    — right-to-left override, zero-width chars
 *   P4. Sudo/su injection  — privilege escalation in pasted command
 *   P5. Encoded payloads   — base64 -d | sh, python -c "..."
 *   P6. History evasion    — commands starting with space (bash)
 *   P7. Background exec    — trailing & hides process
 *   P8. Windows LOLBin     — "ClickFix" PowerShell/mshta/certutil one-liners
 * ═══════════════════════════════════════════════════════════════════════ */

/* Case-insensitive substring search. `needle` MUST be lowercase ASCII.
 * O(n*m), fine for paste-sized text; avoids allocating a lowercased copy. */
static int
ci_contains(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0) return 1;
    for (; *hay; hay++) {
        size_t k = 0;
        while (k < nl && hay[k] &&
               (char)tolower((unsigned char)hay[k]) == needle[k])
            k++;
        if (k == nl) return 1;
    }
    return 0;
}

PasteVerdict
hlse_check_paste(const char *text) {
    PasteVerdict v;
    size_t len;

    memset(&v, 0, sizeof(v));
    if (!text) return v;
    len = strlen(text);
    if (len == 0) return v;

    /* P1: Hidden newlines — if text contains \n and looks like a command,
     * the first line executes immediately on terminal paste.            */
    {
        const char *nl = strchr(text, '\n');
        if (nl && (nl - text) < (int)len - 1) {
            /* Check if the first line looks like a command */
            if (text[0] != '#' && len > 5) {
                v.signals |= PASTE_HIDDEN_NEWLINE;
                v.score += 25;
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P1: Hidden newline at position %d — first line "
                    "auto-executes on terminal paste",
                    (int)(nl - text));
            }
        }
    }

    /* P2: curl/wget piped to shell */
    {
        int has_curl = (strstr(text, "curl ") != NULL ||
                       strstr(text, "wget ") != NULL);
        int has_pipe_sh = (strstr(text, "| sh") != NULL ||
                          strstr(text, "| bash") != NULL ||
                          strstr(text, "|sh") != NULL ||
                          strstr(text, "|bash") != NULL ||
                          strstr(text, "| sudo") != NULL ||
                          strstr(text, "| /bin/sh") != NULL ||
                          strstr(text, "| /bin/bash") != NULL ||
                          strstr(text, "| zsh") != NULL ||
                          strstr(text, "|zsh") != NULL ||
                          strstr(text, "| dash") != NULL ||
                          strstr(text, "| ksh") != NULL);
        /* The same remote-code-execution shape written without a pipe:
         *   bash -c "$(curl ...)"   eval "$(curl ...)"   zsh <(curl ...)
         * The download is substituted into an interpreter's argument or
         * stdin instead of piped, so the pipe-only test above scored these
         * 0 while `curl ... | sh` scored 40. Same risk, same score. */
        if (!has_pipe_sh &&
            (strstr(text, "$(curl") || strstr(text, "$(wget") ||
             strstr(text, "`curl") || strstr(text, "`wget") ||
             strstr(text, "<(curl") || strstr(text, "<(wget")) &&
            (strstr(text, "bash") || strstr(text, "sh -c") ||
             strstr(text, "eval") || strstr(text, "zsh") ||
             strstr(text, "source ") || strstr(text, ". <(")))
            has_pipe_sh = 1;
        if (has_curl && has_pipe_sh) {
            v.signals |= PASTE_CURL_PIPE_SH;
            v.score += 40;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P2: Remote code execution — download piped to shell");
        }
    }

    /* P3: Unicode control characters */
    {
        size_t i;
        int rtl_found = 0, zwc_found = 0;
        for (i = 0; i + 2 < len; i++) {
            unsigned char b0 = (unsigned char)text[i];
            unsigned char b1 = (unsigned char)text[i+1];
            unsigned char b2 = (unsigned char)text[i+2];

            /* U+202E RIGHT-TO-LEFT OVERRIDE = E2 80 AE */
            if (b0 == 0xE2 && b1 == 0x80 && b2 == 0xAE) rtl_found = 1;
            /* U+200B ZERO WIDTH SPACE = E2 80 8B */
            if (b0 == 0xE2 && b1 == 0x80 && b2 == 0x8B) zwc_found = 1;
            /* U+200D ZERO WIDTH JOINER = E2 80 8D */
            if (b0 == 0xE2 && b1 == 0x80 && b2 == 0x8D) zwc_found = 1;
            /* U+FEFF BOM / ZERO WIDTH NO-BREAK = EF BB BF */
            if (b0 == 0xEF && b1 == 0xBB && b2 == 0xBF && i > 0)
                zwc_found = 1;
        }
        if (rtl_found) {
            v.signals |= PASTE_UNICODE_CONTROL;
            v.score += 50;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P3: RIGHT-TO-LEFT OVERRIDE character — "
                    "real content may be visually hidden");
        }
        if (zwc_found) {
            v.signals |= PASTE_UNICODE_CONTROL;
            v.score += 20;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P3: Zero-width Unicode character — content may differ "
                    "from what is displayed");
        }
    }

    /* P4: Sudo / su injection */
    if (strstr(text, "sudo ") || strstr(text, "su -c") ||
        strstr(text, "doas ")) {
        v.signals |= PASTE_SUDO_INJECTION;
        v.score += 15;
        if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
            snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                "P4: Privilege escalation command (sudo/su/doas)");
    }

    /* P5: Encoded payloads */
    if (strstr(text, "base64 -d") || strstr(text, "base64 --decode") ||
        strstr(text, "python -c") || strstr(text, "python3 -c") ||
        strstr(text, "perl -e") || strstr(text, "ruby -e") ||
        strstr(text, "node -e") || strstr(text, "php -r") ||
        (strstr(text, "echo ") && strstr(text, "| base64"))) {
        v.signals |= PASTE_ENCODED_PAYLOAD;
        v.score += 30;
        if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
            snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                "P5: Encoded/interpreted payload — obfuscated command");
    }

    /* P5b: decode-and-execute. P5 scores any decoder at 30, so `base64 -d`
     * on its own and `base64 -d | zsh` were indistinguishable, yet only the
     * second runs what it decoded. Piping a decoder into an interpreter is the
     * actual obfuscated-execution shape and gets its own, additive signal. */
    if ((v.signals & PASTE_ENCODED_PAYLOAD) &&
        (strstr(text, "base64 -d") || strstr(text, "base64 --decode") ||
         strstr(text, "| base64")) &&
        (strstr(text, "| sh") || strstr(text, "|sh") ||
         strstr(text, "| bash") || strstr(text, "|bash") ||
         strstr(text, "| zsh") || strstr(text, "|zsh") ||
         strstr(text, "| dash") || strstr(text, "| ksh") ||
         strstr(text, "| python") || strstr(text, "| perl") ||
         strstr(text, "| sudo"))) {
        v.score += 25;
        if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
            snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                "P5b: Decoded output piped into an interpreter — "
                "decode-and-execute");
    }

    /* P6: History evasion — starts with space */
    if (text[0] == ' ' && len > 3) {
        v.signals |= PASTE_HISTORY_EVASION;
        v.score += 15;
        if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
            snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                "P6: Leading space — command won't appear in shell history");
    }

    /* P7: Background execution */
    {
        const char *last_amp = strrchr(text, '&');
        if (last_amp && (last_amp[1] == '\0' || last_amp[1] == '\n') &&
            !(last_amp > text && last_amp[-1] == '&')) {  /* not && */
            v.signals |= PASTE_BACKGROUND_EXEC;
            v.score += 10;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P7: Trailing '&' — command runs in background, "
                    "harder to notice");
        }
    }

    /* P8: Windows "ClickFix" / LOLBin remote execution. ClickFix lures (fake
     * CAPTCHA or browser-update pages) tell the victim to press Win+R and
     * paste a one-liner that runs PowerShell or a living-off-the-land binary.
     * None of the Unix-centric checks above fire on these, yet ClickFix is the
     * dominant 2024-2025 initial-access technique. Matching is case-insensitive
     * and requires a download/exec qualifier so legitimate admin one-liners do
     * not trip it. */
    {
        const char *what = NULL;
        if (ci_contains(text, "powershell") &&
            (ci_contains(text, "-enc ")        || ci_contains(text, "encodedcommand") ||
             ci_contains(text, "downloadstring")|| ci_contains(text, "frombase64string") ||
             ci_contains(text, "iex")          || ci_contains(text, "invoke-expression") ||
             ci_contains(text, "-w hidden")    || ci_contains(text, "windowstyle hidden"))) {
            what = "PowerShell hidden/encoded/download-execute";
        } else if (ci_contains(text, "mshta") &&
                   (ci_contains(text, "http")  || ci_contains(text, "vbscript:") ||
                    ci_contains(text, "javascript:"))) {
            what = "mshta remote/script execution";
        } else if (ci_contains(text, "certutil") &&
                   (ci_contains(text, "urlcache") || ci_contains(text, "-decode"))) {
            what = "certutil download/decode (LOLBin)";
        } else if (ci_contains(text, "regsvr32") && ci_contains(text, "scrobj")) {
            what = "regsvr32 scrobj.dll (Squiblydoo)";
        } else if (ci_contains(text, "bitsadmin") && ci_contains(text, "/transfer")) {
            what = "bitsadmin remote file transfer (LOLBin)";
        } else if (ci_contains(text, "msiexec") && ci_contains(text, "http")) {
            what = "msiexec remote MSI install";
        } else if ((ci_contains(text, "wscript") || ci_contains(text, "cscript")) &&
                   (ci_contains(text, "http") || ci_contains(text, ".vbs") ||
                    ci_contains(text, ".js"))) {
            what = "wscript/cscript remote/script execution (LOLBin)";
        } else if (ci_contains(text, "wmic") &&
                   (ci_contains(text, "process call create") ||
                    ci_contains(text, "os get") )) {
            what = "wmic process creation (LOLBin)";
        } else if (ci_contains(text, "rundll32") &&
                   (ci_contains(text, "http") || ci_contains(text, "javascript"))) {
            what = "rundll32 remote/script execution (LOLBin)";
        } else if (ci_contains(text, "powershell") &&
                   (ci_contains(text, "invoke-restmethod") ||
                    ci_contains(text, "invoke-webrequest") ||
                    ci_contains(text, "iwr ") || ci_contains(text, "irm ") ||
                    ci_contains(text, "iwr\t") || ci_contains(text, "irm\t"))) {
            what = "PowerShell web download (iwr/irm)";
        } else if (ci_contains(text, "forfiles") &&
                   (ci_contains(text, "/p ") || ci_contains(text, "/m ")) &&
                   ci_contains(text, "/c ")) {
            what = "forfiles command execution (LOLBin)";
        } else if (ci_contains(text, "odbcconf") &&
                   (ci_contains(text, "regsvr") || ci_contains(text, "/a "))) {
            what = "odbcconf REGSVR execution (LOLBin)";
        } else if (ci_contains(text, "ms-appinstaller:") ||
                   (ci_contains(text, "appinstaller") &&
                    ci_contains(text, "http"))) {
            what = "ms-appinstaller URI bypass (ClickFix 2025)";
        } else if (ci_contains(text, "osascript") &&
                   (ci_contains(text, "do shell script") ||
                    ci_contains(text, "http") ||
                    ci_contains(text, "curl ") || ci_contains(text, "bash"))) {
            what = "osascript AppleScript shell execution (macOS ClickFix)";
        } else if ((ci_contains(text, "python") || ci_contains(text, "python3")) &&
                   (ci_contains(text, "urllib") || ci_contains(text, "urllib2") ||
                    ci_contains(text, "urlopen") || ci_contains(text, "requests.get")) &&
                   (ci_contains(text, "exec(") || ci_contains(text, "eval(") ||
                    ci_contains(text, ".read()") || ci_contains(text, "subprocess"))) {
            what = "Python download-execute one-liner";
        } else if (ci_contains(text, "regasm") &&
                   (ci_contains(text, "http") || ci_contains(text, ".dll") ||
                    ci_contains(text, ".exe"))) {
            what = "regasm.exe .NET assembly execution (LOLBin)";
        } else if (ci_contains(text, "installutil") &&
                   ci_contains(text, "http")) {
            what = "installutil.exe .NET AppDomain execution (LOLBin)";
        } else if (ci_contains(text, "msiexec") &&
                   (ci_contains(text, "/q") || ci_contains(text, "/quiet")) &&
                   ci_contains(text, "http")) {
            what = "msiexec silent remote MSI install (ClickFix)";
        } else if (ci_contains(text, "expand") &&
                   (ci_contains(text, "http") || ci_contains(text, "\\\\")) &&
                   ci_contains(text, "-f:")) {
            what = "expand.exe remote file download (LOLBin)";
        } else if ((ci_contains(text, "nslookup") || ci_contains(text, "resolve-dnsname")) &&
                   (ci_contains(text, "| cmd") || ci_contains(text, "|cmd") ||
                    ci_contains(text, "| powershell") || ci_contains(text, "|powershell") ||
                    ci_contains(text, "| iex") || ci_contains(text, "|iex") ||
                    ci_contains(text, "| sh") || ci_contains(text, "| bash"))) {
            /* DNS-based ClickFix (Feb 2026): the second stage is fetched as a
             * DNS TXT/Name answer and executed by piping it into an interpreter. */
            what = "DNS lookup output piped into an interpreter (DNS-staged ClickFix)";
        } else if (ci_contains(text, "finger") && ci_contains(text, "@") &&
                   (ci_contains(text, "| cmd") || ci_contains(text, "|cmd") ||
                    ci_contains(text, "| powershell") || ci_contains(text, "| iex") ||
                    ci_contains(text, "| sh") || ci_contains(text, "| bash"))) {
            /* CrashFix (Microsoft, Feb 2026): finger.exe fetches a script from a
             * remote host and the answer is piped straight into a shell. */
            what = "finger output piped into an interpreter (CrashFix)";
        } else if (ci_contains(text, "curl") &&
                   (ci_contains(text, "-o ") || ci_contains(text, "--output ")) &&
                   (ci_contains(text, ".exe") || ci_contains(text, ".ps1") ||
                    ci_contains(text, ".dll") || ci_contains(text, ".bat"))) {
            what = "curl download of executable";
        } else if ((ci_contains(text, "wget") || ci_contains(text, "invoke-webrequest")) &&
                   (ci_contains(text, ".exe") || ci_contains(text, ".ps1") ||
                    ci_contains(text, ".dll") || ci_contains(text, ".bat"))) {
            what = "download of executable via wget/iwr";
        }
        if (what) {
            v.signals |= PASTE_WINDOWS_LOLBIN;
            v.score += 45;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P8: Windows ClickFix / LOLBin — %s", what);
        }
    }

    /* P9: Reverse shell payloads (Unix) */
    {
        int is_revshell = 0;
        /* bash /dev/tcp redirect: bash -i >& /dev/tcp/IP/PORT 0>&1 */
        if (strstr(text, "/dev/tcp/") || strstr(text, "/dev/udp/"))
            is_revshell = 1;
        /* nc / ncat / netcat reverse shell: nc -e or mkfifo pipe */
        if (!is_revshell &&
            (strstr(text, "nc ") || strstr(text, "ncat ") ||
             strstr(text, "netcat ")) &&
            (strstr(text, " -e ") || strstr(text, "mkfifo")))
            is_revshell = 1;
        /* Python socket reverse shell */
        if (!is_revshell &&
            (strstr(text, "socket.") || strstr(text, "connect(")) &&
            (strstr(text, "subprocess") || strstr(text, "os.dup2") ||
             strstr(text, "pty.spawn")))
            is_revshell = 1;
        /* socat reverse shell */
        if (!is_revshell &&
            strstr(text, "socat") &&
            (strstr(text, "EXEC:") || strstr(text, "TCP:")))
            is_revshell = 1;
        if (is_revshell) {
            v.score += 60;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P9: Reverse shell payload (/dev/tcp, nc -e, socat)");
        }
    }

    /* Compound amplifiers */
    if ((v.signals & PASTE_CURL_PIPE_SH) &&
        (v.signals & PASTE_HIDDEN_NEWLINE)) {
        v.score += 15;
        if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
            snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                "Compound: download+pipe+hidden newline — sophisticated "
                "pastejacking attack");
    }
    if ((v.signals & PASTE_SUDO_INJECTION) &&
        (v.signals & PASTE_CURL_PIPE_SH)) {
        v.score += 15;
        if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
            snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                "Compound: sudo + remote code = root-level pastejacking");
    }

    /* P10: Persistence injection — SSH key, crontab, shell startup modification.
     * Appending to ~/.ssh/authorized_keys or (cron|at)tab in a paste is a
     * classic post-exploitation persistence vector; almost never legitimate
     * in a clipboard context. Shell startup modification also covered.     */
    {
        int is_persist = 0;
        const char *why = NULL;
        if ((strstr(text, ".ssh/authorized_keys") &&
             (strstr(text, ">>") || strstr(text, "echo "))) ||
            strstr(text, "> ~/.ssh/authorized_keys")) {
            is_persist = 1; why = "SSH authorized_keys injection";
        } else if (strstr(text, "crontab") &&
                   (strstr(text, "crontab -l") ||
                    strstr(text, "(crontab") ||
                    strstr(text, "| crontab") ||
                    strstr(text, "|crontab"))) {
            is_persist = 1; why = "crontab persistence injection";
        } else if ((strstr(text, ".bashrc") || strstr(text, ".bash_profile") ||
                    strstr(text, ".zshrc")  || strstr(text, ".profile")) &&
                   (strstr(text, "curl ") || strstr(text, "wget ") ||
                    strstr(text, "/dev/tcp") || strstr(text, "bash -i"))) {
            is_persist = 1; why = "shell startup file backdoor injection";
        }
        if (is_persist) {
            v.score += 50;
            if (v.n_reasons < HLSE_PASTE_MAX_REASONS)
                snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                    "P10: Persistence injection — %s", why);
        }
    }

    if (v.score > 100) v.score = 100;
    /* Neutralize terminal control bytes in every reason before it can reach a
     * terminal — the paste command / network data may be attacker-controlled. */
    { int si; for (si = 0; si < v.n_reasons; si++) hlse_sanitize_terminal(v.reasons[si]); }
    return v;
}

/* Parse the first IPv6 hextet without trusting textual prefixes. This keeps
 * lookalikes such as "fc00x" out of the private-range classification while
 * accepting either hexadecimal case. Returns 1 when a nonempty hextet is
 * followed by ':', and stores its value in *hextet. */
static int
ipv6_first_hextet(const char *ip, unsigned int *hextet) {
    unsigned int value = 0;
    int digits = 0;

    while (digits < 4) {
        unsigned char c = (unsigned char)ip[digits];
        unsigned int nibble;

        if (c >= '0' && c <= '9')
            nibble = (unsigned int)(c - '0');
        else if (c >= 'a' && c <= 'f')
            nibble = (unsigned int)(c - 'a') + 10U;
        else if (c >= 'A' && c <= 'F')
            nibble = (unsigned int)(c - 'A') + 10U;
        else
            break;

        value = value * 16U + nibble;
        digits++;
    }

    if (digits == 0 || ip[digits] != ':') return 0;
    *hextet = value;
    return 1;
}

/* Parse the second IPv6 hextet with the same rules as the first: nonempty,
 * hexadecimal in either case, at most four digits, and terminated by ':'.
 * The first parse guarantees that a separator exists, so strchr cannot fail. */
static int
ipv6_second_hextet(const char *ip, unsigned int *hextet) {
    unsigned int first;
    const char *p;
    unsigned int value = 0;
    int digits = 0;

    if (!ipv6_first_hextet(ip, &first)) return 0;
    p = strchr(ip, ':') + 1;

    while (digits < 4) {
        unsigned char c = (unsigned char)p[digits];
        unsigned int nibble;

        if (c >= '0' && c <= '9')
            nibble = (unsigned int)(c - '0');
        else if (c >= 'a' && c <= 'f')
            nibble = (unsigned int)(c - 'a') + 10U;
        else if (c >= 'A' && c <= 'F')
            nibble = (unsigned int)(c - 'A') + 10U;
        else
            break;

        value = value * 16U + nibble;
        digits++;
    }

    if (digits == 0 || p[digits] != ':') return 0;
    *hextet = value;
    return 1;
}

/* IPv6 unique-local (fc00::/7, which includes fd00::/8), link-local
 * (fe80::/10), and the deprecated site-local (fec0::/10, RFC 3879) resolvers
 * are the IPv6 counterparts of the RFC-1918 forwarders N3 already recognizes:
 * non-global space normally owned by the local host, router, or VPN rather
 * than by public Internet infrastructure. fec0::/10 is deprecated, not
 * reallocated: it remains non-global space, so a legacy site-local resolver
 * is no more public infrastructure than a ULA one. The two /10s are
 * contiguous, so 0xfe80..0xfeff is exact — 0xff00 and above stay out. */
static int
is_ipv6_local_resolver(const char *ip) {
    unsigned int first;

    if (!ipv6_first_hextet(ip, &first)) return 0;
    return (first >= 0xfc00U && first <= 0xfdffU) ||
           (first >= 0xfe80U && first <= 0xfeffU);
}

/* ORCHID space was 2001:10::/28 (RFC 4843): cryptographic identifiers, not
 * locators. The allocation was deprecated rather than reassigned to ordinary
 * public use, so a resolver in this historic identifier block is not public
 * Internet infrastructure. The first hextet is exactly 0x2001 and the second
 * is 0x0010..0x001f. Parse both numerically so textual lookalikes and
 * malformed partial hextets stay out. */
static int
is_ipv6_orchidv1_resolver(const char *ip) {
    unsigned int first;
    unsigned int second;

    if (!ipv6_first_hextet(ip, &first) || first != 0x2001U) return 0;
    if (!ipv6_second_hextet(ip, &second)) return 0;
    return second >= 0x0010U && second <= 0x001fU;
}

/* ORCHIDv2 space is 2001:20::/28 (RFC 7343): cryptographic identifiers, not
 * locators, so it cannot be public Internet infrastructure. The first hextet
 * is exactly 0x2001 and the second is 0x0020..0x002f. Parse both numerically
 * so textual lookalikes and malformed partial hextets stay outside. */
static int
is_ipv6_orchidv2_resolver(const char *ip) {
    unsigned int first;
    unsigned int second;

    if (!ipv6_first_hextet(ip, &first) || first != 0x2001U) return 0;
    if (!ipv6_second_hextet(ip, &second)) return 0;
    return second >= 0x0020U && second <= 0x002fU;
}

/* Scan one IPv6 hextet (1..4 hexadecimal digits in either case) at p, stopping
 * at the first non-hex character or after four digits. Returns the digit count
 * consumed and stores the numeric value in *hextet when non-NULL. */
static int
ipv6_scan_hextet(const char *p, unsigned int *hextet) {
    unsigned int value = 0;
    int digits = 0;

    while (digits < 4) {
        unsigned char c = (unsigned char)p[digits];
        unsigned int nibble;

        if (c >= '0' && c <= '9')
            nibble = (unsigned int)(c - '0');
        else if (c >= 'a' && c <= 'f')
            nibble = (unsigned int)(c - 'a') + 10U;
        else if (c >= 'A' && c <= 'F')
            nibble = (unsigned int)(c - 'A') + 10U;
        else
            break;

        value = value * 16U + nibble;
        digits++;
    }

    if (digits > 0 && hextet) *hextet = value;
    return digits;
}

/* Parse the third IPv6 hextet with the same rules as the first two, while also
 * recognizing "::" zero-compression immediately after the second hextet (e.g.
 * "2001:2::1"). When "::" compresses one or more zero groups there, the third
 * hextet is 0x0000 provided the compressed tail is well-formed (at most five
 * remaining hextets and no second "::"). */
static int
ipv6_third_hextet(const char *ip, unsigned int *hextet) {
    unsigned int second;
    const char *p;
    unsigned int value = 0;
    int digits;

    if (!ipv6_second_hextet(ip, &second)) return 0;
    p = strchr(ip, ':') + 1;
    p = strchr(p, ':') + 1;

    if (*p == ':') {
        const char *tail = p + 1;
        int tail_groups = 0;

        if (*tail == ':') return 0;
        while (*tail != '\0') {
            int gdigits = ipv6_scan_hextet(tail, NULL);
            if (gdigits == 0) return 0;
            tail_groups++;
            if (tail_groups > 5) return 0;
            tail += gdigits;
            if (*tail == '\0') break;
            if (*tail != ':') return 0;
            tail++;
            if (*tail == '\0' || *tail == ':') return 0;
        }
        *hextet = 0U;
        return 1;
    }

    digits = ipv6_scan_hextet(p, &value);
    if (digits == 0 || p[digits] != ':') return 0;
    *hextet = value;
    return 1;
}

/* IPv6 benchmarking space is 2001:2::/48 (RFC 5180; IANA Globally Reachable
 * = False): reserved for device benchmarking like IPv4 198.18.0.0/15 (RFC
 * 2544), so it cannot be public Internet infrastructure. The first three
 * hextets are exactly 0x2001, 0x0002, and 0x0000 (either explicit "0" or
 * compressed via "::"). Parse them numerically so textual lookalikes and
 * addresses outside the /48 (such as 2001:2:1::1 or 2001:3::1) stay out. */
static int
is_ipv6_benchmarking_resolver(const char *ip) {
    unsigned int first;
    unsigned int second;
    unsigned int third;

    if (!ipv6_first_hextet(ip, &first) || first != 0x2001U) return 0;
    if (!ipv6_second_hextet(ip, &second) || second != 0x0002U) return 0;
    if (!ipv6_third_hextet(ip, &third)) return 0;
    return third == 0x0000U;
}

/* IPv6 AMT (Automatic Multicast Tunneling) space is 2001:3::/32 (RFC 7450;
 * IANA Globally Reachable = False): reserved for AMT relays/gateways, so it
 * cannot be public Internet infrastructure. The first two hextets are
 * exactly 0x2001 and 0x0003; parse them numerically so textual lookalikes
 * and addresses outside the /32 (such as 2001:4::1) stay out. */
static int
is_ipv6_amt_resolver(const char *ip) {
    unsigned int first;
    unsigned int second;

    if (!ipv6_first_hextet(ip, &first) || first != 0x2001U) return 0;
    if (!ipv6_second_hextet(ip, &second)) return 0;
    return second == 0x0003U;
}

/* SRv6 SID space is 5f00::/16 (RFC 9602; IANA Globally Reachable = False):
 * reserved for Segment Routing over IPv6 segment identifiers, so it cannot
 * be public Internet infrastructure. The /16 is exactly the first hextet
 * 0x5f00; parse it numerically so adjacent space (0x5e00 or 0x5f01) stays
 * out. */
static int
is_ipv6_srv6_resolver(const char *ip) {
    unsigned int first;

    if (!ipv6_first_hextet(ip, &first)) return 0;
    return first == 0x5f00U;
}

/* Parse an IPv6 address into its eight 16-bit hextets. inet_pton is a
 * libc text-conversion function, not a network operation: it performs no
 * socket, resolver, or other network syscall, so the zero-network invariant
 * is preserved while malformed input and alternative spellings are handled
 * by the same well-tested parser the host libc already provides. */
static int
ipv6_parse_hextets(const char *ip, unsigned int out[8]) {
    struct in6_addr addr;
    int i;

    if (inet_pton(AF_INET6, ip, &addr) != 1) return 0;
    for (i = 0; i < 8; i++) {
        out[i] = ((unsigned int)addr.s6_addr[i * 2] << 8) |
                 (unsigned int)addr.s6_addr[i * 2 + 1];
    }
    return 1;
}

/* The IPv6 unspecified address is exactly ::/128 (RFC 4291; IANA Globally
 * Reachable = False). Parse all eight hextets numerically so compressed and
 * expanded spellings denote the same address; nonzero loopback (::1) and
 * every other nonzero address stay outside. */
static int
is_ipv6_unspecified_resolver(const char *ip) {
    unsigned int h[8];
    int i;

    if (!ipv6_parse_hextets(ip, h)) return 0;
    for (i = 0; i < 8; i++) {
        if (h[i] != 0U) return 0;
    }
    return 1;
}

/* IPv4-mapped IPv6 address space is ::ffff:0:0/96 (RFC 4291; IANA Globally
 * Reachable = False): the first five hextets are zero and the sixth is
 * 0xffff, while the final 32 bits carry the embedded IPv4 address. Parse the
 * full address so hexadecimal and dotted-decimal spellings both match while
 * adjacent space such as ::fffe:0:0 stays out. */
static int
is_ipv6_ipv4_mapped_resolver(const char *ip) {
    unsigned int h[8];
    int i;

    if (!ipv6_parse_hextets(ip, h)) return 0;
    for (i = 0; i < 5; i++) {
        if (h[i] != 0U) return 0;
    }
    return h[5] == 0xffffU;
}

/* The local-use IPv4/IPv6 translation prefix is 64:ff9b:1::/48 (RFC 8215;
 * IANA Globally Reachable = False). It is distinct from the globally
 * reachable 64:ff9b::/96 translation prefix, so the first three hextets must
 * be exactly 0x0064, 0xff9b, and 0x0001; both 64:ff9b::/96 and 64:ff9b:2::/48
 * stay out. */
static int
is_ipv6_translation_local_resolver(const char *ip) {
    unsigned int h[8];

    if (!ipv6_parse_hextets(ip, h)) return 0;
    return h[0] == 0x0064U && h[1] == 0xff9bU && h[2] == 0x0001U;
}

/* Discard-only space is 100::/64 (RFC 6666; IANA Globally Reachable =
 * False). The first four hextets are exactly 0x0100, zero, zero, zero. In
 * particular the neighboring dummy prefix 100:0:0:1::/64 is not part of this
 * range and is classified separately below. */
static int
is_ipv6_discard_only_resolver(const char *ip) {
    unsigned int h[8];

    if (!ipv6_parse_hextets(ip, h)) return 0;
    return h[0] == 0x0100U && h[1] == 0U && h[2] == 0U && h[3] == 0U;
}

/* The dummy IPv6 prefix is 100:0:0:1::/64 (RFC 9780; IANA Globally
 * Reachable = False). The first four hextets are exactly 0x0100, zero, zero,
 * one; neighboring 100:0:0:2::/64 space stays out. */
static int
is_ipv6_dummy_prefix_resolver(const char *ip) {
    unsigned int h[8];

    if (!ipv6_parse_hextets(ip, h)) return 0;
    return h[0] == 0x0100U && h[1] == 0U && h[2] == 0U && h[3] == 1U;
}

/* Documentation space is 2001:db8::/32 (RFC 3849; IANA Globally Reachable =
 * False). The first two hextets are exactly 0x2001 and 0x0db8; adjacent
 * 2001:db7::/32 and 2001:db9::/32 space stays out. */
static int
is_ipv6_documentation_2001_resolver(const char *ip) {
    unsigned int h[8];

    if (!ipv6_parse_hextets(ip, h)) return 0;
    return h[0] == 0x2001U && h[1] == 0x0db8U;
}

/* Additional documentation space is 3fff::/20 (RFC 9637; IANA Globally
 * Reachable = False). The /20 is first hextet 0x3fff plus a zero high nibble
 * in the second hextet (0x0000..0x0fff); 3fff:1000:: and adjacent first hextets
 * stay out. */
static int
is_ipv6_documentation_3fff_resolver(const char *ip) {
    unsigned int h[8];

    if (!ipv6_parse_hextets(ip, h)) return 0;
    return h[0] == 0x3fffU && h[1] <= 0x0fffU;
}

/* IPv4 loopback space is 127.0.0.0/8. It is host-local by definition and
 * cannot be public Internet infrastructure; 127.0.0.53 is the usual
 * systemd-resolved stub. Parse the first octet numerically and require the
 * dotted separator so only the /8 is covered. */
static int
is_ipv4_loopback(const char *ip) {
    const char *p = ip;
    int octet = 0;
    int digits = 0;

    while (digits < 3 && *p >= '0' && *p <= '9') {
        octet = octet * 10 + (*p - '0');
        p++;
        digits++;
    }
    return digits > 0 && *p == '.' && octet == 127;
}

/* CGNAT/shared ISP space is 100.64.0.0/10: the second octet is 64..127.
 * Parse that octet instead of matching a broad "100." prefix, which would
 * also swallow ordinary public addresses such as 100.200.0.1. */
static int
is_ipv4_cgnat(const char *ip) {
    const char *p;
    int octet = 0;
    int digits = 0;

    if (strncmp(ip, "100.", 4) != 0) return 0;
    p = ip + 4;
    while (digits < 3 && *p >= '0' && *p <= '9') {
        octet = octet * 10 + (*p - '0');
        p++;
        digits++;
    }
    return digits > 0 && *p == '.' && octet >= 64 && octet <= 127;
}

/* RFC 2544 benchmark-test space is 198.18.0.0/15: the second octet is
 * 18..19. It is reserved for device benchmarking and cannot be public
 * Internet infrastructure. Parse the octet numerically so a broad "198."
 * prefix does not swallow ordinary public addresses outside the range. */
static int
is_ipv4_benchmark(const char *ip) {
    const char *p;
    int octet = 0;
    int digits = 0;

    if (strncmp(ip, "198.", 4) != 0) return 0;
    p = ip + 4;
    while (digits < 3 && *p >= '0' && *p <= '9') {
        octet = octet * 10 + (*p - '0');
        p++;
        digits++;
    }
    return digits > 0 && *p == '.' && octet >= 18 && octet <= 19;
}

/* ═══════════════════════════════════════════════════════════════════════
 * S3: Network Safety Check (ARP / DNS / Gateway integrity)
 *
 * Pure read from /proc and /etc — no network access, no raw sockets.
 *
 *   N1. ARP poisoning    — duplicate MACs for different IPs
 *   N2. Gateway change   — default gw differs from baseline
 *   N3. DNS hijacking    — /etc/resolv.conf points to suspicious IP
 *   N4. Hosts file       — banking/exchange domains redirected
 * ═══════════════════════════════════════════════════════════════════════ */

NetworkVerdict
hlse_check_network(void) {
    NetworkVerdict v;
    memset(&v, 0, sizeof(v));

    /* N1: ARP table — detect duplicate MACs (ARP spoofing indicator) */
    {
        FILE *fp = hlse_open_system_file("/proc/net/arp");
        if (fp) {
            v.sources_read |= HLSE_NET_SRC_ARP;
            char line[256];
            char ips[64][16];     /* up to 64 ARP entries */
            char macs[64][18];
            int count = 0;
            int i, j;

            /* Skip header */
            if (fgets(line, sizeof(line), fp)) {
                while (fgets(line, sizeof(line), fp) && count < 64) {
                    /* Format: IP HW_type Flags HW_address Mask Device */
                    char ip[16], mac[18];
                    if (sscanf(line, "%15s %*s %*s %17s", ip, mac) == 2) {
                        /* Skip incomplete entries (00:00:00:00:00:00) */
                        if (strcmp(mac, "00:00:00:00:00:00") == 0) continue;
                        snprintf(ips[count], sizeof(ips[0]), "%s", ip);
                        snprintf(macs[count], sizeof(macs[0]), "%s", mac);
                        count++;
                    }
                }
            }
            fclose(fp);

            /* Check for duplicate MACs with different IPs */
            for (i = 0; i < count; i++) {
                for (j = i + 1; j < count; j++) {
                    if (strcmp(macs[i], macs[j]) == 0 &&
                        strcmp(ips[i], ips[j]) != 0) {
                        v.score += 60;
                        if (v.n_reasons < HLSE_NET_MAX_REASONS) {
                            snprintf(v.reasons[v.n_reasons], 255,
                                "N1: ARP POISONING — MAC %.17s shared by "
                                "%.15s and %.15s",
                                macs[i], ips[i], ips[j]);
                            v.n_reasons++;
                        }
                    }
                }
            }
        }
    }

    /* N2: Default-route integrity — multiple default routes with identical
     * metric indicate routing injection (malware or rogue DHCP).
     * Reads /proc/net/route; all values are hex little-endian.           */
    {
        FILE *fp = hlse_open_system_file("/proc/net/route");
        if (fp) {
            v.sources_read |= HLSE_NET_SRC_ROUTE;
            char line[256];
            unsigned long gw_hex[8];
            int gw_metric[8];
            int gw_count = 0;
            int i, j;

            if (fgets(line, sizeof(line), fp)) { /* skip header */
                while (fgets(line, sizeof(line), fp) && gw_count < 8) {
                    char iface[16];
                    unsigned long dest, gw, flags;
                    int metric;
                    unsigned long mask;
                    /* Iface Dest Gateway Flags RefCnt Use Metric Mask ... */
                    if (sscanf(line, "%15s %lx %lx %lx %*d %*d %d %lx",
                               iface, &dest, &gw, &flags, &metric, &mask) == 6) {
                        /* Default route: Destination==0, Flags has GATEWAY(0x2) */
                        if (dest == 0UL && (flags & 0x2UL)) {
                            gw_hex[gw_count]    = gw;
                            gw_metric[gw_count] = metric;
                            gw_count++;
                        }
                    }
                }
            }
            fclose(fp);

            /* Flag if multiple default routes share the lowest metric */
            if (gw_count >= 2) {
                int min_metric = gw_metric[0];
                int dup = 0;
                for (i = 1; i < gw_count; i++)
                    if (gw_metric[i] < min_metric) min_metric = gw_metric[i];
                for (i = 0; i < gw_count; i++)
                    if (gw_metric[i] == min_metric) dup++;
                if (dup >= 2) {
                    /* Find the two conflicting gateway IPs */
                    unsigned long ga = 0, gb = 0;
                    for (i = 0; i < gw_count && ga == 0; i++)
                        if (gw_metric[i] == min_metric) ga = gw_hex[i];
                    for (j = i; j < gw_count && gb == 0; j++)
                        if (gw_metric[j] == min_metric && gw_hex[j] != ga)
                            gb = gw_hex[j];
                    v.score += 55;
                    if (v.n_reasons < HLSE_NET_MAX_REASONS) {
                        if (gb) {
                            /* Decode hex little-endian to dotted-decimal */
                            snprintf(v.reasons[v.n_reasons++],
                                sizeof(v.reasons[0]),
                                "N2: ROUTING INJECTION — %d default routes share "
                                "metric %d (possible MITM: gateways "
                                "%lu.%lu.%lu.%lu vs %lu.%lu.%lu.%lu)",
                                dup, min_metric,
                                ga & 0xFF, (ga>>8) & 0xFF,
                                (ga>>16) & 0xFF, (ga>>24) & 0xFF,
                                gb & 0xFF, (gb>>8) & 0xFF,
                                (gb>>16) & 0xFF, (gb>>24) & 0xFF);
                        } else {
                            snprintf(v.reasons[v.n_reasons++],
                                sizeof(v.reasons[0]),
                                "N2: ROUTING INJECTION — %d default routes share "
                                "metric %d (possible MITM)", dup, min_metric);
                        }
                    }
                }
            }
        }
    }

    /* N3: DNS resolver check */
    {
        FILE *fp = hlse_open_system_file("/etc/resolv.conf");
        if (fp) {
            v.sources_read |= HLSE_NET_SRC_RESOLV;
            char line[256];
            int ns_count = 0;

            while (fgets(line, sizeof(line), fp)) {
                char ip[64];
                if (sscanf(line, "nameserver %63s", ip) == 1) {
                    ns_count++;
                    /* Known safe DNS: major public resolvers + RFC-1918 and
                     * the parallel non-global local ranges (including IPv4
                     * loopback), 149.112 (Quad9), 208.67 (OpenDNS),
                     * 64.6 (Verisign), 185.228 (CleanBrowsing), 94.140
                     * (AdGuard), 156.154 (Neustar/UltraDNS), and the
                     * ORCHID/ORCHIDv2 cryptographic-identifier, IPv6
                     * benchmarking, AMT, SRv6 SID, unspecified, IPv4-mapped,
                     * local translation, discard-only, dummy-prefix, and
                     * documentation spaces. "Known" here only suppresses the
                     * unfamiliar-resolver heuristic for space that cannot be
                     * public Internet infrastructure; it does not make the
                     * resolver's answers trusted.                             */
                    int is_known = (
                        strcmp(ip, "1.1.1.1") == 0 ||
                        strcmp(ip, "1.0.0.1") == 0 ||
                        strcmp(ip, "8.8.8.8") == 0 ||
                        strcmp(ip, "8.8.4.4") == 0 ||
                        strcmp(ip, "9.9.9.9") == 0 ||
                        strcmp(ip, "149.112.112.112") == 0 ||
                        strcmp(ip, "208.67.222.222") == 0 ||
                        strcmp(ip, "208.67.220.220") == 0 ||
                        strcmp(ip, "64.6.64.6") == 0 ||
                        strcmp(ip, "64.6.65.6") == 0 ||
                        strcmp(ip, "185.228.168.9") == 0 ||
                        strcmp(ip, "185.228.169.9") == 0 ||
                        strcmp(ip, "94.140.14.14") == 0 ||  /* AdGuard */
                        strcmp(ip, "94.140.15.15") == 0 ||
                        strcmp(ip, "94.140.14.15") == 0 ||
                        strcmp(ip, "156.154.70.1") == 0 ||  /* Neustar/UltraDNS */
                        strcmp(ip, "156.154.71.1") == 0 ||
                        strcmp(ip, "::1") == 0 ||
                        strcmp(ip, "2606:4700:4700::1111") == 0 || /* CF IPv6 */
                        strcmp(ip, "2606:4700:4700::1001") == 0 ||
                        strcmp(ip, "2001:4860:4860::8888") == 0 || /* Google IPv6 */
                        strcmp(ip, "2001:4860:4860::8844") == 0 ||
                        strcmp(ip, "2620:fe::fe") == 0 ||          /* Quad9 IPv6 */
                        strcmp(ip, "2620:fe::9") == 0 ||
                        is_ipv6_local_resolver(ip) ||
                        is_ipv6_orchidv1_resolver(ip) ||
                        is_ipv6_orchidv2_resolver(ip) ||
                        is_ipv6_benchmarking_resolver(ip) ||
                        is_ipv6_amt_resolver(ip) ||
                        is_ipv6_srv6_resolver(ip) ||
                        is_ipv6_unspecified_resolver(ip) ||
                        is_ipv6_ipv4_mapped_resolver(ip) ||
                        is_ipv6_translation_local_resolver(ip) ||
                        is_ipv6_discard_only_resolver(ip) ||
                        is_ipv6_dummy_prefix_resolver(ip) ||
                        is_ipv6_documentation_2001_resolver(ip) ||
                        is_ipv6_documentation_3fff_resolver(ip) ||
                        is_ipv4_loopback(ip) ||
                        is_ipv4_cgnat(ip) ||
                        is_ipv4_benchmark(ip) ||
                        strncmp(ip, "169.254.", 8) == 0 ||
                        strncmp(ip, "10.", 3) == 0 ||
                        strncmp(ip, "192.168.", 8) == 0 ||
                        (strncmp(ip, "172.", 4) == 0 &&
                         atoi(ip + 4) >= 16 && atoi(ip + 4) <= 31)); /* RFC-1918 only */
                    if (!is_known) {
                        v.score += 20;
                        if (v.n_reasons < HLSE_NET_MAX_REASONS)
                            snprintf(v.reasons[v.n_reasons++],
                                sizeof(v.reasons[0]),
                                "N3: Unfamiliar DNS resolver: %s "
                                "(verify this is your ISP or VPN)", ip);
                    }
                }
            }
            fclose(fp);

            if (ns_count == 0) {
                v.score += 15;
                if (v.n_reasons < HLSE_NET_MAX_REASONS)
                    snprintf(v.reasons[v.n_reasons++], sizeof(v.reasons[0]),
                        "N3: No DNS nameserver configured in resolv.conf");
            }
        }
    }

    /* N4: /etc/hosts banking/exchange redirect check */
    {
        FILE *fp = hlse_open_system_file("/etc/hosts");
        if (fp) {
            v.sources_read |= HLSE_NET_SRC_HOSTS;
            char line[512];
            const char *sensitive_domains[] = {
                /* US banks */
                "chase.com", "bankofamerica.com", "wellsfargo.com",
                "citi.com", "usbank.com", "capitalone.com", "pnc.com",
                /* Payment */
                "paypal.com", "venmo.com", "cashapp.com", "zelle.com",
                "stripe.com", "square.com",
                /* Crypto exchanges */
                "coinbase.com", "binance.com", "kraken.com",
                "blockchain.com", "bitfinex.com", "bybit.com",
                "okx.com", "kucoin.com", "crypto.com", "gate.io",
                /* Crypto wallets / DeFi */
                "metamask.io", "ledger.com", "trezor.io",
                "exodus.com", "trustwallet.com", "phantom.app",
                /* EU neobanks */
                "revolut.com", "wise.com", "n26.com", "ing.com",
                "transferwise.com",
                /* JP banks */
                "smbc.co.jp", "mufg.jp", "mizuhobank.co.jp",
                "rakuten-bank.co.jp", "japanpost.jp",
                /* KR banks */
                "kbstar.com", "ibk.co.kr", "nonghyup.com", "shinhan.com",
                /* CN payment */
                "alipay.com", "pay.weixin.qq.com",
                NULL
            };

            while (fgets(line, sizeof(line), fp)) {
                int di;
                if (line[0] == '#' || line[0] == '\n') continue;
                /* Skip localhost entries */
                if (strstr(line, "127.0.0.1") && strstr(line, "localhost"))
                    continue;
                if (strstr(line, "::1") && strstr(line, "localhost"))
                    continue;

                for (di = 0; sensitive_domains[di]; di++) {
                    if (strstr(line, sensitive_domains[di])) {
                        v.score += 50;
                        if (v.n_reasons < HLSE_NET_MAX_REASONS)
                            snprintf(v.reasons[v.n_reasons++],
                                sizeof(v.reasons[0]),
                                "N4: HOSTS FILE REDIRECT — banking domain "
                                "'%s' redirected (possible pharming attack)",
                                sensitive_domains[di]);
                        break;
                    }
                }
            }
            fclose(fp);
        }
    }

    if (v.score > 100) v.score = 100;
    /* Neutralize terminal control bytes in every reason before it can reach a
     * terminal — the paste command / network data may be attacker-controlled. */
    { int si; for (si = 0; si < v.n_reasons; si++) hlse_sanitize_terminal(v.reasons[si]); }
    return v;
}
