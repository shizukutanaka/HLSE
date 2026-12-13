# HLSE Feature Map

Point-in-time map measured on 2026-12-14 against source commit
`9c78d272c5336b360406a6c287ff462608ee8729` (the base of this documentation
branch). HLSE's existing documentation is English, so this map is English too.

Measurement rules used here:

- Command behavior marked **measured** was run in this checkout on Linux.
- Counts marked **design count** were counted from the current source/DOM, not
  through a real browser or external service.
- Items that could not be measured in this lane are explicitly listed as
  unverified near the end. Do not treat older counts in README/AGENTS as
  invariant; re-run the commands in §4 when precision matters.

## 1. Feature inventory

### 1.1 Command-line interface (`hlse_core`)

| Feature | Entry point | Implementation identifiers | Notes |
|---|---|---|---|
| Interactive demo | `./hlse_core` with no arguments | `main` (`hlse_cli.c`) | Measured: exit 0, 28 stdout lines, no stderr. Prints examples and a small demo. |
| Auto-detect URL vs text | `./hlse_core <input>` | `main`, `hlse_scan`, `check_url`, `hlse_check_text` | Direct URL input is the shortest scanning path. Text inputs also get embedded-URL extraction through `hlse_scan`. |
| Text scam scan | `./hlse_core text "<message>"` | `cmd_text`, `hlse_scan`, `hlse_check_text` | Detects social-engineering signals, evasion-normalized text, and invisible prompt-injection carriers. |
| Directory scan | `./hlse_core scan <directory>` | `cmd_scan`, `hlse_scan_secrets`, `hlse_check_file`, `hlse_check_invisible_carriers` | Recursive CI scan for secrets, file masquerade, phishing URLs embedded in text, and invisible instruction carriers. Emits a `scan_summary` in JSON mode. |
| Git-history secret scan | `./hlse_core scan <directory> --git-history` | `scan_git_history`, `git_history_open` | Streams `git log --all -p` and scans added lines. Uses `fork`+`execlp`, not a shell. |
| Ransomware / SMB / MBR scan | `./hlse_core protect <path> [--ransomware|--smb|--mbr|--net]` | `cmd_protect`, `hlse_protect_scan` | Read-only. Without a module flag it runs the modules applicable to the target. |
| UEFI/ESP scan | `./hlse_core esp [path]` | `cmd_esp`, `hlse_esp_verify` | Default path is `/boot/efi`; scans `.efi` files for high-specificity ransom/bootkit strings. |
| Package typosquat check | `./hlse_core package <name> [pip|npm|cargo|go|gem]` | `cmd_package`, `hlse_check_package` | Offline comparison against static popular-package tables. The single-name usage text omits `gem`, but the registry normalizer accepts it; manifest mode documents `gem`. |
| Manifest scan | `./hlse_core package --manifest <file> [eco]` | `cmd_package`, `manifest_name_pip`, `manifest_name_npm`, `hlse_check_package` | Scans dependency names in requirements-style or `package.json` manifests and emits `manifest_summary` in JSON mode. |
| Pastejacking / ClickFix check | `./hlse_core paste "<command>"` | `cmd_paste`, `hlse_check_paste` | Detects hidden newlines, download-and-execute forms, reverse shells, Windows LOLBins, encoded payloads, and related paste-and-run lures. |
| Network safety check | `./hlse_core network` | `cmd_network`, `hlse_check_network` | Read-only host inspection of `/proc/net/arp`, `/proc/net/route`, `/etc/resolv.conf`, and `/etc/hosts`; no sockets or packets. |
| Secret scan | `./hlse_core secret "<text>"` or `./hlse_core secret --stdin` | `cmd_secret`, `hlse_scan_secrets` | Scans a supplied blob or stdin for credential patterns and structural secret forms. |
| Email-header forensics | `./hlse_core email "<headers>"` or `./hlse_core email --stdin` | `cmd_email`, `hlse_check_email_headers` | SPF/DKIM, Reply-To/display-name mismatch, Received-chain, and BEC-adjacent signals; body text is also classified as advisory context. |
| Clipboard crypto-swap check | `./hlse_core clipboard "<copied>" "<pasted>"` | `cmd_clipboard`, `hlse_check_crypto_swap` | Compares copy/paste values for same-chain cryptocurrency address substitution and vanity look-alikes. |
| File masquerade check | `./hlse_core file <path>` | `cmd_file`, `hlse_check_file`, `hlse_check_filename` | Double extensions, magic-byte mismatch, Unicode bidi/RLO tricks, lure names, and content/name coverage disclosure. |
| System hardening audit | `./hlse_core audit` | `cmd_audit`, `hlse_audit_all`, `hlse_audit_hardening_index` | Runs eight host audit modules and reports a hardening index plus evidence-coverage gaps. |
| Pipe mode | `./hlse_core --stdin [--json]` | `stdin_mode` | One input per line, auto-detected as URL or text. |
| Built-in tests | `./hlse_core --self-test` | `cli_self_test`, `text_self_test` | URL and text unit-test entry points used by `make test`. |
| Corpus benchmark | `./hlse_core --benchmark` | `cli_benchmark` | Reports precision, recall, false-positive rate, and F1. |
| Stable pattern registry | `./hlse_core --list-patterns [--json]` | `list_patterns` | Measured JSON registry count: 62 pattern IDs. |
| Version | `./hlse_core --version` or `-V` | `HLSE_VERSION`, `hlse_version` | Measured CLI output: `hlse_core 1.0.113 (built Dec 14 2026)` in this lane. |
| Help | `./hlse_core --help` or `-h` | `print_usage` | Measured: exit 0, 56 stderr lines, no stdout. |

### 1.2 Global CLI flags and integration features

| Feature / flag | Implementation identifiers | Notes |
|---|---|---|
| `--json` | `json_out`, kind-specific JSON printers in `hlse_cli.c` | Machine-readable output. The `schema/` directory currently contains 15 JSON Schema files, measured by listing `schema/*.schema.json`. |
| `--sarif` | `sarif_add`, `sarif_emit` | SARIF 2.1.0 output for scan-oriented CI integration. |
| `-q` / `--quiet` | `quiet` | Suppresses stdout by redirecting it to `/dev/null`; exit code remains the signal. |
| `--fail-on <tier>` | `g_fail_threshold` | Exit gate accepts `log`, `alert`, `block`, `isolate`, or an integer 0..100. Default is 60 (`block`). |
| `--from <channel>` | `g_from_channel`, `channel_delta` | Adds a delivery-channel prior for URL/text risk. Accepted channels: `email`, `sms`, `dm`, `qr`, `manual`. Ignored with a note for `email` headers. |
| `--baseline <file>` | `hlse_baseline_load`, `hlse_baseline_has` | Suppresses scan findings whose fingerprint is listed. A missing/unreadable baseline is a usage error. |
| `--fingerprints` | `g_emit_fingerprints` | Emits scan fingerprints for generating a baseline; fingerprint generation exits 0. |
| Inline suppression | `hlse_scan_suppress` | A source line containing `hlse:allow` suppresses findings attributable to that line. |
| `--patterns <file>` | `hlse_patterns_load`, `hlse_register_custom_secret_pattern`, `hlse_register_custom_brand` | Runtime custom secret and brand registry without rebuilding. |
| `--syslog` | `hlse_alert_init`, `hlse_alert_emit` | Optional local syslog sink (`LOG_AUTHPRIV`). |
| `--log-file <file>` | `hlse_alert_init`, `hlse_alert_emit` | Optional append-only JSONL sink, opened 0600 and `O_NOFOLLOW`. |
| `--` end-of-options | `argc_flags`, `argv_remove` | Prevents scan operands such as `--log-file` from being parsed as flags. |

### 1.3 HTTP server and web dashboard (`hlse-server`)

| Feature | Entry point | Implementation identifiers | Notes |
|---|---|---|---|
| Health endpoint | `GET /api/v1/health` | `handle_connection` | Measured response on this build: `{"status":"ok","engine":"1.0.113","server":"1.1.0"}`. |
| Version endpoint | `GET /api/v1/version` | `handle_connection` | Returns the engine version. |
| URL scan API | `POST /api/v1/scan/url` | `respond_scan` | Body `{"url":"..."}`. Measured malicious sample returned score 100, severity 4, action `ISOLATE`. |
| Text scan API | `POST /api/v1/scan/text` | `respond_scan` | Body `{"text":"..."}`. |
| Secret scan API | `POST /api/v1/scan/secrets` | `respond_secrets` | Body `{"text":"..."}`; returns findings. |
| File scan API | `POST /api/v1/scan/file` | `respond_file` | Body `{"filename":"...","content":"..."}`; combines filename/masquerade signals with a secret scan of supplied content. |
| Static dashboard | `GET /`, `/app.js`, `/style.css` | `serve_static` | Fixed three-route allowlist; request paths are not used to construct filesystem paths. |
| Dashboard URL tab | Browser button `URL` | `tab-url`, `in-url` (`web/index.html`) | Default active tab. |
| Dashboard message tab | Browser button `Message` | `tab-text`, `in-text` | Text scam scan. |
| Dashboard secrets tab | Browser button `Secrets` | `tab-secrets`, `in-secrets` | Secret scan. |
| Dashboard file tab | Browser button `File` | `tab-file`, `in-file`, `file-hint` | Reads the file in the browser and posts filename plus text content to the local server. |
| Dashboard scan action | Browser button `Scan` | `scan-form`, `scan-btn`, `postScan` | `postScan` in `web/app.js` dispatches to the selected endpoint. |
| Dashboard sample fill | Browser button `Try a sample` | `sample-btn`, `SAMPLES` | Hidden on the file tab. |
| Result rendering | Result panel | `result`, `empty-state`, `renderScan`, `renderSecrets`, `renderFile` | Score gauge, action badge, reasons/findings. |
| Engine version pill | Dashboard header | `engine-version` | Filled from `/api/v1/health`. |

Server startup flags are `--host` (default `127.0.0.1`), `--port` (default
`8080`), and `--webroot` (default `./web`); implementation: `usage`, `main` in
`hlse_server.c`.

### 1.4 C library (`libhlse.so`)

The shared library is built by `make lib` / `make all` and measured here with
87 dynamic `hlse_*` exports (`nm -D --defined-only libhlse.so`). The public
entry points are declared in these headers:

| API family | Header | Main identifiers |
|---|---|---|
| Unified scan, URL analysis, score mapping, advisories | `hlse_core.h` | `hlse_scan`, `hlse_check_url`, `hlse_action_for_score`, `hlse_severity_for_score`, `hlse_remediation_for`, `hlse_blindspot_for`, `hlse_exoneration_for`, `hlse_url_exoneration`, `hlse_classify_url_attack`, `hlse_url_pattern_id`, `hlse_version` |
| Text analysis and prompt-injection carriers | `hlse_text.h` | `hlse_check_text`, `hlse_check_invisible_carriers`, `hlse_text_action_for_score`, `hlse_classify_text_attack`, `hlse_text_pattern_id`, `hlse_text_triage`, `hlse_text_verify`, `hlse_text_objective`, `hlse_text_cascade`, `hlse_text_confidence` |
| Secrets, custom patterns/brands, email, clipboard | `hlse_secrets.h` | `hlse_scan_secrets`, `hlse_secret_confidence`, `hlse_register_custom_secret_pattern`, `hlse_clear_custom_secret_patterns`, `hlse_custom_secret_pattern_count`, `hlse_check_email_headers`, `hlse_register_custom_brand`, `hlse_clear_custom_brands`, `hlse_custom_brand_count`, `hlse_check_crypto_swap`, `hlse_validate_crypto_address` |
| Supply chain | `hlse_supply.h` | `hlse_check_package`, `hlse_check_paste`, `hlse_check_network` |
| File masquerade | `hlse_file.h` | `hlse_check_file`, `hlse_check_filename` |
| Ransomware, SMB/netdrive, MBR/GPT/ESP | `hlse_protect.h` | `hlse_protect_scan`, `hlse_ransomware_check_directory`, `hlse_ransomware_check_shadow_deletion`, `hlse_netdrive_check_mounts`, `hlse_netdrive_check_path`, `hlse_smb_check_canary`, `hlse_smb_check_log`, `hlse_mbr_verify`, `hlse_gpt_verify`, `hlse_esp_verify` |
| System audit | `hlse_audit.h` | `hlse_audit_ssh`, `hlse_audit_permissions`, `hlse_audit_dns`, `hlse_audit_cron`, `hlse_audit_path`, `hlse_audit_shellrc`, `hlse_audit_sudoers`, `hlse_audit_systemd_user`, `hlse_audit_all`, `hlse_audit_hardening_index` |
| Alert sink | `hlse_alert.h` | `hlse_alert_init`, `hlse_alert_emit`, `hlse_alert_emit_url`, `hlse_alert_emit_text`, `hlse_alert_shutdown` |
| Utilities | `hlse_util.h` | `hlse_shannon_entropy`, `hlse_shannon_entropy_str`, `hlse_edit_distance`, `hlse_is_high_entropy_benign_magic`, `hlse_open_system_file`, `hlse_json_escape`, `hlse_crc32`, `hlse_base62_6`, `hlse_chi_square_uniform`, `hlse_aws_account_from_key`, `hlse_base64url_decode`, `hlse_sanitize_terminal` |

Important boundary: `hlse_gpt_verify` is exported and tested, but grep shows
no call from `hlse_cli.c`; the CLI's `protect --mbr` path uses `hlse_mbr_verify`.
There is no resident daemon or continuous `inotify`/`fanotify` monitoring feature
in the current CLI.

### 1.5 Build, test, and packaging entry points

| Feature | Entry point | Notes |
|---|---|---|
| Default build | `make` / `make all` | Builds `hlse_core`, `libhlse.so`, and `hlse-server`. |
| CLI-only build | `make cli` | Builds `hlse_core`. |
| Library-only build | `make lib` | Builds `libhlse.so`. |
| Static binary | `make static` | Builds `hlse_core_static`; Linux uses `-static-pie`. |
| HTTP server | `make server`, `make server-check` | Builds and smoke-tests `hlse-server`. |
| Full test gate | `make test` | Runs unit, property, module, server, corpus, CLI-integration, and privacy-tripwire suites. |
| Warning gate | `make check-warnings` | Strict warnings in CLI and library compilation modes. |
| Sanitizer gate | `make asan-test` | ASan/UBSan self-test, benchmark, and representative paths. |
| Fuzz gates | `make fuzz`, `make fuzz-asan` | Six harnesses: text, secrets, supply, file, URL, server JSON parser. |
| Coverage | `make coverage` | gcov-based local coverage report. |
| Rootless install | `make install` | Installs under `~/.local` by default. |
| Workflow installation helper | `make install-workflows` | Copies example CI YAML into `.github/workflows/`; not part of normal use. |

## 2. Core flows to first success

“Operation” means one shell command or one explicit browser action, after the
source tree is already present. A fresh clone would add the clone operation as
step zero.

| Flow | Operations to first success | Status |
|---|---:|---|
| CLI malicious-URL verdict | 2 shell commands: (1) `make` or `make all`; (2) `./hlse_core 'https://paypal.com@evil.xyz/login'` | **Measured.** Build succeeded. Scan printed `ISOLATE [100]` and exited 1. |
| CLI benign-URL verdict | Same build step, then `./hlse_core 'https://github.com'` | **Measured.** Output began `OK    https://github.com`, included a canonical-domain note and blind-spot disclosure, exit 0. |
| HTTP API scan | 4 shell commands from a clean build tree: (1) `make server`; (2) start `./hlse-server --host 127.0.0.1 --port 18080 --webroot ./web`; (3) `curl .../api/v1/health`; (4) POST a URL to `/api/v1/scan/url` | **Measured.** Health returned engine `1.0.113`, server `1.1.0`; POST returned score 100 / severity 4 / `ISOLATE` for the sample above. Port 18080 was used only to avoid collisions; default is 8080. |
| Dashboard URL scan | Design count: 4 operations after build: start server, open `http://127.0.0.1:8080`, click `sample-btn`, click `scan-btn` | **Design count from DOM/source, not browser-measured in this lane.** If typing rather than sampling, entering the URL is one additional user action. |
| Library scan | Design count: 3 operations after source checkout: `make lib`, compile a program including `hlse_core.h` and linking `-lhlse -lm`, run it | **Not measured in this lane.** README documents the compile shape; no sample program was compiled here. |

## 3. Limits and constants

### 3.1 Scoring, severity, and process exits

| Constant | Effective value | Source identifier / evidence |
|---|---:|---|
| Score range | 0..100 | `Verdict`, `TextVerdict`, and module verdict structs |
| SAFE | 0..14 | `hlse_action_for_score` / spec table |
| LOG | 15..39 | same |
| ALERT | 40..59 | same |
| BLOCK | 60..79 | same |
| ISOLATE | 80..100 | same |
| Severity integers | 0..4 corresponding to SAFE..ISOLATE | `hlse_severity_for_score` |
| Default threat exit gate | score ≥ 60 | `g_fail_threshold` default |
| Exit codes | 0 safe, 1 threat at/above gate, 2 usage error | `print_usage`; measured with ALERT 50 → exit 0 and ISOLATE 100 → exit 1 |

### 3.2 Parser and detector capacities

| Area | Limit / count | Source identifier / evidence |
|---|---:|---|
| URL host buffer | 255 usable bytes (`MAX_HOST` 256; longer host fails parsing) | `MAX_HOST`, `parse_url` |
| URL path buffer | 1023 usable bytes (`MAX_PATH` 1024; longer path truncated) | `MAX_PATH`, `parse_url` |
| Pipe-mode input line | 2047 bytes maximum per `fgets` read (`MAX_URL` 2048) | `MAX_URL`, `stdin_mode` |
| Text normalization window | 8191 usable bytes (`normalized[8192]`, `lower[8192]`) | `hlse_check_text` |
| URL reason slots | 12 reasons × 128 bytes | `Verdict` in `hlse_core.h` |
| Text reason slots | 16 reasons × 192 bytes | `TextVerdict` in `hlse_text.h` |
| Secret finding slots | 16 | `HLSE_SECRET_MAX_FINDINGS` |
| Email reason slots | 8 | `HLSE_EMAIL_MAX_REASONS` |
| File reason slots | 8 | `HLSE_FILE_MAX_REASONS` |
| Paste reason slots | 8 | `HLSE_PASTE_MAX_REASONS` |
| Network reason slots | 8 | `HLSE_NET_MAX_REASONS` |
| Protection reason slots | 16 | `HLSE_PROTECT_MAX_REASONS` |
| Audit finding slots | 32 | `HLSE_AUDIT_MAX_FINDINGS` |
| Package matches returned | 5 | `HLSE_SUPPLY_MAX_MATCHES` |
| Built-in secret patterns | 61 prefix patterns, plus 7 structural forms | counted from `SECRET_PATTERNS`; structural forms grep-verified in `hlse_scan_secrets` |
| Popular package corpus | 369 names total: pip 91, npm 107, cargo 75, go 52, gem 44 | counted from `PIP_TOP`, `NPM_TOP`, `CARGO_TOP`, `GO_TOP`, `GEM_TOP` |
| Clipboard chain families | 16 chain families; BTC and LTC each have multiple address formats | `CryptoType` enum and `crypto_type_name` |
| Custom secret patterns | 64 | `HLSE_CUSTOM_SECRET_MAX` |
| Custom brands | 32 brands, up to 4 owned domains each | `HLSE_CUSTOM_BRAND_MAX`, `HLSE_CUSTOM_BRAND_DOMAINS` |
| Stable pattern IDs | 62 | measured from `./hlse_core --list-patterns --json` |
| JSON Schemas | 15 files | measured by listing `schema/*.schema.json` |

### 3.3 Directory scan and file inspection

| Area | Limit / behavior | Source identifier / evidence |
|---|---|---|
| Scan recursion depth | 20 | `max_depth` in `cmd_scan` |
| Directory stack | 512 entries; push condition uses `sp < 510` | `stack[512]` in `cmd_scan` |
| Directory path buffer | 4096 bytes | `stack` / `cur_path` in `cmd_scan` |
| Full path buffer | 8192 bytes; longer paths skipped | `fullpath` in `cmd_scan` |
| Per-line scan buffer | 4096 bytes | `line[4096]` in `cmd_scan` |
| Per-file scan budget | 8 MiB (`8u * 1024u * 1024u`) | `SCAN_BUDGET` in `cmd_scan` |
| Skipped directory names | `node_modules`, `__pycache__`, `.venv`, `venv`, `env`, `vendor`, `build`, `dist`, `target`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.cargo`, `.npm`, `coverage`, `.next`, `.git`, `.svn`, `.hg` | `SKIP_DIRS` in `cmd_scan` |
| Dotfiles | scanned, except `.` and `..` | `cmd_scan` |
| Symlinks | neither followed nor read | `lstat` + `O_NOFOLLOW` logic in `cmd_scan` |
| File magic inspection head | 4096 bytes | `head[4096]` in `hlse_file.c` |
| ESP per-file scan window | 256 KiB | `ESP_SCAN_BYTES` |
| SARIF finding cap | 4096 | `SARIF_MAX_FINDINGS` |
| Secret/email stdin blob | 1 MiB static buffer; overflow is drained and warned as non-authoritative | `stdin_buf[1u << 20]`, `read_stdin_all` |

### 3.4 Protection/network/host constants

| Area | Limit / behavior | Source identifier / evidence |
|---|---|---|
| Ransomware entropy signal | more than half of at least 5 files above 7.5 bits/byte | `hlse_ransomware_check_directory` |
| Partial-encryption signal | at least 3 text/config files with low-entropy headers and high-entropy body slices | same |
| SMB canary recency | accessed within 300 seconds | `hlse_smb_check_canary` |
| SMB connection flood | more than 100 connect lines | `hlse_smb_check_log` |
| SMB mass enumeration | more than 1000 open/opendir lines | same |
| SMB mass rename | more than 50 rename lines; compound threshold also uses >500 opens + >20 renames | same |
| Network evidence sources | 4: `/proc/net/arp`, `/proc/net/route`, `/etc/resolv.conf`, `/etc/hosts` | `HLSE_NET_SRC_*` |
| Protection module bitmask | ransomware 0x01, network drive 0x02, SMB 0x04, MBR 0x08, ESP 0x10; `HLSE_PROTECT_ALL` is 0x0f (ESP standalone) | `hlse_protect.h` |
| Audit modules | 8 public audit functions combined by `hlse_audit_all` | `hlse_audit.h` |

### 3.5 HTTP server/dashboard constants

| Area | Limit / behavior | Source identifier / evidence |
|---|---:|---|
| Bind address | `127.0.0.1` default | server `usage` / `main` |
| Port | 8080 default | same |
| Request header cap | 8192 bytes | `MAX_HEADER` |
| Request body cap | 65536 bytes (64 KiB) | `MAX_BODY` |
| Receive timeout | 10 seconds | `RECV_TIMEOUT_S` |
| Listen backlog | 128 | `BACKLOG` |
| Concurrent connections | 64; excess receives 503 | `MAX_CONCURRENT` |
| Rate limit | 300 requests per 60 seconds per source IP; excess receives 429 | `RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW_S` |
| Rate-limit table | 256 buckets | `RATE_LIMIT_BUCKETS` |
| Static route allowlist | 3 routes: `/`, `/app.js`, `/style.css` | `serve_static` |
| Dashboard file picker cap | 60000 bytes; UI text says “60 KB max” | `f.size > 60000` in `web/app.js` |

### 3.6 Build/export measurements

| Measurement | Value in this lane | Command used |
|---|---:|---|
| Engine version | 1.0.113 | `./hlse_core --version` |
| Server version | 1.1.0 | `/api/v1/health` |
| Dynamic `hlse_*` exports | 87 | `nm -D --defined-only libhlse.so` |
| Local unstripped binary sizes | `hlse_core` 501200 bytes; `libhlse.so` 394152 bytes; `hlse-server` 403832 bytes | `stat -c '%n %s'` after `make all` |

## 4. How to re-verify this map

Run from the repository root after `git fetch` and confirming the intended commit:

```sh
# Build and measure versions/exports/artifacts
make all
./hlse_core --version
nm -D --defined-only libhlse.so | awk '$3~/^hlse_/ {n++} END{print n+0}'
stat -c '%n %s' hlse_core libhlse.so hlse-server

# Re-measure the CLI first-success flow
./hlse_core 'https://paypal.com@evil.xyz/login'; echo "exit=$?"
./hlse_core 'https://github.com'; echo "exit=$?"

# Re-measure server behavior (choose a free port)
./hlse-server --host 127.0.0.1 --port 18080 --webroot ./web &
pid=$!
curl -fsS http://127.0.0.1:18080/api/v1/health
curl -fsS -X POST http://127.0.0.1:18080/api/v1/scan/url \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://paypal.com@evil.xyz/login"}'
# In this Linux lane SIGINT set the stop flag but did not interrupt an idle
# accept() because signal() restarted it; use KILL only for the test process
# started above. Interactive shutdown behavior is listed as unverified below.
kill -KILL "$pid" 2>/dev/null || true

# Re-count registries/corpora/schemas
./hlse_core --list-patterns --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["count"])'
printf 'schema_count='; ls schema/*.schema.json | wc -l
python3 - <<'PY'
import re
s=open('hlse_supply.c').read()
for name in ['PIP_TOP','NPM_TOP','CARGO_TOP','GO_TOP','GEM_TOP']:
    a=s.index('static const char *'+name+'[]')
    b=s.index('NULL',a)
    print(name, len(re.findall(r'"[^"]+"\s*,',s[a:b])))
s=open('hlse_secrets.c').read()
a=s.index('static const SecretPattern SECRET_PATTERNS[]')
b=s.index('{ NULL, 0, 0, NULL, NULL, 0 }',a)
print('SECRET_PATTERNS', len(re.findall(r'^\s*\{\s*"',s[a:b],re.M)))
PY

# Full verification suite; read the actual printed totals rather than
# relying on stale counts in documentation.
make test

# Focused quality gates
make check-warnings
make bench
make asan-test
make privacy-check
make fuzz          # parser changes only; this is the long gate
```

Expected stable invariants (not every numeric total): corpus F1 should remain
1.000, false-positive rate 0.0%, strict-warning count 0, sanitizer errors 0,
and the privacy tripwire should find no network syscalls in analysis modules.
If `make test` stops in a suite, report the suite and its printed pass/fail
counts rather than treating any README/AGENTS total as authoritative.

### Unverified in this lane

- Browser rendering and the real click feel of the dashboard; the dashboard
  operation count above is a DOM/source design count. Scripted SIGINT cleanup
  was measured as insufficient for an idle server in this Linux lane (the
  process remained in `accept()` until killed); interactive Ctrl-C behavior in
  a terminal was not separately verified.
- Real block-device MBR/GPT behavior and a real populated UEFI ESP. The lane
  environment did not provide a suitable device.
- macOS/FSEvents behavior; measurements were on Linux.
- The header-comment latency figures (about 17 µs clean / 170 µs malicious)
  were not benchmarked here and should not be quoted as fresh measurements.
- External package-registry freshness. Package detection is an offline static
  corpus comparison; no network lookup was performed or expected.
