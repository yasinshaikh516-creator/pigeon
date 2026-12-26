# Pigeon 3.0 — Submission Package

## Version and commit information

- Project: Pigeon — safe web vulnerability scanner (single-file Python, stdlib only)
- Version: `3.0`
- Repository: `https://github.com/yasinshaikh516-creator/pigeon`
- Original main SHA: `30746078db8f0a6130e554fde4bb3538a532789e`
- Review branch: `pigeon-3.0-review`
- Merge into `main`: normal non-force merge after review checks (see final delivery report for the merge commit / PR URL)
- Backup reference of original main: local branch `backup/main-before-pigeon-3.0-merge` and local tag `backup-main-3074607` (both at `3074607`)

## Deliverables

| Deliverable | Path | Notes |
|---|---|---|
| Source code | `pigeon.py` | Single-file scanner, 17 modules, 6 report formats |
| Test suite | `tests/test_pigeon.py` | 95 unittest tests, local-only fixtures |
| README | `README.md` | Usage, options, scope, security policy, Wapiti comparison, limits |
| Learning guide | `index.html` | Existing learning guide |
| Project report (PDF) | `docs/PIGEON-3.0-REPORT.pdf` | Generated from `docs/PIGEON-3.0-REPORT.html` |
| Project report (HTML source) | `docs/PIGEON-3.0-REPORT.html` | Printable source of the PDF report |
| Commands cheat sheet (PDF) | `docs/Pigeon-3.0-Cheat-Sheet.pdf` | Generated from `docs/Pigeon-3.0-Cheat-Sheet.html` |
| Commands cheat sheet (HTML source) | `docs/Pigeon-3.0-Cheat-Sheet.html` | Hinglish commands for v3.0 |
| Presentation slides | App artifacts (Hinglish + English) | Vault links: `/#artifact=01a2b23f-e37a-747b-b0c5-5fe002269b25` (Hinglish), `/#artifact=01a2b23f-e194-71af-85fe-d0f98c716855` (English) |
| Submission summary | `docs/SUBMISSION.md` | This file: matrix, tests, audit, limits |

Older app artifacts `Pigeon Commands Cheat Sheet` (version 2.2) are superseded by the v3.0 cheat sheet above.

## Feature comparison matrix (Wapiti 3.2.10 vs Pigeon 3.0)

| Feature | Status | Evidence / note |
|---|---|---|
| URL target, scope (url/page/folder/subdomain/domain) | Implemented and tested | Scheme and port stay fixed in every scope |
| Module selection, scan level, start/exclude URL | Implemented and tested | Level 3 = level 2 (no attack modules) |
| Depth, max links/page, max params, limits, time limits, timeout | Implemented and tested | `--max-time`, `--max-attack-time`, `--timeout` |
| Custom headers, User-Agent, SSL verify off | Implemented and tested | Invalid header/control chars rejected |
| Basic auth | Implemented and tested | Local test server |
| Digest auth | Implemented and tested | Local digest auth server |
| NTLM auth | Missing | Not implemented |
| Login form auth / auto-fill | Missing | Safety reason |
| Cookie string, JSON cookie file | Implemented and tested | Values validated |
| Browser cookie import | Missing | Not implemented |
| Crawler (links, forms, GET/POST params, dedupe) | Implemented and tested | Sequential crawl |
| Session save/resume | Implemented and tested | Untrusted input validation, checksum, scope check |
| Concurrency | Partial | Check workers only; crawl sequential |
| HTTP/HTTPS proxy | Partial | Local HTTP proxy tested; real HTTPS CONNECT untested; IP pinning depends on proxy |
| SOCKS / Tor | Missing | Not implemented |
| Intercepting proxy (MITM) | Missing | Not implemented |
| Request/response logging | Partial | Verbose request log + `--log` (redacted); no response body log |
| Redirect/IP safety gate | Implemented and tested | Central gate, IP pinning, redirect limits |
| SQL injection | Partial / heuristic | Error-based single-quote test with baseline compare; Suspected only |
| XSS | Partial / heuristic | Raw reflection only; Suspected only |
| CSRF | Partial / heuristic | Token-name heuristic; Suspected, Low confidence |
| SSRF, XXE, command injection, LDAP injection, CRLF | Missing | Attack payloads; safety reason |
| Path traversal / LFI/RFI, file upload testing | Missing | Attack payloads; safety reason |
| Blind / time-based SQL injection | Missing | Safety reason |
| Open redirect | Implemented and tested | `.invalid` marker, not followed |
| HTTP security headers, cookie security, CORS | Implemented and tested | Cookie values redacted |
| TLS/SSL configuration | Partial | Negotiated version + certificate verify/expiry only |
| Information disclosure (`info`, `comments`, `tech`) | Implemented and tested | Tech fingerprint is partial |
| Backup exposure, directory listing, HTTP methods | Implemented and tested | Backup evidence omits file content |
| Known error disclosure | Implemented and tested | `sqlerror` module |
| Swagger/OpenAPI discovery | Implemented and tested | `api` module + `--swagger` |
| Sitemap.xml discovery | Implemented and tested | Opt-in `--sitemap`, in-scope only, max 100 |
| Headless browser / JavaScript crawling | Missing | Not implemented |
| Reports: HTML, JSON, TXT, CSV, MD, XML | Implemented and tested | Tested for metadata and secret leakage |
| Report redaction | Implemented and tested | Sensitive query values, headers, cookies, secret-like keys masked |

## Test results (final source)

Command: `python -m unittest discover -s tests -v`

- Total tests: **95**
- Passed: **95**
- Failed: **0**
- Skipped: **0**
- Compilation: `python -m py_compile pigeon.py tests/test_pigeon.py` passed
- CLI checks: `--version` prints `Pigeon 3.0`; `--help` lists all options; `--list-modules` lists 17 modules; invalid input exits with code 2; non-localhost target without `--authorized` exits with code 2

Environment: Python 3.12.10 on Windows (Git Bash); local `openssl` available for the local TLS fixture. No public website was scanned.

Test coverage summary (all local controlled fixtures):

- Local HTTP test servers on `127.0.0.1`, mocked DNS, local TLS socket, local digest auth server, local HTTP proxy
- Scope enforcement (url, page, folder, subdomain, domain), scheme/port pinning, IDNA, path traversal in scope checks
- Redirect handling: same-origin, cross-origin credential stripping, chain/loop limits, downgrade block, out-of-scope block
- Private IP policy: base private block/opt-in, link-local/reserved always blocked, loopback only for local targets, all DNS answers checked, rebinding blocked, cross-host private blocked
- Sessions: save/resume, tamper and checksum rejection, scope rejection, no credentials stored
- Redaction: verbose/log/report redaction on all 6 formats, cookie values, secret-key values, backup evidence
- Timeouts and deadlines: request timeout, `--max-time`, `--max-attack-time`, TLS deadline
- Modules: headers, cookies, info, cleartext, comments, csrf, robots, tls, tech, methods, backup, listing, cors, reflection, sqlerror, redirect, api
- Auth: Basic and Digest positive tests; cookie string and JSON cookie file validation
- Reports: all six formats, metadata consistency, empty report, duplicate finding deduplication
- CLI: validation of numeric limits, URL/port/userinfo, headers, cookies, proxy, auth options, session paths

Not performed (and not claimed): real public targets, real HTTPS CONNECT proxy/tunneling, environment proxy variables, SOCKS/Tor, headless browser crawling, NTLM, login-form automation, platform-specific TLS probe behavior on old servers.

## Security audit summary

Issues found and fixed in the final audit pass:

1. **Domain/subdomain scope widened scheme and port** (and IP bases accepted fake subdomains). Fixed: `in_scope` now requires the configured scheme and port for `subdomain`/`domain`, and IP bases match only the exact host. Regression test added; test fixture for cross-origin stripping updated to an in-scope subdomain.
2. **Secret-like compound key values leaked in evidence**. Fixed: `redact_text` now masks values of names containing `password`, `passwd`, `passphrase`, `secret`, `token`, `api_key`/`apikey`, `private_key`, `authorization`, `cookie`, `session` (for example `SECRET_KEY=...`, `API_KEY: ...`). Regression tests added.
3. **Backup module copied the first file line into evidence** (could leak exposed `.env` secrets). Fixed: evidence now contains only HTTP status and size. Regression test across all report formats added.

Previously fixed and still covered by tests:

- Central request gate and per-hop redirect enforcement, loop/chain/downgrade blocking
- DNS pinning and all-answer IP validation, rebinding protection
- Private IP policy: private blocked by default and only base-host opt-in; link-local/reserved/multicast always blocked; loopback only for local configured hosts
- Cross-origin credential stripping (Authorization, Cookie, Proxy-Authorization, token-like headers)
- TLS deadline enforcement and visible proxy skip
- Session untrusted-input validation and scope re-validation
- Report metadata consistency and redaction across all six formats
- CLI input validation with exit code 2 on invalid input

Remaining risks / limitations:

- Heuristic SQLi/XSS/CSRF checks can produce false positives or negatives; findings stay `Suspected`
- Session checksum is unkeyed SHA-256 (detects corruption, not deliberate recomputation)
- Proxy mode delegates destination IP enforcement to the proxy; TLS module is skipped with proxy
- Built-in public suffix list is limited
- Real HTTPS CONNECT proxy, public targets, Tor/SOCKS, NTLM, login-form auto-fill and headless JS are untested or missing

Authorization and scope status: verified by tests; non-localhost targets require `--authorized`; scope keeps scheme and port fixed; session resume rejects out-of-scope URLs.

Credential redaction status: verified by tests across verbose output, log file and all six report formats.

## Known limitations

- SSRF, XXE, command injection, LDAP injection, CRLF injection, path traversal / LFI/RFI, file upload testing, blind/time-based SQLi, XSS payload confirmation: missing (safety reason)
- NTLM, login-form automation, browser cookie import, SOCKS/Tor, MITM proxy, headless browser/JS crawling: missing
- SQLi/XSS/CSRF, TLS audit, concurrency, tech fingerprinting, API discovery, HTTP proxy: partial (see matrix)
- Not production-ready and not full Wapiti parity; use only with written permission or on your own systems

## Responsible use

Use Pigeon only on your own website, your own lab, or a site for which you have written permission. `--authorized` is required for non-localhost targets. Use `--allow-private` only for networks you own. Pigeon does not exploit targets, change data, or hide traffic.
