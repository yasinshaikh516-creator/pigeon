# Pigeon 3.0

Pigeon is a safe web vulnerability scanner written in Python. It crawls a website and runs passive checks plus safe active detection checks. It does not exploit targets, does not change website data, and does not hide traffic with a proxy or Tor.

> **Responsible use:** Use Pigeon only on your own website, your own lab, or a site for which you have written permission. Localhost is always allowed. Any other target requires the `--authorized` flag. Pigeon does not exploit targets, change data, or hide traffic.

## Table of Contents

- [Kali Linux Installation and Usage](#kali-linux-installation-and-usage)
- [Localhost Testing Guide](#localhost-testing-guide)
- [Report Generation and Locations](#report-generation-and-locations)
- [Command-Line Options](#command-line-options)
- [Modules](#modules)
- [Scan Levels](#scan-levels)
- [Scope Rules](#scope-rules)
- [Authorization and Network Safety](#authorization-and-network-safety)
- [Troubleshooting](#troubleshooting)
- [Running the Tests](#running-the-tests)
- [Detailed Behaviour and Limitations](#detailed-behaviour-and-limitations)
- [Wapiti 3.2.10 vs Pigeon](#wapiti-3210-vs-pigeon)
- [Requirements and Supported Platforms](#requirements-and-supported-platforms)
- [Learning Guide](#learning-guide)
- [License](#license)

## Kali Linux Installation and Usage

Pigeon is a single-file Python script. It uses only Python standard-library modules and does not require any additional `pip` packages. Kali Linux already includes Python 3 and Git.

### Install on Kali Linux

Open a terminal and run:

```bash
sudo apt update
sudo apt install -y git python3

git clone https://github.com/yasinshaikh516-creator/pigeon.git
cd pigeon

python3 --version
python3 pigeon.py --version
```

Expected output:

- `python3 --version` prints Python 3.x (Python 3.8 or newer is required; tested on Python 3.12).
- `python3 pigeon.py --version` prints `Pigeon 3.0`.

No `pip install` step is needed. If you already cloned the repository, update it with:

```bash
cd ~/pigeon && git pull
```

### Check the CLI

```bash
python3 pigeon.py --help
python3 pigeon.py --list-modules
```

`--help` prints all options. `--list-modules` prints the 17 modules (9 passive and 8 active).

### Basic usage on localhost

```bash
# Run all modules against a local test server
python3 pigeon.py -u http://127.0.0.1:8000/

# Run only passive checks (no active requests)
python3 pigeon.py -u http://127.0.0.1:8000/ --passive-only

# Write an HTML report
python3 pigeon.py -u http://127.0.0.1:8000/ -o report.html

# Write a JSON report
python3 pigeon.py -u http://127.0.0.1:8000/ -f json -o report.json

# Run the test suite
python3 -m unittest discover -s tests -v
```

### Usage on any other target

A non-localhost target requires `--authorized`:

```bash
python3 pigeon.py -u https://example.com/ --authorized -o report.html
```

Run this only if you own the target or have written permission to test it.

## Localhost Testing Guide

You can practise safely with a local test server. Open two terminals.

**Terminal 1** — start a local web server:

```bash
mkdir -p ~/pigeon-lab
cd ~/pigeon-lab
echo "PIGEON local security test" > index.html
python3 -m http.server 8000 --bind 127.0.0.1
```

Keep this terminal open. **The server must remain running while the scan executes.** If you close it or press `Ctrl+C`, Pigeon gets connection errors.

**Terminal 2** — run the scan and open the report:

```bash
cd ~/pigeon
python3 pigeon.py -u http://127.0.0.1:8000/ -o pigeon-report.html
xdg-open pigeon-report.html
```

`xdg-open` opens the HTML report in your default browser on Kali Linux. If no browser opens, open the file path printed by Pigeon manually.

Stop the test server when you are done with `Ctrl+C` in Terminal 1.

## Report Generation and Locations

Pigeon writes a report at the end of every scan and prints the path:

```text
[+] Report written to: pigeon-report.html
```

- **Format:** set with `-f` / `--format`: `html` (default), `json`, `txt`, `csv`, `md`, or `xml`.
- **Location:** the report is saved in the current working directory, or at the path given with `-o` / `--output`.
- **Default file name:** if `-o` is not given, the file is named `pigeon-report` plus the format extension, for example `pigeon-report.html` or `pigeon-report.json`.
- **Open an HTML report on Kali:** `xdg-open report.html`.

Examples:

```bash
python3 pigeon.py -u http://127.0.0.1:8000/
python3 pigeon.py -u http://127.0.0.1:8000/ -o reports/scan.html
python3 pigeon.py -u http://127.0.0.1:8000/ -f json -o report.json
python3 pigeon.py -u http://127.0.0.1:8000/ -f md -o report.md
```

If Pigeon cannot write the report file, it prints an error and exits with code 2.

Each finding contains: severity, status (`Confirmed` or `Suspected`), confidence (High/Medium/Low), module, URL, parameter (if any), evidence, detail, and fix advice. Reports also include the scan configuration, target, scope, timestamps, blocked requests, errors, and `tls_status`.

## Command-Line Options

| Option | Description |
|---|---|
| `-u, --url` | Target URL (http/https only; `user:pass@` is not allowed) |
| `-m, --modules` | Module list, or `all` (default) |
| `--list-modules` | List all modules and exit |
| `--level` | `1` passive only, `2` passive + safe active (default), `3` same as 2 |
| `--passive-only` | Skip active modules |
| `-v, --verbose` | Show each request and page (sensitive query values are redacted); use `-vv` for more |
| `-f, --format` | Report format: `html` (default), `json`, `txt`, `csv`, `md`, `xml` |
| `-o, --output` | Report file name or path |
| `--scope` | `url`, `page`, `folder` (default), `subdomain`, or `domain` |
| `--max-pages` | Maximum number of pages to crawl (default 25, minimum 1) |
| `-d, --depth` | Crawl depth (0 = no limit) |
| `-s, --start` | Extra URL to start the scan from (must be in scope) |
| `-x, --exclude` | Exclude URLs that contain this text |
| `--max-links-per-page` | Maximum links to follow per page (0 = all) |
| `--max-params` | Maximum parameters to test per URL or form (default 100, minimum 1) |
| `--max-files-per-dir` | Maximum backup file names to check per folder (default 10, minimum 1) |
| `--max-time` | Time limit for the whole scan in seconds (0 = no limit) |
| `--max-attack-time` | Time limit for active checks only in seconds (0 = no limit) |
| `--delay` | Pause between requests in seconds (default 0.2; 0 or more) |
| `-t, --timeout` | Request timeout in seconds (greater than 0, maximum 3600) |
| `-H, --header` | Custom header, for example `-H "X-Test: 1"` (no newline/control characters) |
| `-A, --user-agent` | Custom User-Agent (no newline/control characters) |
| `-C, --cookie` | Cookie string, for example `-C "session=abc"` (no newline/control characters) |
| `--cookie-file` | JSON cookie file (object or list; name=value text/number, no newlines) |
| `--auth-type` | `basic` (default) or `digest` |
| `--auth-user`, `--auth-password` | HTTP auth username and password |
| `--insecure`, `--no-ssl-verify` | Do not verify TLS certificates (for local test servers) |
| `--proxy` | HTTP/HTTPS proxy, for example `--proxy http://127.0.0.1:8080` (no userinfo allowed) |
| `--concurrency` | Number of check workers (1–32, default 1). Crawling always stays sequential |
| `-p, --param` | Active-test only these parameter names |
| `--skip` | Skip active checks on this parameter |
| `-r, --remove` | Remove this parameter from crawled URLs |
| `--swagger` | Read Swagger/OpenAPI docs and crawl their API paths too |
| `--sitemap` | Read a scoped `sitemap.xml` and add in-scope URLs to the queue (max 100) |
| `--allow-private` | Explicit opt-in for a private (RFC1918/ULA) base host (your own network only) |
| `--session` | Save scan state to a file |
| `--resume` | Resume a saved scan |
| `--clean-session` | Delete the session file when the scan ends |
| `--log` | Also save output to a log file |
| `--authorized` | Confirm permission (not required for localhost) |
| `--version` | Show the version |

Invalid values (negative or zero timeout, wrong concurrency, wrong limits, malformed URL or port, URL userinfo, header injection, invalid cookie JSON, malformed proxy) produce a clear error and exit code 2.

## Modules

Pigeon has 17 modules.

**Passive modules** (no extra requests; they only read crawled pages):

- `headers` — missing security headers (CSP, X-Frame-Options, HSTS, etc.)
- `cookies` — cookie flags: Secure, HttpOnly, SameSite (cookie values are redacted in the report)
- `info` — version leaks from the Server and X-Powered-By headers
- `cleartext` — plain HTTP pages and password fields over HTTP
- `comments` — sensitive keywords in HTML comments
- `csrf` — POST form missing a CSRF-like token field (Suspected, Low confidence; heuristic only)
- `robots` — paths exposed by `robots.txt`
- `tls` — TLS version and certificate expiry/verification for HTTPS targets (limited; see below)
- `tech` — technology and CMS fingerprint (WordPress, Drupal, Joomla, Django, Laravel, etc.)

**Active modules** (safe detection — they only look for signs):

- `methods` — allowed HTTP methods and TRACE
- `backup` — `.env`, `.git`, backup files, config backups
- `listing` — directory listing
- `cors` — CORS misconfiguration
- `reflection` — reflected input (possible XSS sign, Suspected, heuristic)
- `sqlerror` — possible SQL injection from SQL error text (Suspected, heuristic; compared against a baseline)
- `redirect` — open redirect (with a fake `.invalid` marker; does not follow the redirect)
- `api` — exposed Swagger/OpenAPI documentation

## Scan Levels

- `--level 1`: passive modules only; no active requests.
- `--level 2` (default): passive plus safe active detection modules.
- `--level 3`: same as level 2. Pigeon has no attack modules.

## Scope Rules

- `url` / `page`: only that exact URL (same scheme, host, port, normalized path, and query).
- `folder` (default): same scheme, host, and port, and the normalized path must stay inside the base folder. The site root `/` is not automatically included when the base is outside it. For example, with base `/app/`, `/` and `/application/` are out of scope. Before the path check, Pigeon percent-decodes, collapses repeated slashes, and removes dot-segments (`..`, `%2e%2e`) so encoded traversal cannot widen the scope.
- `subdomain`: the base host and its subdomains. Scheme and port stay the same.
- `domain`: up to the registrable domain. Scheme and port stay the same. Pigeon uses a built-in public suffix list (for example `co.uk`), so scanning `example.co.uk` does not put `another.co.uk` in scope. For an unknown two-letter ccTLD, scope stays conservative (only the base host and its subdomains). For an IP base, both `subdomain` and `domain` allow only that exact host (same scheme and port); fake subdomains and other ports are out of scope. Hostnames are normalized to IDNA (punycode).
- `--exclude` matches text.

## Authorization and Network Safety

All HTTP requests go through one central gate (`Scanner.request` / `authorize_request`). Every request and every redirect hop runs these checks:

- URL format (http/https only, no userinfo, no control characters, valid port).
- Scope check (rules above).
- After DNS resolution, **every** resolved IP is checked (not only one). Policy:
  - Public IP: allowed.
  - Loopback (`localhost`, `127.x`, `::1`): allowed only when the configured target host is itself `localhost` or a literal loopback IP (local testing). A normal domain that resolves to loopback is blocked.
  - Private (RFC1918 / ULA): blocked by default, even for the base host. Explicit opt-in `--allow-private` is required, and it applies only to the configured base host. Loopback targets work without it. Non-localhost targets also require `--authorized`.
  - Link-local (for example `169.254.169.254`), reserved, multicast, and unspecified addresses are always blocked, even with `--allow-private`.
  - Any host other than the base host (for example a subdomain in domain scope) must resolve to public IPs only.
- The validated IP is pinned for the connection (to prevent DNS rebinding), with the Host header and TLS SNI set to the original hostname.
- Redirects are handled manually: maximum 5 redirects, loop detection, invalid redirect targets blocked, and HTTPS-to-HTTP downgrades blocked.
- Same-origin redirects are followed. Out-of-scope redirects are not followed.
- On cross-origin redirects, sensitive headers such as `Authorization`, `Cookie`, `Proxy-Authorization`, and token/key/session headers are stripped. Same-origin redirects keep credentials.
- Blocked requests appear in the report (`blocked_requests`) and in verbose logs with the reason.

### `--authorized` requirement

For any target that is not localhost or a literal loopback IP, Pigeon stops with exit code 2 until you add `--authorized`. Use it only when you own the target or have written permission to test it.

### `--allow-private` restrictions

- Private addresses (RFC1918 / ULA) are blocked by default, including on the base host.
- `--allow-private` is an explicit opt-in and applies only to the configured base host on your own network.
- `--allow-private` does not bypass `--authorized`: a private non-localhost target still needs both flags.
- Link-local, reserved, multicast, and unspecified addresses stay blocked even with `--allow-private`.
- Non-base hosts in the same scan must still resolve to public IPs only.

```bash
# Private network target on your own lab (needs both flags)
python3 pigeon.py -u http://10.0.0.5/ --authorized --allow-private
```

### Network limitations

- With `--proxy`, Pigeon hands the connection to the proxy; IP pinning and destination IP checks then depend on the proxy. URL scope checks still apply. The TLS check is skipped with `--proxy` (the reason appears in the report errors).
- DNS pinning happens after hostname resolution. If a server returns multiple IPs for one hostname, every resolved IP is checked. If any IP is disallowed, the whole request is blocked. DNS is resolved again on every hop, so rebinding attempts are blocked too.

## Troubleshooting

### Python problems

- `python3: command not found` — install Python 3: `sudo apt install -y python3`.
- `python3 --version` shows a version older than 3.8 — install a newer Python 3 from your distribution.
- `python3 pigeon.py --version` fails — make sure you are inside the `pigeon` folder (`cd pigeon`).

### Git problems

- `git: command not found` — install Git: `sudo apt install -y git`.
- `git clone` fails with a network or DNS error — check your internet connection, then run the clone again.
- `fatal: destination path 'pigeon' already exists` — the folder exists already; run `cd pigeon && git pull` to update it.
- `sudo apt update` fails — check your network and `sources.list`; `apt update` needs internet access.

### Permission problems

- `Permission denied` when running `python3 pigeon.py` from inside a folder you do not own — work in your home folder, for example `~/pigeon`.
- `Permission denied` when writing the report — choose a writable path with `-o ~/report.html`.
- Do not run Pigeon itself with `sudo`. It needs no root rights and works from a normal user account.
- If `xdg-open` says the file does not exist, check the exact path printed in `[+] Report written to: ...` and run it from that folder.

### Connection errors

- `Connection refused` or connection errors on `http://127.0.0.1:8000/` — the local test server is not running, or it is on a different port. Start the server in Terminal 1 and keep it running during the scan.
- `Address already in use` when starting the test server — port 8000 is busy. Use another port, for example `python3 -m http.server 8081 --bind 127.0.0.1`, and scan `http://127.0.0.1:8081/`.
- `STOP: This target is not your computer.` (exit code 2) — you scanned a non-localhost target without permission. Add `--authorized` only if you have written permission.
- Requests to a private address are shown as blocked — add `--allow-private` for your own lab network (together with `--authorized` for a non-localhost target).
- `Error: --...` messages with exit code 2 — an option value is invalid. Check `python3 pigeon.py --help`.
- TLS errors on a local HTTPS test server — add `--insecure` for your local test server only.

## Running the Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite runs 95 unittest tests: local HTTP test servers (127.0.0.1), mocked DNS, a local self-signed TLS fixture, a local digest auth server, and a local HTTP proxy. No external site is contacted. The local self-signed TLS test needs the `openssl` CLI; if it is missing, that test is skipped.

## Detailed Behaviour and Limitations

### robots.txt, sitemap, and folder scope

`robots.txt` always lives at the site root. In a folder-level scan (for example `/app/`), the root `robots.txt` is out of scope, so Pigeon does not request it. The `robots.txt` check runs only in root-scope scans.

With `--sitemap`, Pigeon reads `sitemap.xml` in the base folder once (if it is in scope). Only in-scope `<loc>` URLs are added to the queue (max 100). Out-of-scope or external sitemap URLs are ignored. This is opt-in and does not change default crawl behaviour.

### Time limits

- `--max-time` applies to the whole scan: crawl, passive modules, active modules, and every request timeout. No new work is scheduled after the deadline.
- `--max-attack-time` applies to active checks separately.
- If a time limit stops the scan early, the output prints a line, the summary has `stopped_by_time: true` and `stop_reason` (`max_time` or `max_attack_time`), and the report shows it (HTML, TXT, MD, XML, JSON).
- Both TLS socket connections of the `tls` module also use the remaining `--max-time` deadline. If the deadline passes, the TLS check is skipped and the reason appears in `errors` and `tls_status`.

### Session file security

Session files (`--session` / `--resume`) are treated as untrusted input.

- The file contains a format marker, format version, Pigeon version, target, scope, and a SHA-256 checksum. The checksum catches accidental corruption and simple edits, but it is not signed with a secret key and is not tamper-proof. Real safety comes from validating every field.
- On load, Pigeon checks the schema, types, string lengths, URL formats, collection sizes, and file size (max 20 MB). Malformed JSON, missing fields, wrong types, wrong version/magic, checksum mismatch, or a different target or scope are rejected (`ValueError`, exit code 2).
- Every URL that can send a request (visited, queue, pages, page final_url, forms, form `page` and `action_url`, tested targets) is validated again against the current scope. A tampered file with an out-of-scope URL is rejected completely; scanner state stays unchanged.
- Session files do not contain credentials: page cookies are saved empty, response headers such as `Set-Cookie`/`Cookie`/`Authorization`/token are dropped, password and token-like form input values are blanked, and config (headers, cookie) is not saved.
- Session files do contain crawled page bodies and URLs (target data), so keep the file private.
- Older v3.0 session files created before this correction are incompatible with the new format and are rejected.

### Authentication limitations

- Basic auth: implemented and tested (local server).
- Digest auth: implemented and positively tested against a local digest server (IMPLEMENTED, tested).
- NTLM, login-form auto-fill, browser cookie import: MISSING (safety or scope reason). Pigeon does not type passwords into login forms.
- Auth credentials are stripped on cross-origin redirects. Digest credentials are also not used on cross-origin hops.

### TLS module limitations

The `tls` module checks only two things: the negotiated protocol version (probe for old TLS/SSL versions) and certificate verification/expiry. Cipher suites, renegotiation, OCSP, HSTS behaviour, and a full chain audit are not covered. `--insecure` applies to HTTP requests only; the TLS module verifies certificates separately. With `--proxy`, the TLS check is skipped and the reason appears in `errors`. A connection/TLS failure shows a visible reason and is not counted as a pass. The summary includes `tls_status` (not applicable / skipped / protocol probe failed / certificate verification failed / etc.). Both TLS connections respect the remaining `--max-time` deadline. The TLS probe depends on the OpenSSL security level; old local servers can fail the probe, and the error is shown as an error.

### SQLi, XSS, and CSRF detection limitations

- `sqlerror`: adds a single quote to a parameter value, looks for database error text, and compares against a baseline response with the original value (whitespace and case normalized). If the error text is already in the baseline, no finding is made (fewer false positives). Findings are always `Suspected`. Pigeon does not confirm SQL injection, does not extract data, and does not run blind or time-based tests.
- `reflection`: sends a unique marker (with quotes and angle brackets) and checks whether it comes back in the response body *raw* (without HTML encoding). HTML-encoded reflections are not reported. Evidence contains a small context snippet around the marker. Findings are always `Suspected`; Pigeon does not confirm browser rendering or script execution.
- `csrf`: only checks whether a POST form has a token-like field name. Token randomness, rotation, or server-side checks are not verified. So the finding is `Suspected` with Low confidence. SameSite cookies or Origin checks may also protect the form.
- Destructive payloads, blind, time-delay, and out-of-band tests are MISSING (safety reason).

### Concurrency (actual behaviour)

`--concurrency N` runs only check workers (modules and active parameter targets) in parallel. Crawling is always sequential (one thread). Findings, request counter, blocked list, tested targets, and module errors are updated under a lock. Verbose output lines from parallel workers can be mixed.

### Sensitive data handling

- In verbose output, log files, and reports, sensitive query parameter values (password, token, session, key, secret, auth, csrf, etc.) are replaced with `***`.
- Request headers, cookie values, and the Authorization header are never printed or reported. Cookie findings show only the cookie name and flags.
- Module errors and exception text are redacted.
- Values from `-H`, `-C`, `--cookie-file`, and `--auth-password` are not included in the report config (only boolean flags).
- Finding titles, URLs, evidence, details, and fixes are all redacted. Besides `password=...`, compound key names such as `SECRET_KEY=...`, `API_KEY: ...`, and `X-Api-Key=...` are also masked with `***`.
- `backup` module evidence does not include file content (only HTTP status and size), so secrets from an exposed `.env`/config do not leak into the report.
- All report formats (HTML, JSON, TXT, CSV, MD, XML) have a credential/query-token leakage test.

## Wapiti 3.2.10 vs Pigeon

This table is an honest comparison of features.

| Feature | Status | Note |
|---|---|---|
| URL target, scope (url/page/folder/subdomain/domain) | IMPLEMENTED | tested; built-in suffix list (limited) |
| Module selection, scan level, start/exclude URL | IMPLEMENTED | level 3 = level 2 |
| Depth, max links/page, max params, time limits, timeout | IMPLEMENTED | tested |
| Custom headers, User-Agent, SSL verify off | IMPLEMENTED | tested |
| Basic auth | IMPLEMENTED | tested |
| Digest auth | IMPLEMENTED | positively tested against a local digest server |
| NTLM auth | MISSING | |
| Login form auth / auto-fill | MISSING | safety reason |
| Cookie string, JSON cookie file | IMPLEMENTED | tested; values validated |
| Browser cookie import | MISSING | |
| Crawler (links, forms, GET/POST params, dedupe) | IMPLEMENTED | tested; sequential |
| Session save/resume | IMPLEMENTED | validated untrusted input, checksum; tested |
| Concurrency | PARTIAL | check workers parallel; crawl sequential |
| HTTP/HTTPS proxy | PARTIAL | tested against a local HTTP proxy; real HTTPS CONNECT proxy and public targets untested; IP pinning depends on the proxy |
| SOCKS / Tor | MISSING | no PySocks/Tor |
| Intercepting proxy (MITM) mode | MISSING | |
| Request/response logging | PARTIAL | verbose request log + `--log` (redacted); no response body log |
| Redirect/IP safety gate | IMPLEMENTED | central gate, IP pinning, redirect limits; tested with local servers + mocked DNS |
| SQL injection | PARTIAL | error-based heuristic only (Suspected), baseline compare; no blind/time-based |
| XSS | PARTIAL | reflection heuristic only (Suspected), no payload confirmation |
| CSRF | PARTIAL | heuristic token-name check (Suspected); no server-side verification |
| SSRF, XXE, command injection, LDAP injection, CRLF | MISSING | attack payloads, safety reason |
| Path traversal / file disclosure | MISSING | attack payloads, safety reason |
| Open redirect | IMPLEMENTED | safe marker, Confirmed |
| HTTP security headers | IMPLEMENTED | |
| Cookie security | IMPLEMENTED | value redacted |
| CORS misconfiguration | IMPLEMENTED | |
| TLS/SSL configuration | PARTIAL | negotiated version + cert verify/expiry; no cipher/chain audit |
| Information disclosure | IMPLEMENTED | `info`, `comments`, `tech` |
| Backup file exposure, directory listing, HTTP methods | IMPLEMENTED | |
| Weak authentication indicators | PARTIAL | cleartext password form + auth over HTTP |
| Known error disclosure | IMPLEMENTED | `sqlerror` |
| Swagger/OpenAPI | IMPLEMENTED | `api` module + `--swagger` |
| Sitemap.xml discovery | IMPLEMENTED | opt-in `--sitemap`; in-scope URLs only, max 100; tested |
| Headless browser / JS crawling | MISSING | |
| CMS / tech fingerprinting | PARTIAL | `tech` module (common stacks) |
| API endpoint discovery | PARTIAL | only from OpenAPI specs |
| Reports: HTML, JSON, TXT, CSV, MD, XML | IMPLEMENTED | tested |
| Report: config, URLs, evidence, confidence, timestamps, tls_status, blocked requests, errors, stop reason | IMPLEMENTED | tested; CSV is findings-only |
| Report credential leakage protection | IMPLEMENTED | tested on all 6 formats |

## Requirements and Supported Platforms

- Python 3.8+ (tested on Python 3.12). Standard library only; no `pip` packages are needed.
- Runs on Linux (Kali) and Windows. It is a terminal/CLI tool.
- The local TLS test needs the `openssl` CLI (optional; the test is skipped if it is missing).
- Network: HTTP/HTTPS to the target; optional HTTP/HTTPS proxy.

## Known False-Positive Risks

- `csrf`: even without a token-like field, SameSite cookies or an Origin check may protect the form. So the finding is `Suspected` with Low confidence.
- `reflection`: raw reflection is only a sign; executable XSS is not confirmed (check context and browser rendering separately).
- `sqlerror`: error text after a single quote is a sign; baseline comparison reduces false positives but does not confirm SQL injection.
- `backup`: pattern matching is a content heuristic; uncommon file formats may be missed.
- `cors`: the Origin reflection check is simple; complex CORS policies can be classified wrongly.
- `tech`: guessed from fingerprint markers; versions are not confirmed.

## Missing, Partial, and Untested Features

- MISSING (safety reason): SSRF, XXE, command injection, LDAP injection, CRLF injection, path traversal / local file disclosure, remote file inclusion, file upload testing, blind/time-based SQLi, XSS payload confirmation, NTLM auth, login-form auto-fill, browser cookie import, SOCKS/Tor, intercepting MITM proxy, headless browser / JS crawling.
- PARTIAL: SQLi/XSS/CSRF heuristics, TLS audit (version + certificate only), concurrency (check workers only, crawl sequential), tech fingerprinting, API endpoint discovery (OpenAPI specs only), HTTP/HTTPS proxy (local HTTP proxy tested; HTTPS CONNECT tunnel untested), public suffix list (built-in, limited).
- UNTESTED: real public targets, real HTTPS proxy/CONNECT, environment proxy variables, Windows/Linux TLS probe differences on old servers.

## Responsible Use

Use Pigeon only on your own website, your own lab, or a site for which you have written permission. Non-localhost targets are blocked without `--authorized`. Use `--allow-private` only for your own network. Pigeon does not change data, does not exploit targets, and does not hide traffic.

## Learning Guide

This project also includes `index.html`. Open it in a browser. It contains penetration testing steps, checklists, and a report-building tool.

## License

MIT License. See the `LICENSE` file.
