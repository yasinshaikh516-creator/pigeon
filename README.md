# Pigeon

Ek safe web vulnerability scanner. Python mein bana hai. Ye websites crawl
karta hai aur passive + safe active detection checks chalata hai. Ye koi
exploit nahi karta, site ka data nahi badalta, aur chhupne ke liye proxy/Tor
ka use nahi karta.

**Sirf permission ke saath use karo.** Sirf apni website, apna lab, ya jiski
aapko likhit ijazat hai — usi par scan chalao. Localhost hamesha allowed hai.
Dusri site ke liye `--authorized` dena padta hai.

## Install

Python 3 chahiye (Kali mein pehle se hota hai). Koi extra package nahi chahiye.

```bash
git clone https://github.com/yasinshaikh516-creator/pigeon.git
cd ~/pigeon
python3 pigeon.py --version
```

Purana clone hai to update karo:

```bash
cd ~/pigeon && git pull
```

## Kaise chalayein

```bash
# Apni local website par (saare modules)
python3 pigeon.py -u http://127.0.0.1:8000/

# Sirf passive checks (koi active request nahi)
python3 pigeon.py -u http://127.0.0.1:8000/ --passive-only

# Sirf kuch modules
python3 pigeon.py -u http://127.0.0.1:8000/ -m headers,backup,cors,redirect

# Module list dekho
python3 pigeon.py --list-modules

# Dusri website par, jab aapko permission ho
python3 pigeon.py -u https://example.com/ --authorized -o report.html

# JSON report
python3 pigeon.py -u http://127.0.0.1:8000/ -f json -o report.json

# Basic auth wali site
python3 pigeon.py -u https://example.com/ --authorized --auth-user admin --auth-password pass

# Cookie file (JSON) ke saath
python3 pigeon.py -u https://example.com/ --authorized --cookie-file cookies.json

# Session save karo aur baad mein resume karo
python3 pigeon.py -u https://example.com/ --authorized --session scan.json
python3 pigeon.py -u https://example.com/ --authorized --resume scan.json

# Swagger/OpenAPI paths bhi crawl karo
python3 pigeon.py -u https://example.com/ --authorized --swagger

# Tests chalao
python3 -m unittest discover -s tests -v
```

Report `pigeon-report.html` mein save hoti hai. Use browser mein kholo
(`xdg-open pigeon-report.html`).

## Modules (17)

Passive modules (koi extra request nahi, sirf crawl ki hui pages padhte hain):

- `headers` — security headers missing hain ya nahi (CSP, X-Frame-Options, HSTS, etc.)
- `cookies` — cookie mein Secure, HttpOnly, SameSite flag
- `info` — Server aur X-Powered-By header se version leak
- `cleartext` — plain HTTP page aur HTTP par password field
- `comments` — HTML comments mein sensitive keywords
- `csrf` — POST form mein CSRF token hai ya nahi (Suspected)
- `robots` — robots.txt se chhupe path
- `tls` — HTTPS target ka TLS version aur certificate expiry
- `tech` — technology aur CMS fingerprint (WordPress, Drupal, Joomla, Django, Laravel, etc.)

Active modules (safe detection — sirf signs dhoondhte hain):

- `methods` — allowed HTTP methods aur TRACE
- `backup` — `.env`, `.git`, backup files, config backup
- `listing` — directory listing
- `cors` — CORS misconfiguration
- `reflection` — reflected input (XSS ka possible sign, Suspected)
- `sqlerror` — SQL error se possible SQL injection (Suspected)
- `redirect` — open redirect (marker URL ke saath, redirect follow nahi karta)
- `api` — khuli Swagger/OpenAPI documentation

Har finding mein ye hota hai: severity, status (`Confirmed` ya `Suspected`),
confidence (High/Medium/Low), module, URL, parameter (agar ho), evidence,
detail aur fix.

## Options

| Option | Kaam |
|---|---|
| `-u, --url` | Target URL |
| `-m, --modules` | Module list, ya `all` (default) |
| `--list-modules` | Saare modules dikhao |
| `--level` | `1` passive only, `2` passive + safe active (default), `3` same as 2 |
| `--passive-only` | Active modules skip karo |
| `-v, --verbose` | Har request aur page dikhao |
| `-f, --format` | `html`, `json`, `txt`, `csv`, `md` ya `xml` |
| `-o, --output` | Report file ka naam |
| `--scope` | `url`, `page`, `folder` (default), `subdomain` ya `domain` |
| `--max-pages` | Kitne page tak crawl kare (default 25) |
| `-d, --depth` | Kitni deep crawl kare (0 = no limit) |
| `-s, --start` | Extra URL se scan shuru karo (scope mein hona chahiye) |
| `-x, --exclude` | Is text wali URLs skip karo |
| `--max-links-per-page` | Har page se kitne link follow kare (0 = all) |
| `--max-params` | Har URL/form par kitne parameter test kare (default 100) |
| `--max-files-per-dir` | Har folder mein kitne backup naam check kare (default 10) |
| `--max-time` | Poore scan ka time limit (seconds, 0 = no limit) |
| `--max-attack-time` | Sirf active checks ka time limit (seconds) |
| `--delay` | Requests ke beech pause (default 0.2 seconds) |
| `-t, --timeout` | Request timeout (seconds) |
| `-H, --header` | Custom header, jaise `-H "X-Test: 1"` |
| `-A, --user-agent` | Custom User-Agent |
| `-C, --cookie` | Cookie string, jaise `-C "session=abc"` |
| `--cookie-file` | JSON cookie file (object ya list) |
| `--auth-type` | `basic` (default) ya `digest` |
| `--auth-user`, `--auth-password` | HTTP auth username aur password |
| `--insecure`, `--no-ssl-verify` | TLS certificate verify mat karo (local test ke liye) |
| `--proxy` | HTTP/HTTPS proxy, jaise `--proxy http://127.0.0.1:8080` |
| `--concurrency` | Check workers ki ginti (default 1); crawl ek hi thread mein chalta hai |
| `-p, --param` | Sirf in parameters par active checks karo |
| `--skip` | Is parameter par active checks skip karo |
| `-r, --remove` | Is parameter ko crawled URLs se hatao |
| `--swagger` | Swagger/OpenAPI docs padhkar unke API paths bhi crawl karo |
| `--session` | Scan state file mein save karo |
| `--resume` | Saved scan ko resume karo |
| `--clean-session` | Scan ke baad session file delete karo |
| `--log` | Output log file mein bhi save karo |
| `--authorized` | Permission confirm karo (localhost ke liye zaroori nahi) |
| `--version` | Version dikhao |

## Safety rules jo Pigeon follow karta hai

- Localhost ke alawa kisi bhi target par `--authorized` ke bina scan nahi hota.
- Scope ke bahar koi request nahi jaati. Scope ke bahar wale form actions
  submit nahi hote (skip ho jaate hain aur report mein count dikhta hai).
- Active checks sirf safe detection karte hain: koi exploit, koi data
  extraction, koi command execution, koi file upload nahi.
- Open redirect test ek fake `.invalid` domain marker bhejta hai aur redirect
  follow nahi karta.
- Reports aur logs mein password, Authorization header aur cookie value nahi
  likhi jaati. Session file mein bhi auth details save nahi hoti.
- `--passive-only` ya `--level 1` se bilkul bhi active request nahi jaati.

## Wapiti 3.2.10 vs Pigeon (honest comparison)

| Feature | Status | Note |
|---|---|---|
| URL target, scope (url/page/folder/subdomain/domain) | IMPLEMENTED | |
| Module selection, scan level, start/exclude URL | IMPLEMENTED | level 3 = level 2 |
| Depth, max links/page, max params, time limits, timeout | IMPLEMENTED | |
| Custom headers, User-Agent, SSL verify off | IMPLEMENTED | |
| Basic auth | IMPLEMENTED | tested |
| Digest auth | PARTIAL | code hai, positive test nahi hua |
| NTLM auth | MISSING | |
| Login form auth / auto-fill | MISSING | safety reason |
| Cookie string, JSON cookie file | IMPLEMENTED | tested |
| Browser cookie import | MISSING | |
| Crawler (links, forms, GET/POST params, dedupe) | IMPLEMENTED | tested |
| Session save/resume | IMPLEMENTED | tested |
| Concurrency | PARTIAL | check workers parallel; crawl sequential |
| HTTP/HTTPS proxy | IMPLEMENTED | not tested against a real proxy |
| SOCKS / Tor | MISSING | PySocks/Tor nahi |
| Intercepting proxy (MITM) mode | MISSING | |
| Request/response logging | PARTIAL | verbose request log + `--log`; response body log nahi |
| SQL injection | PARTIAL | error-based detection (Suspected), no blind/time-based |
| XSS | PARTIAL | reflection detection (Suspected), no payload confirmation |
| CSRF | IMPLEMENTED | token check (Suspected) |
| SSRF, XXE, command injection, LDAP injection, CRLF | MISSING | attack payloads, safety reason |
| Path traversal / file disclosure | MISSING | attack payloads, safety reason |
| Open redirect | IMPLEMENTED | safe marker, Confirmed |
| HTTP security headers | IMPLEMENTED | |
| Cookie security | IMPLEMENTED | |
| CORS misconfiguration | IMPLEMENTED | |
| TLS/SSL configuration | PARTIAL | negotiated version + cert expiry; cipher list nahi |
| Information disclosure | IMPLEMENTED | `info`, `comments`, `tech` |
| Backup file exposure, directory listing, HTTP methods | IMPLEMENTED | |
| Weak authentication indicators | PARTIAL | cleartext password form + auth over HTTP |
| Known error disclosure | IMPLEMENTED | `sqlerror` |
| Swagger/OpenAPI | IMPLEMENTED | `api` module + `--swagger` |
| Headless browser / JS crawling | MISSING | |
| CMS / tech fingerprinting | PARTIAL | `tech` module (common stacks) |
| API endpoint discovery | PARTIAL | only from OpenAPI specs |
| Reports: HTML, JSON, TXT, CSV, MD, XML | IMPLEMENTED | tested |
| Report: config, URLs, evidence, confidence, timestamps | IMPLEMENTED | tested |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests local test server (127.0.0.1) par chalte hain. Koi bahar ki site nahi
chhui jaati.

## Learning guide

Isi project mein `index.html` bhi hai. Use browser mein kholo. Ismein
penetration testing ke steps, checklist aur report banane ka tool hai.

## License

MIT License. `LICENSE` file dekho.
