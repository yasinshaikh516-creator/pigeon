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
- `cookies` — cookie mein Secure, HttpOnly, SameSite flag (cookie value report mein redact hoti hai)
- `info` — Server aur X-Powered-By header se version leak
- `cleartext` — plain HTTP page aur HTTP par password field
- `comments` — HTML comments mein sensitive keywords
- `csrf` — POST form mein CSRF token jaisa field hai ya nahi (Suspected, Low confidence; sirf heuristic)
- `robots` — robots.txt se chhupe path
- `tls` — HTTPS target ka TLS version aur certificate expiry/verification (limited, neeche dekho)
- `tech` — technology aur CMS fingerprint (WordPress, Drupal, Joomla, Django, Laravel, etc.)

Active modules (safe detection — sirf signs dhoondhte hain):

- `methods` — allowed HTTP methods aur TRACE
- `backup` — `.env`, `.git`, backup files, config backup
- `listing` — directory listing
- `cors` — CORS misconfiguration
- `reflection` — reflected input (XSS ka possible sign, Suspected, heuristic)
- `sqlerror` — SQL error se possible SQL injection (Suspected, heuristic; baseline se compare hota hai)
- `redirect` — open redirect (fake `.invalid` marker ke saath, redirect follow nahi karta)
- `api` — khuli Swagger/OpenAPI documentation

Har finding mein ye hota hai: severity, status (`Confirmed` ya `Suspected`),
confidence (High/Medium/Low), module, URL, parameter (agar ho), evidence,
detail aur fix.

## Options

| Option | Kaam |
|---|---|
| `-u, --url` | Target URL (sirf http/https; user:pass@ allowed nahi) |
| `-m, --modules` | Module list, ya `all` (default) |
| `--list-modules` | Saare modules dikhao |
| `--level` | `1` passive only, `2` passive + safe active (default), `3` same as 2 |
| `--passive-only` | Active modules skip karo |
| `-v, --verbose` | Har request aur page dikhao (sensitive query values redact) |
| `-f, --format` | `html`, `json`, `txt`, `csv`, `md` ya `xml` |
| `-o, --output` | Report file ka naam |
| `--scope` | `url`, `page`, `folder` (default), `subdomain` ya `domain` |
| `--max-pages` | Kitne page tak crawl kare (default 25, minimum 1) |
| `-d, --depth` | Kitni deep crawl kare (0 = no limit) |
| `-s, --start` | Extra URL se scan shuru karo (scope mein hona chahiye) |
| `-x, --exclude` | Is text wali URLs skip karo |
| `--max-links-per-page` | Har page se kitne link follow kare (0 = all) |
| `--max-params` | Har URL/form par kitne parameter test kare (default 100, minimum 1) |
| `--max-files-per-dir` | Har folder mein kitne backup naam check kare (default 10, minimum 1) |
| `--max-time` | Poore scan ka time limit (seconds, 0 = no limit) |
| `--max-attack-time` | Sirf active checks ka time limit (seconds, 0 = no limit) |
| `--delay` | Requests ke beech pause (default 0.2 seconds; 0 or more) |
| `-t, --timeout` | Request timeout (seconds; greater than 0, max 3600) |
| `-H, --header` | Custom header, jaise `-H "X-Test: 1"` (newline/control chars allowed nahi) |
| `-A, --user-agent` | Custom User-Agent (newline/control chars allowed nahi) |
| `-C, --cookie` | Cookie string, jaise `-C "session=abc"` (newline/control chars allowed nahi) |
| `--cookie-file` | JSON cookie file (object ya list; name=value text/number, no newlines) |
| `--auth-type` | `basic` (default) ya `digest` |
| `--auth-user`, `--auth-password` | HTTP auth username aur password |
| `--insecure`, `--no-ssl-verify` | TLS certificate verify mat karo (local test ke liye) |
| `--proxy` | HTTP/HTTPS proxy, jaise `--proxy http://127.0.0.1:8080` (userinfo allowed nahi) |
| `--concurrency` | Check workers ki ginti (1–32, default 1). Crawl hamesha ek hi thread mein chalta hai |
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

Invalid values (negative/zero timeout, galat concurrency, galat limits,
malformed URL/port, URL userinfo, header injection, invalid cookie JSON,
malformed proxy) par Pigeon clear error deta hai aur exit code 2 deta hai.

## Scan levels

- Level 1: sirf passive modules, koi active request nahi.
- Level 2 (default): passive + safe active detection modules.
- Level 3: level 2 ke barabar. Pigeon mein attack modules nahi hain.

## Scope rules

- `url` / `page`: sirf wahi URL (scheme, host, port, normalized path aur query same).
- `folder` (default): same scheme, host aur port, aur normalized path base folder
  ke andar. Base folder ke bahar root `/` automatically include nahi hota.
  Jaise base `/app/` par `/` ya `/application/` in scope nahi hain.
  Path check se pehle percent-decoding, repeated slash collapse aur dot-segment
  (`..`, `%2e%2e`) removal hota hai, taaki encoded traversal scope na badha sake.
- `subdomain`: base host aur uske subdomains.
- `domain`: registrable domain tak. Built-in public suffix list use hoti hai
  (jaise `co.uk`), isliye `example.co.uk` scan mein `another.co.uk` in scope
  nahi aata. Unknown two-letter ccTLD par scope conservative rehta hai (sirf
  base host aur uske subdomains). IP base par sirf wahi host. Hostname IDNA
  (punycode) mein normalize hota hai.
- `--exclude` text match karta hai.

## Redirect, IP aur network safety

Saare HTTP requests ek hi central gate (`Scanner.request` / `authorize_request`)
se jaati hain. Har request aur har redirect hop par ye checks hote hain:

- URL format (sirf http/https, no userinfo, no control characters, valid port).
- Scope check (upar wale rules).
- DNS resolution phir IP address check. Loopback, private, link-local, reserved
  aur multicast addresses block hote hain. Exception sirf tab hai jab host
  bilkul wahi approved target host ho aur IP wahi ho jo target host ne khud
  resolve kiya tha (local test ke liye).
- Jo IP validate hota hai, connection usi IP par pin hota hai (DNS rebinding
  se bachne ke liye), Host header aur TLS SNI original hostname ke saath.
- Redirect manually handle hote hain: maximum 5 redirects, redirect loop
  detect hota hai, invalid redirect target block hota hai, aur HTTPS se HTTP
  downgrade block hota hai.
- Same-origin redirect follow hota hai. Out-of-scope redirect follow nahi hota.
- Cross-origin redirect par `Authorization`, `Cookie`, `Proxy-Authorization`
  aur token/key/session jaise sensitive headers strip ho jaate hain. Same-origin
  par credentials bheje jaate hain.
- Blocked requests report (`blocked_requests`) aur verbose log mein reason ke
  saath dikhte hain.

Limitations:

- `--proxy` use karne par Pigeon connection proxy ko deta hai; IP pinning aur
  destination IP check proxy ke upar depend karta hai. URL scope check phir bhi
  hota hai. Proxy ke saath TLS check skip hota hai (reason report errors mein).
- DNS pinning hostname resolution ke baad IP par hoti hai. Agar server ek hi
  hostname par multiple IP deta hai aur koi ek public hai, Pigeon pehla public
  IP use karta hai; koi bhi non-public (non-approved) IP ho to request block
  hoti hai.

## robots.txt aur folder scope

`robots.txt` hamesha site root par hota hai. Folder-level scan (jaise `/app/`)
mein root `robots.txt` scope ke bahar hota hai, isliye Pigeon use request nahi
karta. Root scope scan mein hi `robots.txt` check hota hai.

## Time limits

- `--max-time` poore scan par lagta hai: crawl, passive modules, active modules
  aur har request ke timeout par. Deadline nikalne ke baad naya kaam schedule
  nahi hota.
- `--max-attack-time` active checks par alag se lagta hai.
- Time limit se scan jaldi ruka to output mein line aati hai, summary mein
  `stopped_by_time: true` aur `stop_reason` (`max_time` ya `max_attack_time`)
  hota hai, aur report mein bhi dikhta hai.

## Session file security

Session file (`--session` / `--resume`) ko untrusted input maana jaata hai.

- File mein format marker, format version, Pigeon version, target, scope aur
  SHA-256 checksum hota hai. Checksum accidental corruption aur simple edits
  pakadta hai, lekin secret key se signed nahi hai — isliye ye tamper-proof
  proof nahi hai. Asli safety har field ki validation se aati hai.
- Load par schema, types, string lengths, URL formats, collection sizes aur
  file size (max 20 MB) check hote hain. Malformed JSON, missing fields, galat
  types, galat version/magic, checksum mismatch, different target ya different
  scope wali file reject hoti hai (`ValueError`, exit code 2).
- Har request bhej sakne wala URL (visited, queue, pages, page final_url,
  forms, form `page` aur `action_url`, tested targets) current scope ke against
  dobara validate hota hai. Out-of-scope URL wali tampered file poori tarah
  reject hoti hai; scanner state unchanged rehta hai.
- Session file mein credentials nahi jaate: page cookies empty save hoti hain,
  `Set-Cookie`/`Cookie`/`Authorization`/token jaise response headers drop hote
  hain, password aur token-like form input values blank hoti hain, aur config
  (headers, cookie) save nahi hota.
- Session file mein crawled page bodies aur URLs hote hain (target data), isliye
  file ko private rakho.
- Purani (is correction se pehle ki) v3.0 session files naye format se
  incompatible hain aur reject hoti hain.

## Authentication limitations

- Basic auth: implemented aur tested.
- Digest auth: code hai, positive test nahi hua (PARTIAL).
- NTLM, login-form auto-fill, browser cookie import: MISSING (safety ya scope
  reason).
- Cross-origin redirect par auth credentials strip hote hain. Digest credentials
  bhi cross-origin hop par use nahi hote.

## TLS module limitations

`tls` module sirf do cheezein check karta hai: negotiated protocol version
(purane TLS/SSL version ka probe) aur certificate verification/expiry.
Cipher suites, renegotiation, OCSP, HSTS behaviour aur poori chain audit nahi
hota. `--insecure` sirf HTTP requests ke liye hai; TLS module certificate
verification alag se karta hai. `--proxy` ke saath TLS check skip hota hai aur
reason `errors` mein aata hai. Connection/TLS fail hone par reason visible hota
hai, use pass nahi maana jaata. Summary mein `tls_status` bhi hota hai (not
applicable / skipped / protocol probe failed / certificate verification failed
/ etc.).

## SQLi, XSS aur CSRF detection limitations

- `sqlerror`: parameter value mein single quote add karke database error text
  dhoondhta hai, aur original value wale baseline response se compare karta hai.
  Finding always `Suspected` hoti hai. Pigeon SQL injection confirm nahi karta,
  data extract nahi karta, aur blind/time-based tests nahi chalata.
- `reflection`: ek unique marker (quotes aur angle brackets ke saath) bhejkar
  dekhta hai ki wo response body mein waisa hi wapas aata hai ya nahi. Finding
  always `Suspected` hoti hai; Pigeon browser rendering ya script execution
  confirm nahi karta.
- `csrf`: sirf ye dekhta hai ki POST form mein token-jaisa field name hai ya
  nahi. Token ki randomness, rotation ya server-side check verify nahi hota.
  Isliye finding `Suspected`, confidence Low hoti hai. SameSite cookies ya
  Origin check wali protection bhi ho sakti hai.
- Destructive payloads, blind, time-delay ya out-of-band tests MISSING hain
  (safety reason).

## Concurrency (actual behaviour)

`--concurrency N` sirf check workers (modules aur active parameter targets) ko
parallel chalata hai. Crawling hamesha sequential hai (ek hi thread). Findings,
request counter, blocked list, tested targets aur module errors lock ke saath
update hote hain. Verbose output lines parallel workers se mix ho sakti hain.

## Sensitive data handling

- Verbose output, log file aur reports mein sensitive query parameter values
  (password, token, session, key, secret, auth, csrf, etc.) `***` ho jaati hain.
- Request headers, cookie values aur Authorization header kabhi print ya report
  nahi hote. Cookie finding mein sirf cookie ka naam aur flags dikhte hain.
- Module errors aur exception text redact hote hain.
- `-H`, `-C`, `--cookie-file` aur `--auth-password` ki values config report mein
  nahi jaati (sirf boolean flags).

## Wapiti 3.2.10 vs Pigeon (honest comparison)

| Feature | Status | Note |
|---|---|---|
| URL target, scope (url/page/folder/subdomain/domain) | IMPLEMENTED | tested; built-in suffix list (limited) |
| Module selection, scan level, start/exclude URL | IMPLEMENTED | level 3 = level 2 |
| Depth, max links/page, max params, time limits, timeout | IMPLEMENTED | tested |
| Custom headers, User-Agent, SSL verify off | IMPLEMENTED | tested |
| Basic auth | IMPLEMENTED | tested |
| Digest auth | PARTIAL | code hai, positive test nahi hua |
| NTLM auth | MISSING | |
| Login form auth / auto-fill | MISSING | safety reason |
| Cookie string, JSON cookie file | IMPLEMENTED | tested; values validated |
| Browser cookie import | MISSING | |
| Crawler (links, forms, GET/POST params, dedupe) | IMPLEMENTED | tested; sequential |
| Session save/resume | IMPLEMENTED | validated untrusted input, checksum; tested |
| Concurrency | PARTIAL | check workers parallel; crawl sequential |
| HTTP/HTTPS proxy | PARTIAL | code hai; real proxy ke against test nahi hua; IP pinning proxy par depend karta hai |
| SOCKS / Tor | MISSING | PySocks/Tor nahi |
| Intercepting proxy (MITM) mode | MISSING | |
| Request/response logging | PARTIAL | verbose request log + `--log` (redacted); response body log nahi |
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
| Headless browser / JS crawling | MISSING | |
| CMS / tech fingerprinting | PARTIAL | `tech` module (common stacks) |
| API endpoint discovery | PARTIAL | only from OpenAPI specs |
| Reports: HTML, JSON, TXT, CSV, MD, XML | IMPLEMENTED | tested |
| Report: config, URLs, evidence, confidence, timestamps | IMPLEMENTED | tested; sensitive values redacted |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests local test servers (127.0.0.1) aur mocked DNS par chalte hain. Koi bahar
ki site nahi chhui jaati. Local self-signed TLS test ke liye `openssl` CLI
chahiye; na ho to wo test skip hota hai.

## Learning guide

Isi project mein `index.html` bhi hai. Use browser mein kholo. Ismein
penetration testing ke steps, checklist aur report banane ka tool hai.

## License

MIT License. `LICENSE` file dekho.
