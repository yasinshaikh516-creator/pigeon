# Pigeon

Ek safe web vulnerability scanner. Python mein bana hai. Ye websites crawl
karta hai aur detection checks chalata hai. Ye koi exploit nahi karta.

**Sirf permission ke saath use karo.** Sirf apni website, apna lab, ya jiski
aapko likhit ijazat hai — usi par scan chalao. Localhost hamesha allowed hai.

## Modules

Passive modules:
- `headers` — security headers missing hain ya nahi (CSP, X-Frame-Options, HSTS, etc.)
- `cookies` — cookie mein Secure, HttpOnly, SameSite flag
- `info` — Server aur X-Powered-By header se version leak
- `cleartext` — plain HTTP page aur HTTP par password field
- `comments` — HTML comments mein sensitive keywords
- `csrf` — POST form mein CSRF token hai ya nahi
- `robots` — robots.txt se chhupe path

Active modules (safe detection):
- `methods` — allowed HTTP methods aur TRACE
- `backup` — `.env`, `.git`, backup files, config backup
- `listing` — directory listing
- `cors` — CORS misconfiguration
- `reflection` — reflected input (XSS ka possible sign)
- `sqlerror` — SQL error se possible SQL injection

## Kaise chalayein

Python 3 chahiye. Koi extra package nahi chahiye.

```bash
# Apni local website par (saare modules)
python pigeon.py -u http://127.0.0.1:8000/

# Sirf passive checks
python pigeon.py -u http://127.0.0.1:8000/ --passive-only

# Sirf kuch modules
python pigeon.py -u http://127.0.0.1:8000/ -m headers,backup,cors

# Module list dekho
python pigeon.py --list-modules

# Dusri website par, jab aapko permission ho
python pigeon.py -u https://example.com/ --authorized

# JSON report
python pigeon.py -u http://127.0.0.1:8000/ -f json -o report.json
```

Report `pigeon-report.html` mein save hoti hai. Use browser mein kholo.

## Options

| Option | Kaam |
|---|---|
| `-u, --url` | Target URL |
| `-m, --modules` | Module list, ya `all` (default) |
| `--list-modules` | Saare modules dikhao |
| `--passive-only` | Active modules skip karo |
| `-f, --format` | `html`, `json` ya `txt` |
| `-o, --output` | Report file ka naam |
| `--max-pages` | Kitne page tak crawl kare (default 25) |
| `--authorized` | Permission confirm karo (localhost ke liye zaroori nahi) |

## Learning guide

Isi project mein `index.html` bhi hai. Use browser mein kholo. Ismein
penetration testing ke steps, checklist aur report banane ka tool hai.

## License

MIT License. `LICENSE` file dekho.
