# Pigeon

Ek chhota, safe web vulnerability scanner. Python mein bana hai. Ye websites
crawl karta hai aur sirf safe checks chalata hai.

**Sirf permission ke saath use karo.** Sirf apni website, apna lab, ya jiski
aapko likhit ijazat hai — usi par scan chalao. Localhost hamesha allowed hai.

## Kya checks karta hai

Passive checks:
- Security headers missing hain ya nahi (CSP, X-Frame-Options, HSTS, etc.)
- Cookies mein Secure / HttpOnly flag hai ya nahi
- Server header se version leak hota hai ya nahi
- Page HTTP par hai ya HTTPS par

Active checks (`--active` ke saath, safe mode):
- Reflected input (XSS ka possible sign)
- SQL error se possible SQL injection

## Kaise chalayein

Python 3 chahiye. Koi extra package nahi chahiye.

```bash
# Apni local website par
python pigeon.py -u http://127.0.0.1:8000/

# Active checks ke saath
python pigeon.py -u http://127.0.0.1:8000/ --active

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
| `--active` | Safe active checks chalu karo |
| `-f, --format` | `html`, `json` ya `txt` |
| `-o, --output` | Report file ka naam |
| `--max-pages` | Kitne page tak crawl kare (default 25) |
| `--authorized` | Permission confirm karo (localhost ke liye zaroori nahi) |

## Learning guide

Isi project mein `index.html` bhi hai. Use browser mein kholo. Ismein
penetration testing ke steps, checklist aur report banane ka tool hai.

## License

MIT License. `LICENSE` file dekho.
