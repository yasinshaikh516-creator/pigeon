#!/usr/bin/env python3
"""
Wapiti Lite - a small, safe web vulnerability scanner.

It crawls a website that you are allowed to test, runs safe checks
(security headers, cookies, info disclosure, reflected input, SQL errors)
and writes an HTML or JSON report.

Only test a website when you have written permission.
Localhost (your own computer) is always allowed.
"""

import argparse
import html
import json
import random
import re
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from html.parser import HTMLParser

USER_AGENT = "WapitiLite/1.0 (educational scanner)"
DEFAULT_MAX_PAGES = 25
REQUEST_DELAY = 0.2
MAX_BODY = 800_000


# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------

def http_request(url, method="GET", data=None, timeout=10, headers=None):
    """Send a request. Return (status, headers, set_cookie_list, body, final_url)."""
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    encoded = None
    if data is not None:
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=encoded, headers=req_headers, method=method)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        body = resp.read(MAX_BODY)
        charset = resp.headers.get_content_charset() or "utf-8"
        text = body.decode(charset, "replace")
        return resp.status, resp.headers, resp.headers.get_all("Set-Cookie") or [], text, resp.geturl()
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(MAX_BODY)
        except Exception:
            pass
        charset = e.headers.get_content_charset() if e.headers else "utf-8"
        text = body.decode(charset or "utf-8", "replace")
        return e.code, e.headers, (e.headers.get_all("Set-Cookie") if e.headers else []) or [], text, url
    except Exception as e:
        return None, {}, [], "", url


# ---------------------------------------------------------------------------
# HTML parsing
# ---------------------------------------------------------------------------

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "form":
            self._current_form = {
                "action": attrs.get("action", ""),
                "method": (attrs.get("method") or "GET").upper(),
                "inputs": [],
            }
            self.forms.append(self._current_form)
        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            name = attrs.get("name")
            if not name:
                return
            itype = (attrs.get("type") or "text").lower()
            if tag == "textarea":
                itype = "textarea"
            self._current_form["inputs"].append({
                "name": name,
                "type": itype,
                "value": attrs.get("value", ""),
            })

    def handle_endtag(self, tag):
        if tag == "form":
            self._current_form = None


def parse_page(text):
    p = PageParser()
    try:
        p.feed(text)
    except Exception:
        pass
    return p.links, [f for f in p.forms if f["inputs"]]


def normalize_url(base, href):
    if href.startswith(("javascript:", "mailto:", "tel:", "#")):
        return None
    full = urllib.parse.urljoin(base, href)
    parsed = urllib.parse.urlparse(full)
    if parsed.scheme not in ("http", "https"):
        return None
    return urllib.parse.urlunparse(parsed._replace(fragment=""))


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, base_url, use_active=False, max_pages=DEFAULT_MAX_PAGES, delay=REQUEST_DELAY):
        self.base_url = base_url
        self.base_host = urllib.parse.urlparse(base_url).netloc.lower()
        self.use_active = use_active
        self.max_pages = max_pages
        self.delay = delay
        self.findings = []
        self.seen_checks = set()
        self.pages = []
        self.forms = []
        self.requests_sent = 0

    def add_finding(self, title, severity, url, detail, fix, key=None):
        k = key or (title, url)
        if k in self.seen_checks:
            return
        self.seen_checks.add(k)
        self.findings.append({
            "title": title,
            "severity": severity,
            "url": url,
            "detail": detail,
            "fix": fix,
        })

    def request(self, url, method="GET", data=None):
        self.requests_sent += 1
        if self.delay:
            time.sleep(self.delay)
        return http_request(url, method=method, data=data)

    # ------------------------------------------------------------------ crawl
    def crawl(self):
        queue = deque([self.base_url])
        visited = set()
        while queue and len(self.pages) < self.max_pages:
            url = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            status, headers, cookies, body, final_url = self.request(url)
            if status is None:
                continue
            self.pages.append({
                "url": url, "status": status, "headers": headers,
                "cookies": cookies, "body": body, "final_url": final_url,
            })
            links, forms = parse_page(body)
            for form in forms:
                action = form["action"] or final_url
                form["page"] = url
                form["action_url"] = normalize_url(final_url, action) or final_url
                self.forms.append(form)
            for href in links:
                nxt = normalize_url(final_url, href)
                if not nxt:
                    continue
                if urllib.parse.urlparse(nxt).netloc.lower() != self.base_host:
                    continue
                if nxt not in visited and len(queue) + len(visited) < self.max_pages * 3:
                    queue.append(nxt)

    # ------------------------------------------------------------- passive checks
    def check_headers(self):
        for page in self.pages:
            h = {k.lower(): v for k, v in page["headers"].items()}
            url = page["url"]
            if "x-content-type-options" not in h:
                self.add_finding(
                    "Missing X-Content-Type-Options header", "Low", url,
                    "The response does not send X-Content-Type-Options: nosniff. "
                    "Browsers may guess the file type.",
                    "Add the header: X-Content-Type-Options: nosniff",
                )
            if "x-frame-options" not in h and "content-security-policy" not in h:
                self.add_finding(
                    "Missing clickjacking protection header", "Medium", url,
                    "Neither X-Frame-Options nor Content-Security-Policy frame-ancestors is set. "
                    "The page can be placed inside a frame on another site.",
                    "Add X-Frame-Options: DENY or a CSP frame-ancestors rule.",
                )
            if "content-security-policy" not in h:
                self.add_finding(
                    "Missing Content-Security-Policy header", "Medium", url,
                    "No Content-Security-Policy header is set. CSP reduces script injection risk.",
                    "Add a Content-Security-Policy header that allows only trusted sources.",
                )
            if "referrer-policy" not in h:
                self.add_finding(
                    "Missing Referrer-Policy header", "Low", url,
                    "No Referrer-Policy header is set. Full URLs may leak to other sites.",
                    "Add Referrer-Policy: strict-origin-when-cross-origin",
                )
            if page["url"].lower().startswith("https://") and "strict-transport-security" not in h:
                self.add_finding(
                    "Missing Strict-Transport-Security header", "Medium", url,
                    "HTTPS page has no HSTS header. A browser may use plain HTTP later.",
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
                )
            if page["url"].lower().startswith("http://"):
                self.add_finding(
                    "Page uses plain HTTP", "Medium", url,
                    "The page is served over HTTP without encryption.",
                    "Use HTTPS for all pages.",
                )
            server = h.get("server", "")
            if server and re.search(r"\d", server):
                self.add_finding(
                    "Server header shows version information", "Low", url,
                    "Server header: " + server + ". Exact version helps attackers pick exploits.",
                    "Hide or generalize the Server header.",
                )
            xpb = h.get("x-powered-by")
            if xpb:
                self.add_finding(
                    "X-Powered-By header shows technology", "Low", url,
                    "X-Powered-By header: " + xpb,
                    "Remove the X-Powered-By header.",
                )
            for cookie in page["cookies"]:
                lc = cookie.lower()
                cookie_name = cookie.split("=")[0].strip()
                if "secure" not in lc and page["url"].lower().startswith("https://"):
                    self.add_finding(
                        "Cookie without Secure flag", "Medium", url,
                        "Cookie '" + cookie_name + "' is set without the Secure attribute.",
                        "Add the Secure flag to the cookie.",
                    )
                if "httponly" not in lc:
                    self.add_finding(
                        "Cookie without HttpOnly flag", "Medium", url,
                        "Cookie '" + cookie_name + "' can be read by JavaScript.",
                        "Add the HttpOnly flag to the cookie.",
                    )

    # -------------------------------------------------------------- active checks
    def _marker(self):
        return "wpt" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))

    def _check_sql_error(self, body):
        patterns = [
            "you have an error in your sql syntax",
            "unclosed quotation mark",
            "mysql_fetch",
            "warning: mysql",
            "sqlite3.operationalerror",
            "sqlite error",
            "ora-01756",
            "ora-00933",
            "postgresql query failed",
            "quoted string not properly terminated",
            "odoo server error",
        ]
        lb = body.lower()
        for p in patterns:
            if p in lb:
                return p
        return None

    def _test_params(self, url, method, params, page_body):
        """Send one harmless test payload for each parameter. params = [(name, value)]."""
        for idx, (name, value) in enumerate(params):
            if not name:
                continue
            # Reflected input test
            token = self._marker()
            probe = token + "'\""
            test = list(params)
            test[idx] = (name, probe)
            if method == "GET":
                query = urllib.parse.urlencode(test)
                target = urllib.parse.urlunparse(
                    urllib.parse.urlparse(url)._replace(query=query)
                )
                status, _, _, body, _ = self.request(target)
            else:
                status, _, _, body, _ = self.request(url, method="POST", data=test)
            if status is None or not body:
                continue
            if probe in body:
                self.add_finding(
                    "Reflected input found (possible XSS)", "High", url,
                    "Parameter '" + name + "' is reflected unescaped (" + probe + "). "
                    "Check this by hand for cross-site scripting.",
                    "Encode all output and validate input on the server.",
                )
            # SQL error test
            test2 = list(params)
            test2[idx] = (name, str(value) + "'")
            if method == "GET":
                query = urllib.parse.urlencode(test2)
                target = urllib.parse.urlunparse(
                    urllib.parse.urlparse(url)._replace(query=query)
                )
                status, _, _, body, _ = self.request(target)
            else:
                status, _, _, body, _ = self.request(url, method="POST", data=test2)
            if status is None or not body:
                continue
            err = self._check_sql_error(body)
            if err:
                self.add_finding(
                    "Possible SQL injection error", "High", url,
                    "Parameter '" + name + "' with a single quote caused a database error: " + err,
                    "Use parameterized queries and hide detailed database errors.",
                )

    def check_active(self):
        # 1) URL query parameters
        done_urls = set()
        for page in self.pages:
            parsed = urllib.parse.urlparse(page["url"])
            if not parsed.query:
                continue
            params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            key = parsed._replace(query="").geturl()
            if key in done_urls:
                continue
            done_urls.add(key)
            self._test_params(page["url"], "GET", params, page["body"])
        # 2) Forms
        for form in self.forms[:30]:
            action = form["action_url"]
            method = form["method"]
            if method not in ("GET", "POST"):
                method = "GET"
            params = [(i["name"], i["value"]) for i in form["inputs"]
                      if i["type"] not in ("submit", "button", "file", "image")]
            if params:
                self._test_params(action, method, params, page["body"])

    # --------------------------------------------------------------------- run
    def run(self):
        print("[*] Target: " + self.base_url)
        print("[*] Crawling pages ...")
        self.crawl()
        print("[*] Pages found: %d, forms found: %d" % (len(self.pages), len(self.forms)))
        print("[*] Running passive checks ...")
        self.check_headers()
        if self.use_active:
            print("[*] Running active checks (safe mode) on URLs and forms ...")
            self.check_active()
        else:
            print("[*] Active checks skipped (use --active to enable).")
        print("[*] Done. Findings: %d" % len(self.findings))
        return self.report()

    def report(self):
        summary = {"target": self.base_url, "pages": len(self.pages),
                   "forms": len(self.forms), "requests": self.requests_sent,
                   "findings": self.findings}
        return summary


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def render_html(summary):
    findings = sorted(summary["findings"], key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    rows = []
    if not findings:
        rows.append('<p class="empty">No findings. The site looks clean for these checks.</p>')
    for i, f in enumerate(findings, 1):
        rows.append(
            '<div class="finding sev-%s">'
            '<div class="head"><strong>%d. %s</strong><span class="badge %s">%s</span></div>'
            '<div class="url">%s</div>'
            '<p>%s</p>'
            '<p class="fix"><b>Fix:</b> %s</p>'
            '</div>' % (
                f["severity"].lower(), i, html.escape(f["title"]),
                f["severity"].lower(), html.escape(f["severity"]),
                html.escape(f["url"]),
                html.escape(f["detail"]),
                html.escape(f["fix"]),
            )
        )
    summary_bits = ", ".join("%s: %d" % (k, counts[k]) for k in ("Critical", "High", "Medium", "Low") if k in counts) or "None"
    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Wapiti Lite Report</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0f1420;color:#e6ebf5;font-family:"Segoe UI",system-ui,Arial,sans-serif;line-height:1.55;padding:24px}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:24px;margin-bottom:4px}
.sub{color:#93a1bd;font-size:14px;margin-bottom:18px}
.box{background:#161d2c;border:1px solid #2a344a;border-radius:10px;padding:14px 16px;margin-bottom:18px;font-size:14px}
.finding{background:#161d2c;border:1px solid #2a344a;border-left:5px solid #4f8cff;border-radius:8px;padding:14px 16px;margin-bottom:10px}
.finding.sev-critical,.finding.sev-high{border-left-color:#ff5c5c}
.finding.sev-medium{border-left-color:#f5a623}
.finding.sev-low{border-left-color:#2ecc71}
.head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 9px;border-radius:99px;flex:0 0 auto}
.badge.critical{background:rgba(255,92,92,.3);color:#ff8080}
.badge.high{background:rgba(255,92,92,.18);color:#ff5c5c}
.badge.medium{background:rgba(245,166,35,.18);color:#f5a623}
.badge.low{background:rgba(46,204,113,.18);color:#2ecc71}
.url{color:#93a1bd;font-size:12px;word-break:break-all;margin:4px 0 8px}
p{font-size:14px}
.fix{margin-top:6px;color:#b9c6de}
.empty{color:#93a1bd;text-align:center;padding:20px;border:1px dashed #2a344a;border-radius:8px}
</style></head><body><div class="wrap">
<h1>Wapiti Lite — Scan Report</h1>
<div class="sub">Target: %s</div>
<div class="box"><b>Pages:</b> %d &nbsp; <b>Forms:</b> %d &nbsp; <b>Requests:</b> %d<br>
<b>Findings:</b> %s</div>
%s
</div></body></html>""" % (
        html.escape(summary["target"]), summary["pages"], summary["forms"],
        summary["requests"], html.escape(summary_bits), "\n".join(rows),
    )
    return page


def render_text(summary):
    lines = ["Wapiti Lite report", "Target: " + summary["target"],
             "Pages: %d  Forms: %d  Requests: %d" % (summary["pages"], summary["forms"], summary["requests"]),
             "Findings: %d" % len(summary["findings"]), ""]
    for i, f in enumerate(sorted(summary["findings"], key=lambda x: SEVERITY_ORDER.get(x["severity"], 9)), 1):
        lines.append("%d. [%s] %s" % (i, f["severity"], f["title"]))
        lines.append("   URL: " + f["url"])
        lines.append("   " + f["detail"])
        lines.append("   Fix: " + f["fix"])
        lines.append("")
    return "\n".join(lines)


def render_json(summary):
    return json.dumps(summary, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def is_local(url):
    host = urllib.parse.urlparse(url).hostname or ""
    return host in ("localhost", "127.0.0.1", "::1")


def main():
    parser = argparse.ArgumentParser(
        description="Wapiti Lite - a small, safe web vulnerability scanner. "
                    "Use it only on websites you own or have written permission to test."
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL, e.g. http://127.0.0.1:8000/")
    parser.add_argument("--active", action="store_true", help="Enable safe active checks on forms and parameters")
    parser.add_argument("-f", "--format", choices=["html", "json", "txt"], default="html", help="Report format")
    parser.add_argument("-o", "--output", default=None, help="Output file name")
    parser.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help="Maximum pages to crawl")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm that you have permission to test this target")
    args = parser.parse_args()

    url = args.url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("Error: URL must start with http:// or https://")
        return 2

    if not is_local(url) and not args.authorized:
        print("STOP: This target is not your computer.")
        print("Only test websites that you own or have written permission to test.")
        print("If you have permission, run again with --authorized")
        return 2

    scanner = Scanner(url, use_active=args.active, max_pages=args.max_pages)
    summary = scanner.run()

    ext = {"html": ".html", "json": ".json", "txt": ".txt"}[args.format]
    out = args.output or ("wapiti-lite-report" + ext)
    if args.format == "html":
        content = render_html(summary)
    elif args.format == "json":
        content = render_json(summary)
    else:
        content = render_text(summary)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(content)
    print("[+] Report written to: " + out)
    if args.format != "json":
        for f in sorted(summary["findings"], key=lambda x: SEVERITY_ORDER.get(x["severity"], 9)):
            print("  [%s] %s - %s" % (f["severity"], f["title"], f["url"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
