#!/usr/bin/env python3
"""
Pigeon - a safe web vulnerability scanner.

It crawls a website that you are allowed to test, runs detection checks
and writes an HTML, JSON or text report.

Only test a website when you have written permission.
Localhost (your own computer) is always allowed.
"""

import argparse
import base64
import csv
import html
import io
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

VERSION = "2.2"
USER_AGENT = "Pigeon/" + VERSION + " (educational scanner)"
DEFAULT_MAX_PAGES = 25
REQUEST_DELAY = 0.2
MAX_BODY = 800_000

# name, kind, description
MODULES = [
    ("headers", "passive", "Security headers check"),
    ("cookies", "passive", "Cookie flag check"),
    ("info", "passive", "Server and tech header leak"),
    ("cleartext", "passive", "Plain HTTP and password over HTTP"),
    ("comments", "passive", "Suspicious HTML comments"),
    ("csrf", "passive", "POST forms without CSRF token"),
    ("robots", "passive", "robots.txt path exposure"),
    ("methods", "active", "Allowed HTTP methods and TRACE"),
    ("backup", "active", "Common backup and config files"),
    ("listing", "active", "Directory listing"),
    ("cors", "active", "CORS misconfiguration"),
    ("reflection", "active", "Reflected input (XSS sign)"),
    ("sqlerror", "active", "SQL error (SQL injection sign)"),
]
MODULE_NAMES = [m[0] for m in MODULES]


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
    except Exception:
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
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, base_url, use_active=True, modules=None,
                 max_pages=DEFAULT_MAX_PAGES, delay=REQUEST_DELAY, verbose=0,
                 scope="folder", excludes=(), extra_starts=(), depth=0,
                 timeout=10, headers=None, cookie=None, skip_params=(),
                 remove_params=(), max_links_per_page=0):
        self.base_url = base_url
        parsed = urllib.parse.urlparse(base_url)
        self.base_host = parsed.netloc.lower()
        self.base_prefix = parsed.path if parsed.path.endswith("/") else parsed.path.rsplit("/", 1)[0] + "/"
        self.max_pages = max_pages
        self.delay = delay
        self.findings = []
        self.seen_checks = set()
        self.pages = []
        self.forms = []
        self.requests_sent = 0
        self.verbose = verbose
        self.scope = scope
        self.excludes = list(excludes or [])
        self.extra_starts = list(extra_starts or [])
        self.depth = depth or 0
        self.timeout = timeout or 10
        self.headers = dict(headers or {})
        self.cookie = cookie
        self.skip_params = set(skip_params or [])
        self.remove_params = set(remove_params or [])
        self.max_links_per_page = max_links_per_page or 0
        self.modules = set(modules or MODULE_NAMES)
        if not use_active:
            for name, kind, _ in MODULES:
                if kind == "active":
                    self.modules.discard(name)

    def on(self, module):
        return module in self.modules

    def add_finding(self, module, title, severity, url, detail, fix, key=None):
        k = (module, key or title, url)
        if k in self.seen_checks:
            return
        self.seen_checks.add(k)
        self.findings.append({
            "module": module,
            "title": title,
            "severity": severity,
            "url": url,
            "detail": detail,
            "fix": fix,
        })

    def request(self, url, method="GET", data=None, headers=None):
        self.requests_sent += 1
        if self.verbose:
            print("    -> %s %s" % (method, url))
        if self.delay:
            time.sleep(self.delay)
        merged = dict(self.headers)
        if self.cookie:
            merged["Cookie"] = self.cookie
        if headers:
            merged.update(headers)
        return http_request(url, method=method, data=data, headers=merged, timeout=self.timeout)

    # ------------------------------------------------------------------ crawl
    def in_scope(self, url, depth):
        if self.depth and depth > self.depth:
            return False
        for ex in self.excludes:
            if ex in url:
                return False
        if self.scope == "url":
            return False
        p = urllib.parse.urlparse(url)
        host = p.netloc.lower()
        if self.scope == "domain":
            root = ".".join(self.base_host.split(":")[0].split(".")[-2:])
            return host == self.base_host or host.endswith("." + root)
        if host != self.base_host:
            return False
        if not p.path.startswith(self.base_prefix) and p.path not in ("", "/"):
            return False
        return True

    def clean_link(self, url):
        if not self.remove_params:
            return url
        p = urllib.parse.urlparse(url)
        if not p.query:
            return url
        q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
             if k not in self.remove_params]
        return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q)))

    def crawl(self):
        queue = deque()
        for start in [self.base_url] + self.extra_starts:
            queue.append((start, 0))
        visited = set()
        while queue and len(self.pages) < self.max_pages:
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            status, headers, cookies, body, final_url = self.request(url)
            if status is None:
                continue
            if self.verbose:
                print("  [page] %s  status=%s  size=%d" % (url, status, len(body)))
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
            if self.scope == "url":
                continue
            if self.max_links_per_page:
                links = links[:self.max_links_per_page]
            for href in links:
                nxt = normalize_url(final_url, href)
                if not nxt:
                    continue
                nxt = self.clean_link(nxt)
                if not self.in_scope(nxt, depth + 1):
                    continue
                if nxt not in visited and len(queue) + len(visited) < self.max_pages * 3:
                    queue.append((nxt, depth + 1))

    # ----------------------------------------------------------- headers module
    def check_headers(self):
        for page in self.pages:
            h = {k.lower(): v for k, v in page["headers"].items()}
            url = page["url"]
            if "x-content-type-options" not in h:
                self.add_finding(
                    "headers", "Missing X-Content-Type-Options header", "Low", url,
                    "The response does not send X-Content-Type-Options: nosniff. "
                    "Browsers may guess the file type.",
                    "Add the header: X-Content-Type-Options: nosniff",
                )
            if "x-frame-options" not in h and "content-security-policy" not in h:
                self.add_finding(
                    "headers", "Missing clickjacking protection header", "Medium", url,
                    "Neither X-Frame-Options nor Content-Security-Policy frame-ancestors is set. "
                    "The page can be placed inside a frame on another site.",
                    "Add X-Frame-Options: DENY or a CSP frame-ancestors rule.",
                )
            if "content-security-policy" not in h:
                self.add_finding(
                    "headers", "Missing Content-Security-Policy header", "Medium", url,
                    "No Content-Security-Policy header is set. CSP reduces script injection risk.",
                    "Add a Content-Security-Policy header that allows only trusted sources.",
                )
            if "referrer-policy" not in h:
                self.add_finding(
                    "headers", "Missing Referrer-Policy header", "Low", url,
                    "No Referrer-Policy header is set. Full URLs may leak to other sites.",
                    "Add Referrer-Policy: strict-origin-when-cross-origin",
                )
            if page["url"].lower().startswith("https://") and "strict-transport-security" not in h:
                self.add_finding(
                    "headers", "Missing Strict-Transport-Security header", "Medium", url,
                    "HTTPS page has no HSTS header. A browser may use plain HTTP later.",
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
                )

    # --------------------------------------------------------- cookies module
    def check_cookies(self):
        for page in self.pages:
            for cookie in page["cookies"]:
                lc = cookie.lower()
                name = cookie.split("=")[0].strip()
                if "secure" not in lc and page["url"].lower().startswith("https://"):
                    self.add_finding(
                        "cookies", "Cookie without Secure flag", "Medium", page["url"],
                        "Cookie '" + name + "' is set without the Secure attribute.",
                        "Add the Secure flag to the cookie.",
                    )
                if "httponly" not in lc:
                    self.add_finding(
                        "cookies", "Cookie without HttpOnly flag", "Medium", page["url"],
                        "Cookie '" + name + "' can be read by JavaScript.",
                        "Add the HttpOnly flag to the cookie.",
                    )
                if "samesite" not in lc:
                    self.add_finding(
                        "cookies", "Cookie without SameSite attribute", "Low", page["url"],
                        "Cookie '" + name + "' has no SameSite attribute.",
                        "Add SameSite=Lax or SameSite=Strict to the cookie.",
                    )

    # ------------------------------------------------------------ info module
    def check_info(self):
        for page in self.pages:
            h = {k.lower(): v for k, v in page["headers"].items()}
            server = h.get("server", "")
            if server and re.search(r"\d", server):
                self.add_finding(
                    "info", "Server header shows version information", "Low", page["url"],
                    "Server header: " + server + ". Exact version helps attackers pick exploits.",
                    "Hide or generalize the Server header.",
                )
            xpb = h.get("x-powered-by")
            if xpb:
                self.add_finding(
                    "info", "X-Powered-By header shows technology", "Low", page["url"],
                    "X-Powered-By header: " + xpb,
                    "Remove the X-Powered-By header.",
                )

    # ------------------------------------------------------- cleartext module
    def check_cleartext(self):
        for page in self.pages:
            if page["url"].lower().startswith("http://"):
                self.add_finding(
                    "cleartext", "Page uses plain HTTP", "Medium", page["url"],
                    "The page is served over HTTP without encryption.",
                    "Use HTTPS for all pages.",
                )
        for form in self.forms:
            has_password = any(i["type"] == "password" for i in form["inputs"])
            if has_password and form["page"].lower().startswith("http://"):
                self.add_finding(
                    "cleartext", "Password field on HTTP page", "High", form["page"],
                    "The form on this page has a password field and the page uses plain HTTP.",
                    "Serve the form over HTTPS only.",
                )

    # -------------------------------------------------------- comments module
    def check_comments(self):
        keywords = ("todo", "fixme", "password", "passwd", "secret", "api_key",
                    "apikey", "debug", "admin", "token", "hack", "bug")
        for page in self.pages:
            for m in re.finditer(r"<!--(.*?)-->", page["body"], re.DOTALL):
                comment = " ".join(m.group(1).split())
                if not comment:
                    continue
                lc = comment.lower()
                hit = [k for k in keywords if k in lc]
                if hit:
                    snippet = comment[:140] + ("..." if len(comment) > 140 else "")
                    self.add_finding(
                        "comments", "Suspicious HTML comment", "Low", page["url"],
                        "Comment contains keyword '" + hit[0] + "': " + snippet,
                        "Remove developer comments from production pages.",
                    )

    # ------------------------------------------------------------ csrf module
    def check_csrf(self):
        token_hint = ("token", "csrf", "nonce", "authenticity", "_token", "requestverification")
        for form in self.forms:
            if form["method"] != "POST":
                continue
            names = [i["name"].lower() for i in form["inputs"]]
            if not any(any(h in n for h in token_hint) for n in names):
                self.add_finding(
                    "csrf", "POST form may lack CSRF token", "Medium", form["action_url"],
                    "Form fields: " + ", ".join(names) + ". No hidden token field was found.",
                    "Add a per-session CSRF token and check it on the server.",
                )

    # ---------------------------------------------------------- robots module
    def check_robots(self):
        url = urllib.parse.urljoin(self.base_url, "/robots.txt")
        status, _, _, body, _ = self.request(url)
        if status != 200 or not body:
            return
        disallow = []
        for line in body.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:") and len(line) > 10:
                disallow.append(line.split(":", 1)[1].strip())
        if disallow:
            listed = ", ".join(disallow[:5])
            self.add_finding(
                "robots", "robots.txt reveals paths", "Low", url,
                "robots.txt lists " + str(len(disallow)) + " disallowed path(s): " + listed +
                ". These paths may point to admin or hidden areas.",
                "Do not rely on robots.txt to hide sensitive areas. Protect them with auth.",
                key="robots-paths",
            )

    # --------------------------------------------------------- methods module
    def check_methods(self):
        status, headers, _, _, _ = self.request(self.base_url, method="OPTIONS")
        if status is None:
            return
        allow = ""
        for k, v in headers.items():
            if k.lower() == "allow":
                allow = v
                break
        if not allow:
            return
        methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
        if "TRACE" in methods:
            self.add_finding(
                "methods", "HTTP TRACE method enabled", "Medium", self.base_url,
                "The server allows the TRACE method. It can help cross-site tracing attacks.",
                "Disable the TRACE method on the web server.",
            )
        risky = [m for m in methods if m in ("PUT", "DELETE", "PATCH")]
        if risky:
            self.add_finding(
                "methods", "Risky HTTP methods allowed", "Low", self.base_url,
                "The server allows: " + ", ".join(risky) + ". Check that auth protects them.",
                "Allow only GET, HEAD and POST if the app does not need PUT, DELETE or PATCH.",
            )

    # ---------------------------------------------------------- backup module
    def check_backup(self):
        targets = [
            (".env", "High", "env"),
            (".git/HEAD", "High", "githead"),
            (".git/config", "High", "gitconfig"),
            ("backup.zip", "Medium", "zip"),
            ("backup.sql", "Medium", "sql"),
            ("db.sql", "Medium", "sql"),
            ("config.php.bak", "Medium", "phpbak"),
            ("web.config.bak", "Medium", "webconfig"),
        ]
        base = urllib.parse.urljoin(self.base_url, self.base_prefix)
        for path, severity, kind in targets:
            url = urllib.parse.urljoin(base, path)
            status, headers, _, body, _ = self.request(url, headers={"Range": "bytes=0-8191"})
            if status not in (200, 206) or not body:
                continue
            hit = False
            if kind == "env":
                hit = bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+", body))
            elif kind == "githead":
                hit = body.lstrip().startswith("ref:")
            elif kind == "gitconfig":
                hit = "[core]" in body
            elif kind == "zip":
                hit = body.startswith("PK")
            elif kind == "sql":
                hit = ("CREATE TABLE" in body.upper()) or ("INSERT INTO" in body.upper())
            elif kind == "phpbak":
                hit = "<?php" in body
            elif kind == "webconfig":
                hit = "<configuration" in body
            if hit:
                self.add_finding(
                    "backup", "Exposed file: " + path, severity, url,
                    "The file " + path + " can be downloaded without login. "
                    "It may contain secrets, source code or data.",
                    "Remove backup and config files from the web root. Block dotfiles in the server.",
                )

    # --------------------------------------------------------- listing module
    def check_listing(self):
        for page in self.pages:
            body = page["body"]
            if "Index of /" in body or "Directory listing for" in body or "Directory Listing For" in body:
                self.add_finding(
                    "listing", "Directory listing enabled", "Medium", page["url"],
                    "The page shows a list of files in the folder.",
                    "Turn off directory listing in the web server configuration.",
                )

    # ------------------------------------------------------------ cors module
    def check_cors(self):
        origin = "https://pigeon-check.example"
        status, headers, _, _, _ = self.request(self.base_url, headers={"Origin": origin})
        if status is None:
            return
        h = {k.lower(): v for k, v in headers.items()}
        acao = h.get("access-control-allow-origin", "")
        acac = h.get("access-control-allow-credentials", "").lower()
        if acao == origin and acac == "true":
            self.add_finding(
                "cors", "CORS allows any origin with credentials", "High", self.base_url,
                "The server reflects the Origin header and allows credentials.",
                "Allow only trusted origins in CORS and do not use wildcard with credentials.",
            )
        elif acao == origin:
            self.add_finding(
                "cors", "CORS reflects any origin", "Medium", self.base_url,
                "The server reflects the Origin header in Access-Control-Allow-Origin.",
                "Allow only trusted origins in CORS.",
            )
        elif acao == "*" and acac == "true":
            self.add_finding(
                "cors", "CORS wildcard with credentials", "High", self.base_url,
                "Access-Control-Allow-Origin is * and credentials are allowed.",
                "Use an explicit origin list with credentials.",
            )

    # ------------------------------------------------- active param testing
    def _marker(self):
        return "pgn" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))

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
        ]
        lb = body.lower()
        for p in patterns:
            if p in lb:
                return p
        return None

    def _test_params(self, url, method, params):
        for idx, (name, value) in enumerate(params):
            if not name or name in self.skip_params:
                continue
            if self.on("reflection"):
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
                if status is not None and body and probe in body:
                    self.add_finding(
                        "reflection", "Reflected input found (possible XSS)", "High", url,
                        "Parameter '" + name + "' is reflected unescaped. "
                        "Check this by hand for cross-site scripting.",
                        "Encode all output and validate input on the server.",
                        key="reflect-" + name,
                    )
            if self.on("sqlerror"):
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
                if status is not None and body:
                    err = self._check_sql_error(body)
                    if err:
                        self.add_finding(
                            "sqlerror", "Possible SQL injection error", "High", url,
                            "Parameter '" + name + "' with a single quote caused a database error: " + err,
                            "Use parameterized queries and hide detailed database errors.",
                            key="sql-" + name,
                        )

    def check_active_params(self):
        if not (self.on("reflection") or self.on("sqlerror")):
            return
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
            self._test_params(page["url"], "GET", params)
        for form in self.forms[:30]:
            action = form["action_url"]
            method = form["method"]
            if method not in ("GET", "POST"):
                method = "GET"
            params = [(i["name"], i["value"]) for i in form["inputs"]
                      if i["type"] not in ("submit", "button", "file", "image")]
            if params:
                self._test_params(action, method, params)

    # --------------------------------------------------------------------- run
    def run(self):
        print("[*] Target: " + self.base_url)
        print("[*] Modules: " + ", ".join(m for m in MODULE_NAMES if m in self.modules))
        print("[*] Crawling pages ...")
        self.crawl()
        print("[*] Pages found: %d, forms found: %d" % (len(self.pages), len(self.forms)))

        runners = [
            ("headers", self.check_headers),
            ("cookies", self.check_cookies),
            ("info", self.check_info),
            ("cleartext", self.check_cleartext),
            ("comments", self.check_comments),
            ("csrf", self.check_csrf),
            ("robots", self.check_robots),
            ("methods", self.check_methods),
            ("backup", self.check_backup),
            ("listing", self.check_listing),
            ("cors", self.check_cors),
            ("reflection", self.check_active_params),
            ("sqlerror", self.check_active_params),
        ]
        done = set()
        for name, fn in runners:
            if not self.on(name):
                continue
            if fn == self.check_active_params:
                if "params" in done:
                    continue
                done.add("params")
                print("[*] Running active checks (safe mode) on URLs and forms ...")
            else:
                print("[*] Module: " + name)
            fn()
        print("[*] Done. Findings: %d" % len(self.findings))
        return self.report()

    def report(self):
        return {
            "target": self.base_url,
            "pages": len(self.pages),
            "forms": len(self.forms),
            "requests": self.requests_sent,
            "modules": [m for m in MODULE_NAMES if m in self.modules],
            "findings": self.findings,
        }


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def sorted_findings(summary):
    return sorted(summary["findings"], key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))


def render_html(summary):
    findings = sorted_findings(summary)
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
            '<div class="url">%s &nbsp;·&nbsp; module: %s</div>'
            '<p>%s</p>'
            '<p class="fix"><b>Fix:</b> %s</p>'
            '</div>' % (
                f["severity"].lower(), i, html.escape(f["title"]),
                f["severity"].lower(), html.escape(f["severity"]),
                html.escape(f["url"]), html.escape(f.get("module", "")),
                html.escape(f["detail"]),
                html.escape(f["fix"]),
            )
        )
    summary_bits = ", ".join("%s: %d" % (k, counts[k]) for k in ("Critical", "High", "Medium", "Low") if k in counts) or "None"
    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Pigeon Report</title>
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
<h1>Pigeon — Scan Report</h1>
<div class="sub">Target: %s</div>
<div class="box"><b>Pages:</b> %d &nbsp; <b>Forms:</b> %d &nbsp; <b>Requests:</b> %d<br>
<b>Modules:</b> %s<br>
<b>Findings:</b> %s</div>
%s
</div></body></html>""" % (
        html.escape(summary["target"]), summary["pages"], summary["forms"],
        summary["requests"], html.escape(", ".join(summary.get("modules", []))),
        html.escape(summary_bits), "\n".join(rows),
    )
    return page


def render_text(summary):
    lines = ["Pigeon report", "Target: " + summary["target"],
             "Pages: %d  Forms: %d  Requests: %d" % (summary["pages"], summary["forms"], summary["requests"]),
             "Modules: " + ", ".join(summary.get("modules", [])),
             "Findings: %d" % len(summary["findings"]), ""]
    for i, f in enumerate(sorted_findings(summary), 1):
        lines.append("%d. [%s] %s" % (i, f["severity"], f["title"]))
        lines.append("   URL: " + f["url"])
        lines.append("   " + f["detail"])
        lines.append("   Fix: " + f["fix"])
        lines.append("")
    return "\n".join(lines)


def render_json(summary):
    return json.dumps(summary, indent=2, ensure_ascii=False)


def render_csv(summary):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "module", "title", "url", "detail", "fix"])
    for f in sorted_findings(summary):
        w.writerow([f["severity"], f.get("module", ""), f["title"], f["url"],
                    f["detail"], f["fix"]])
    return buf.getvalue()


def render_md(summary):
    findings = sorted_findings(summary)
    lines = [
        "# Pigeon report", "",
        "- **Target:** " + summary["target"],
        "- **Pages:** %d  **Forms:** %d  **Requests:** %d" % (
            summary["pages"], summary["forms"], summary["requests"]),
        "- **Modules:** " + ", ".join(summary.get("modules", [])),
        "- **Findings:** %d" % len(findings), "",
    ]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines += ["| # | Severity | Title | URL |", "|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        lines.append("| %d | %s | %s | %s |" % (
            i, f["severity"], f["title"].replace("|", "\\|"),
            f["url"].replace("|", "\\|")))
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines += ["## %d. %s (%s)" % (i, f["title"], f["severity"]),
                  "- URL: " + f["url"],
                  "- Module: " + f.get("module", ""),
                  "- Detail: " + f["detail"],
                  "- Fix: " + f["fix"], ""]
    return "\n".join(lines) + "\n"


def render_xml(summary):
    def esc(v):
        return html.escape(str(v), quote=True)
    parts = ['<?xml version="1.0" encoding="UTF-8"?>', "<report>",
             "  <target>%s</target>" % esc(summary["target"]),
             "  <pages>%d</pages>" % summary["pages"],
             "  <forms>%d</forms>" % summary["forms"],
             "  <requests>%d</requests>" % summary["requests"],
             "  <findings>"]
    for f in sorted_findings(summary):
        parts += ["    <finding severity=\"%s\" module=\"%s\">" % (
                      esc(f["severity"]), esc(f.get("module", ""))),
                  "      <title>%s</title>" % esc(f["title"]),
                  "      <url>%s</url>" % esc(f["url"]),
                  "      <detail>%s</detail>" % esc(f["detail"]),
                  "      <fix>%s</fix>" % esc(f["fix"]),
                  "    </finding>"]
    parts += ["  </findings>", "</report>"]
    return "\n".join(parts) + "\n"


class Tee:
    def __init__(self, path):
        self.term = sys.stdout
        self.file = open(path, "w", encoding="utf-8")

    def write(self, data):
        self.term.write(data)
        self.file.write(data)

    def flush(self):
        self.term.flush()
        self.file.flush()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def is_local(url):
    host = urllib.parse.urlparse(url).hostname or ""
    return host in ("localhost", "127.0.0.1", "::1")


def main():
    parser = argparse.ArgumentParser(
        description="Pigeon - a safe web vulnerability scanner. "
                    "Use it only on websites you own or have written permission to test."
    )
    parser.add_argument("-u", "--url", help="Target URL, e.g. http://127.0.0.1:8000/")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="Show more detail (each request and page). Use -vv for even more.")
    parser.add_argument("--version", action="version", version="Pigeon " + VERSION)
    parser.add_argument("-m", "--modules", default="all",
                        help="Comma-separated module list, or 'all' (default)")
    parser.add_argument("--list-modules", action="store_true", help="List modules and exit")
    parser.add_argument("--passive-only", action="store_true", help="Skip active detection modules")
    parser.add_argument("-f", "--format", choices=["html", "json", "txt", "csv", "md", "xml"],
                        default="html", help="Report format")
    parser.add_argument("-o", "--output", default=None, help="Output file name")
    parser.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help="Maximum pages to crawl")
    parser.add_argument("-d", "--depth", type=int, default=0, help="How deep to crawl (0 = no limit)")
    parser.add_argument("--scope", choices=["url", "folder", "domain"], default="folder",
                        help="Scan scope: url (only this URL), folder (default), domain (all subdomains)")
    parser.add_argument("-s", "--start", action="append", default=[],
                        help="Extra URL to start the scan from")
    parser.add_argument("-x", "--exclude", action="append", default=[],
                        help="Exclude URLs that contain this text")
    parser.add_argument("--max-links-per-page", type=int, default=0,
                        help="Follow at most this many links per page (0 = all)")
    parser.add_argument("-t", "--timeout", type=float, default=10, help="Request timeout in seconds")
    parser.add_argument("-H", "--header", action="append", default=[],
                        help='Custom header for every request, e.g. -H "X-Test: 1"')
    parser.add_argument("-A", "--user-agent", default=None, help="Custom User-Agent")
    parser.add_argument("-C", "--cookie", default=None,
                        help='Cookie string for every request, e.g. "session=abc; theme=dark"')
    parser.add_argument("--auth-user", default=None, help="HTTP basic auth username")
    parser.add_argument("--auth-password", default=None, help="HTTP basic auth password")
    parser.add_argument("--skip", action="append", default=[],
                        help="Parameter name to skip in active checks")
    parser.add_argument("-r", "--remove", action="append", default=[],
                        help="Remove this parameter from crawled URLs")
    parser.add_argument("--log", default=None, help="Also save the scan output to a log file")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm that you have permission to test this target")
    args = parser.parse_args()

    if args.list_modules:
        print("Passive modules:")
        for name, kind, desc in MODULES:
            if kind == "passive":
                print("  %-12s %s" % (name, desc))
        print("Active modules (safe detection):")
        for name, kind, desc in MODULES:
            if kind == "active":
                print("  %-12s %s" % (name, desc))
        return 0

    if not args.url:
        parser.error("the following arguments are required: -u/--url")

    url = args.url.strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("Error: URL must start with http:// or https://")
        return 2

    if args.modules.strip().lower() == "all":
        modules = list(MODULE_NAMES)
    else:
        modules = [m.strip() for m in args.modules.split(",") if m.strip()]
        bad = [m for m in modules if m not in MODULE_NAMES]
        if bad:
            print("Error: unknown module(s): " + ", ".join(bad))
            print("Use --list-modules to see all modules.")
            return 2

    if not is_local(url) and not args.authorized:
        print("STOP: This target is not your computer.")
        print("Only test websites that you own or have written permission to test.")
        print("If you have permission, run again with --authorized")
        return 2

    custom_headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            custom_headers[k.strip()] = v.strip()
    if args.user_agent:
        custom_headers["User-Agent"] = args.user_agent
    if args.auth_user is not None:
        pair = args.auth_user + ":" + (args.auth_password or "")
        token = base64.b64encode(pair.encode("utf-8")).decode("ascii")
        custom_headers["Authorization"] = "Basic " + token

    if args.log:
        sys.stdout = Tee(args.log)

    scanner = Scanner(url, use_active=not args.passive_only, modules=modules,
                      max_pages=args.max_pages, verbose=args.verbose,
                      scope=args.scope, excludes=args.exclude, extra_starts=args.start,
                      depth=args.depth, timeout=args.timeout, headers=custom_headers,
                      cookie=args.cookie, skip_params=args.skip,
                      remove_params=args.remove, max_links_per_page=args.max_links_per_page)
    summary = scanner.run()

    ext = {"html": ".html", "json": ".json", "txt": ".txt",
           "csv": ".csv", "md": ".md", "xml": ".xml"}[args.format]
    out = args.output or ("pigeon-report" + ext)
    if args.format == "html":
        content = render_html(summary)
    elif args.format == "json":
        content = render_json(summary)
    elif args.format == "csv":
        content = render_csv(summary)
    elif args.format == "md":
        content = render_md(summary)
    elif args.format == "xml":
        content = render_xml(summary)
    else:
        content = render_text(summary)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(content)
    print("[+] Report written to: " + out)
    if args.format != "json":
        for f in sorted_findings(summary):
            print("  [%s] %s - %s" % (f["severity"], f["title"], f["url"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
