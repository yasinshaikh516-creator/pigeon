#!/usr/bin/env python3
"""
Pigeon - a safe web vulnerability scanner.

It crawls a website that you are allowed to test, runs passive and safe
active detection checks, and writes a report in HTML, JSON, TXT, CSV,
Markdown or XML.

Only test a website when you have written permission.
Localhost (your own computer) is always allowed.

Pigeon does NOT run exploits, does NOT change data on the target, and does
NOT try to hide its traffic. It only detects signs of problems.
"""

import argparse
import base64
import csv
import html
import io
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

VERSION = "3.0"
TOOL_NAME = "Pigeon"
USER_AGENT = "Pigeon/" + VERSION + " (educational scanner)"
DEFAULT_MAX_PAGES = 25
REQUEST_DELAY = 0.2
MAX_BODY = 800_000
MAX_FORMS = 30
REDIRECT_MARKER_HOST = "pigeon-check.invalid"

# name, kind, description
MODULES = [
    ("headers", "passive", "Security headers check"),
    ("cookies", "passive", "Cookie flag check"),
    ("info", "passive", "Server and tech header leak"),
    ("cleartext", "passive", "Plain HTTP and password over HTTP"),
    ("comments", "passive", "Suspicious HTML comments"),
    ("csrf", "passive", "POST forms without CSRF token"),
    ("robots", "passive", "robots.txt path exposure"),
    ("tls", "passive", "TLS version and certificate check (HTTPS targets)"),
    ("tech", "passive", "Technology and CMS fingerprint"),
    ("methods", "active", "Allowed HTTP methods and TRACE"),
    ("backup", "active", "Common backup and config files"),
    ("listing", "active", "Directory listing"),
    ("cors", "active", "CORS misconfiguration"),
    ("reflection", "active", "Reflected input (possible XSS sign)"),
    ("sqlerror", "active", "SQL error (possible SQL injection sign)"),
    ("redirect", "active", "Open redirect check (marker URL, no follow)"),
    ("api", "active", "Exposed Swagger / OpenAPI documentation"),
]
MODULE_NAMES = [m[0] for m in MODULES]
ACTIVE_MODULES = set(m[0] for m in MODULES if m[1] == "active")

SWAGGER_CANDIDATES = (
    "swagger.json",
    "openapi.json",
    "swagger/v1/swagger.json",
    "api-docs",
    "v2/api-docs",
)


# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Stop before following a redirect, so the response can be inspected."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_ssl_context(insecure):
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_opener(proxy=None, ssl_ctx=None, digest_auth=None, follow_redirects=True):
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if ssl_ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
    if digest_auth:
        user, password = digest_auth
        pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pm.add_password(None, None, user, password)
        handlers.append(urllib.request.HTTPDigestAuthHandler(pm))
        handlers.append(urllib.request.HTTPBasicAuthHandler(pm))
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def http_request(url, method="GET", data=None, timeout=10, headers=None, opener=None):
    """Send a request. Return (status, headers, set_cookie_list, body, final_url)."""
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    encoded = None
    if data is not None:
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=encoded, headers=req_headers, method=method)
    do_open = opener.open if opener is not None else urllib.request.urlopen
    try:
        resp = do_open(req, timeout=timeout)
        body = resp.read(MAX_BODY)
        charset = resp.headers.get_content_charset() or "utf-8"
        text = body.decode(charset, "replace")
        set_cookies = resp.headers.get_all("Set-Cookie") or []
        return resp.status, resp.headers, set_cookies, text, resp.geturl()
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(MAX_BODY)
        except Exception:
            pass
        hdrs = e.headers
        charset = hdrs.get_content_charset() if hdrs else "utf-8"
        text = body.decode(charset or "utf-8", "replace")
        set_cookies = (hdrs.get_all("Set-Cookie") if hdrs else []) or []
        return e.code, hdrs if hdrs else {}, set_cookies, text, url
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
    if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
        return None
    full = urllib.parse.urljoin(base, href)
    parsed = urllib.parse.urlparse(full)
    if parsed.scheme not in ("http", "https"):
        return None
    return urllib.parse.urlunparse(parsed._replace(fragment=""))


def strip_fragment(url):
    return urllib.parse.urlunparse(urllib.parse.urlparse(url)._replace(fragment=""))


def load_cookie_file(path):
    """Read a JSON cookie file. Accepts {"name": "value"} or a list of
    {"name": ..., "value": ...} objects. Returns a Cookie header string."""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    parts = []
    if isinstance(data, dict):
        for k, v in data.items():
            parts.append("%s=%s" % (k, v))
    elif isinstance(data, list):
        for c in data:
            if isinstance(c, dict) and c.get("name") is not None:
                parts.append("%s=%s" % (c["name"], c.get("value", "")))
    else:
        raise ValueError("cookie file must be a JSON object or a list of cookie objects")
    return "; ".join(parts)


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, base_url, use_active=True, modules=None,
                 max_pages=DEFAULT_MAX_PAGES, delay=REQUEST_DELAY, verbose=0,
                 scope="folder", excludes=(), extra_starts=(), depth=0,
                 timeout=10, headers=None, cookie=None, skip_params=(),
                 remove_params=(), max_links_per_page=0, max_params=100,
                 max_files_per_dir=10, include_params=(), insecure=False,
                 proxy=None, digest_auth=None, concurrency=1, max_time=0,
                 max_attack_time=0, use_swagger=False, session_path=None,
                 config=None):
        self.base_url = strip_fragment(base_url)
        parsed = urllib.parse.urlparse(self.base_url)
        self.base_host = parsed.netloc.lower()
        self.base_hostname = (parsed.hostname or "").lower()
        self.base_prefix = parsed.path if parsed.path.endswith("/") else parsed.path.rsplit("/", 1)[0] + "/"
        self.max_pages = max_pages
        self.delay = delay
        self.findings = []
        self.seen_checks = set()
        self.tested_targets = set()
        self.pages = []
        self.forms = []
        self.rejected_forms = 0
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
        self.include_params = set(include_params or [])
        self.remove_params = set(remove_params or [])
        self.max_links_per_page = max_links_per_page or 0
        self.max_params = max_params if max_params and max_params > 0 else 100
        self.max_files_per_dir = max_files_per_dir if max_files_per_dir and max_files_per_dir > 0 else 10
        self.max_time = max_time or 0
        self.max_attack_time = max_attack_time or 0
        self.concurrency = max(1, int(concurrency or 1))
        self.use_swagger = bool(use_swagger)
        self.session_path = session_path
        self.config = config or {}
        self.deadline = None
        self.attack_deadline = None
        self.lock = threading.Lock()
        self.queue = deque()
        self.visited = set()
        self.api_specs = None
        self.module_errors = []
        self.start_time = None
        self.end_time = None

        self.modules = set(modules or MODULE_NAMES)
        if not use_active:
            self.modules -= ACTIVE_MODULES

        self.ssl_ctx = make_ssl_context(insecure)
        self.digest_auth = digest_auth
        self.opener = build_opener(proxy=proxy, ssl_ctx=self.ssl_ctx,
                                   digest_auth=digest_auth, follow_redirects=True)
        self.no_redirect_opener = build_opener(proxy=proxy, ssl_ctx=self.ssl_ctx,
                                               digest_auth=digest_auth,
                                               follow_redirects=False)

    def on(self, module):
        return module in self.modules

    # -------------------------------------------------------------- findings
    def add_finding(self, module, title, severity, url, detail, fix, key=None,
                    status="Confirmed", confidence="High", parameter=None,
                    evidence=None):
        k = (module, key or title, url)
        with self.lock:
            if k in self.seen_checks:
                return
            self.seen_checks.add(k)
            self.findings.append({
                "module": module,
                "title": title,
                "severity": severity,
                "status": status,
                "confidence": confidence,
                "url": url,
                "parameter": parameter,
                "evidence": evidence or "",
                "detail": detail,
                "fix": fix,
            })

    # --------------------------------------------------------------- request
    def request(self, url, method="GET", data=None, headers=None,
                follow_redirects=True):
        with self.lock:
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
        opener = self.opener if follow_redirects else self.no_redirect_opener
        return http_request(url, method=method, data=data, headers=merged,
                            timeout=self.timeout, opener=opener)

    # ----------------------------------------------------------------- time
    def out_of_time(self):
        return bool(self.deadline and time.monotonic() > self.deadline)

    def out_of_attack_time(self):
        if self.out_of_time():
            return True
        return bool(self.attack_deadline and time.monotonic() > self.attack_deadline)

    # ---------------------------------------------------------------- scope
    def in_scope(self, url, depth=0):
        if self.depth and depth > self.depth:
            return False
        for ex in self.excludes:
            if ex and ex in url:
                return False
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("http", "https"):
            return False
        host = (p.hostname or "").lower()
        if self.scope in ("url", "page"):
            return strip_fragment(url) == strip_fragment(self.base_url)
        if self.scope == "subdomain":
            return host == self.base_hostname or host.endswith("." + self.base_hostname)
        if self.scope == "domain":
            root = ".".join(self.base_hostname.split(".")[-2:])
            return host == self.base_hostname or host.endswith("." + root)
        # folder scope (default)
        if host != self.base_hostname or (p.netloc or "").lower() != self.base_host:
            return False
        path = p.path or "/"
        prefix = self.base_prefix
        return path.startswith(prefix) or path == prefix.rstrip("/") or path in ("", "/")

    def clean_link(self, url):
        if not self.remove_params:
            return url
        p = urllib.parse.urlparse(url)
        if not p.query:
            return url
        q = [(k, v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
             if k not in self.remove_params]
        return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q)))

    # ----------------------------------------------------------------- crawl
    def _seed_queue(self):
        for start in [self.base_url] + self.extra_starts:
            if self.in_scope(start, 0) and (start, 0) not in self.queue:
                self.queue.append((start, 0))
        if self.use_swagger:
            for path in self.discover_swagger_paths():
                u = urllib.parse.urljoin(self.base_folder_url(), path.lstrip("/"))
                if self.in_scope(u, 0) and (u, 0) not in self.queue:
                    self.queue.append((u, 0))

    def crawl(self):
        if not self.visited and not self.queue:
            self._seed_queue()
        while self.queue and len(self.pages) < self.max_pages and not self.out_of_time():
            url, depth = self.queue.popleft()
            if url in self.visited:
                continue
            self.visited.add(url)
            status, headers, cookies, body, final_url = self.request(url)
            if status is None:
                if self.verbose:
                    print("  [fail] %s" % url)
                continue
            if self.verbose:
                print("  [page] %s  status=%s  size=%d" % (url, status, len(body)))
            page = {
                "url": url, "status": status, "headers": dict(headers),
                "cookies": cookies, "body": body, "final_url": final_url,
            }
            self.pages.append(page)
            links, forms = parse_page(body)
            for form in forms:
                action = form["action"] or final_url
                action_url = normalize_url(final_url, action) or final_url
                if not self.in_scope(action_url, 0):
                    # Safety: never submit a form to a host outside the scope.
                    self.rejected_forms += 1
                    if self.verbose:
                        print("  [skip form] action outside scope: %s" % action_url)
                    continue
                form["page"] = url
                form["action_url"] = action_url
                self.forms.append(form)
            if self.scope in ("url", "page"):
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
                if nxt not in self.visited and len(self.queue) + len(self.visited) < self.max_pages * 3:
                    self.queue.append((nxt, depth + 1))

    def base_folder_url(self):
        return urllib.parse.urljoin(self.base_url, self.base_prefix)

    # ---------------------------------------------- passive: headers module
    def check_headers(self):
        for page in self.pages:
            h = {k.lower(): v for k, v in dict(page["headers"]).items()}
            url = page["url"]
            if "x-content-type-options" not in h:
                self.add_finding(
                    "headers", "Missing X-Content-Type-Options header", "Low", url,
                    "The response does not send X-Content-Type-Options: nosniff. "
                    "Browsers may guess the file type.",
                    "Add the header: X-Content-Type-Options: nosniff",
                    evidence="Header not present in response",
                )
            if "x-frame-options" not in h and "content-security-policy" not in h:
                self.add_finding(
                    "headers", "Missing clickjacking protection header", "Medium", url,
                    "Neither X-Frame-Options nor Content-Security-Policy frame-ancestors is set. "
                    "The page can be placed inside a frame on another site.",
                    "Add X-Frame-Options: DENY or a CSP frame-ancestors rule.",
                    evidence="X-Frame-Options and CSP both missing",
                )
            if "content-security-policy" not in h:
                self.add_finding(
                    "headers", "Missing Content-Security-Policy header", "Medium", url,
                    "No Content-Security-Policy header is set. CSP reduces script injection risk.",
                    "Add a Content-Security-Policy header that allows only trusted sources.",
                    evidence="Header not present in response",
                )
            if "referrer-policy" not in h:
                self.add_finding(
                    "headers", "Missing Referrer-Policy header", "Low", url,
                    "No Referrer-Policy header is set. Full URLs may leak to other sites.",
                    "Add Referrer-Policy: strict-origin-when-cross-origin",
                    evidence="Header not present in response",
                )
            if page["url"].lower().startswith("https://") and "strict-transport-security" not in h:
                self.add_finding(
                    "headers", "Missing Strict-Transport-Security header", "Medium", url,
                    "HTTPS page has no HSTS header. A browser may use plain HTTP later.",
                    "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
                    evidence="Header not present in response",
                )

    # ---------------------------------------------- passive: cookies module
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
                        key="cookie-secure-" + name,
                        evidence="Set-Cookie: " + cookie.split(";")[0],
                    )
                if "httponly" not in lc:
                    self.add_finding(
                        "cookies", "Cookie without HttpOnly flag", "Medium", page["url"],
                        "Cookie '" + name + "' can be read by JavaScript.",
                        "Add the HttpOnly flag to the cookie.",
                        key="cookie-httponly-" + name,
                        evidence="Set-Cookie flags: " + "; ".join(cookie.split(";")[1:]).strip(),
                    )
                if "samesite" not in lc:
                    self.add_finding(
                        "cookies", "Cookie without SameSite attribute", "Low", page["url"],
                        "Cookie '" + name + "' has no SameSite attribute.",
                        "Add SameSite=Lax or SameSite=Strict to the cookie.",
                        key="cookie-samesite-" + name,
                        evidence="Set-Cookie flags: " + "; ".join(cookie.split(";")[1:]).strip(),
                    )

    # ------------------------------------------------- passive: info module
    def check_info(self):
        for page in self.pages:
            h = {k.lower(): v for k, v in dict(page["headers"]).items()}
            server = h.get("server", "")
            if server and re.search(r"\d", server):
                self.add_finding(
                    "info", "Server header shows version information", "Low", page["url"],
                    "Server header: " + server + ". Exact version helps attackers pick exploits.",
                    "Hide or generalize the Server header.",
                    evidence="Server: " + server,
                )
            xpb = h.get("x-powered-by")
            if xpb:
                self.add_finding(
                    "info", "X-Powered-By header shows technology", "Low", page["url"],
                    "X-Powered-By header: " + xpb,
                    "Remove the X-Powered-By header.",
                    evidence="X-Powered-By: " + xpb,
                )

    # -------------------------------------------- passive: cleartext module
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
                    key="cleartext-password-" + form["action_url"],
                    evidence="Password input in form: " + ", ".join(i["name"] for i in form["inputs"]),
                )

    # --------------------------------------------- passive: comments module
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
                        key="comment-" + snippet,
                        evidence="<!-- " + snippet + " -->",
                    )

    # ------------------------------------------------ passive: csrf module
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
                    status="Suspected", confidence="Medium",
                    evidence="Form fields: " + ", ".join(names),
                )

    # ---------------------------------------------- passive: robots module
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
                evidence="robots.txt: " + listed,
            )

    # ------------------------------------------------- passive: tls module
    def check_tls(self):
        p = urllib.parse.urlparse(self.base_url)
        if p.scheme != "https" or not p.hostname:
            return
        host = p.hostname
        port = p.port or 443
        version = None
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=self.timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    version = s.version() or ""
            if version in ("SSLv3", "TLSv1", "TLSv1.1"):
                self.add_finding(
                    "tls", "Old TLS version negotiated", "High", self.base_url,
                    "The server negotiated " + version + ". Old TLS versions have known weaknesses.",
                    "Allow only TLS 1.2 and TLS 1.3 on the server.",
                    evidence="Negotiated protocol: " + version,
                )
        except Exception:
            pass
        try:
            vctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as raw:
                with vctx.wrap_socket(raw, server_hostname=host) as s2:
                    cert = s2.getpeercert()
            not_after = cert.get("notAfter")
            if not_after:
                exp = parsedate_to_datetime(not_after)
                now = time.time()
                if exp.timestamp() < now:
                    self.add_finding(
                        "tls", "TLS certificate has expired", "High", self.base_url,
                        "The certificate expired on " + not_after + ".",
                        "Renew and install a valid certificate.",
                        evidence="notAfter: " + not_after,
                    )
                elif exp.timestamp() - now < 14 * 86400:
                    self.add_finding(
                        "tls", "TLS certificate expires soon", "Low", self.base_url,
                        "The certificate expires on " + not_after + ".",
                        "Renew the certificate before it expires.",
                        evidence="notAfter: " + not_after,
                    )
        except ssl.SSLCertVerificationError as e:
            self.add_finding(
                "tls", "TLS certificate could not be verified", "Medium", self.base_url,
                "Certificate verification failed. The certificate may be self-signed, "
                "expired or issued for another name. This can also happen with a private CA.",
                "Use a certificate from a trusted CA that matches the host name.",
                status="Suspected", confidence="Medium",
                evidence=str(e)[:200],
            )
        except Exception:
            pass

    # ------------------------------------------------ passive: tech module
    def check_tech(self):
        found = []
        evidence = []
        for page in self.pages[:3]:
            h = {k.lower(): v for k, v in dict(page["headers"]).items()}
            server = h.get("server", "")
            for name, pat in (("Apache", r"apache"), ("nginx", r"nginx"),
                              ("IIS", r"microsoft-iis"), ("LiteSpeed", r"litespeed"),
                              ("Cloudflare", r"cloudflare")):
                if re.search(pat, server, re.I) and name not in found:
                    found.append(name)
            xpb = h.get("x-powered-by", "")
            if xpb and xpb not in found:
                found.append(xpb.strip())
            for cookie in page["cookies"]:
                cname = cookie.split("=")[0].strip().lower()
                if cname == "phpsessid" and "PHP" not in found:
                    found.append("PHP")
                if cname == "jsessionid" and "Java" not in found:
                    found.append("Java")
                if cname == "asp.net_sessionid" and "ASP.NET" not in found:
                    found.append("ASP.NET")
                if cname == "laravel_session" and "Laravel" not in found:
                    found.append("Laravel")
            body = page["body"]
            lc = body.lower()
            markers = [
                ("WordPress", ("wp-content", "wp-includes", "wp-json")),
                ("Drupal", ("drupal.settings", "/sites/default/files", "drupalSettings")),
                ("Joomla", ("/media/jui/", "/components/com_", "joomla")),
                ("Django", ("csrfmiddlewaretoken", "csrfmiddleware")),
                ("Laravel", ('name="csrf-token"', "laravel_session")),
                ("Next.js", ("__next_data__", "/_next/static")),
                ("React", ("react-dom", "data-reactroot")),
                ("jQuery", ("jquery.min.js", "jquery.js", "jquery-")),
            ]
            for name, pats in markers:
                if any(p.lower() in lc for p in pats) and name not in found:
                    found.append(name)
        for page in self.pages[:1]:
            for m in re.finditer(r"<meta[^>]+name=[\"']generator[\"'][^>]*>", page["body"], re.I):
                evidence.append("Meta: " + m.group(0)[:120])
        if found:
            self.add_finding(
                "tech", "Technology detected: " + ", ".join(found[:6]), "Low",
                self.base_url,
                "Pigeon fingerprinted the stack: " + ", ".join(found) +
                ". This is normal, but version details help attackers choose exploits.",
                "Hide version banners where possible and keep all components up to date.",
                key="tech-" + ",".join(sorted(found)),
                evidence=", ".join(found[:8]),
            )

    # ------------------------------------------------- active: methods module
    def check_methods(self):
        status, headers, _, _, _ = self.request(self.base_url, method="OPTIONS")
        if status is None:
            return
        allow = ""
        for k, v in dict(headers).items():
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
                evidence="Allow: " + allow,
            )
        risky = [m for m in methods if m in ("PUT", "DELETE", "PATCH")]
        if risky:
            self.add_finding(
                "methods", "Risky HTTP methods allowed", "Low", self.base_url,
                "The server allows: " + ", ".join(risky) + ". Check that auth protects them.",
                "Allow only GET, HEAD and POST if the app does not need PUT, DELETE or PATCH.",
                evidence="Allow: " + allow,
            )

    # -------------------------------------------------- active: backup module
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
        ][:self.max_files_per_dir]
        base = self.base_folder_url()
        for path, severity, kind in targets:
            if self.out_of_attack_time():
                break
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
                    evidence="HTTP %d, %d bytes, first line: %s" % (
                        status, len(body), body.strip().splitlines()[0][:80] if body.strip() else ""),
                )

    # ------------------------------------------------- active: listing module
    def check_listing(self):
        for page in self.pages:
            body = page["body"]
            if "Index of /" in body or "Directory listing for" in body or "Directory Listing For" in body:
                self.add_finding(
                    "listing", "Directory listing enabled", "Medium", page["url"],
                    "The page shows a list of files in the folder.",
                    "Turn off directory listing in the web server configuration.",
                    evidence="Directory index page content found",
                )

    # ---------------------------------------------------- active: cors module
    def check_cors(self):
        origin = "https://pigeon-check.invalid"
        status, headers, _, _, _ = self.request(self.base_url, headers={"Origin": origin})
        if status is None:
            return
        h = {k.lower(): v for k, v in dict(headers).items()}
        acao = h.get("access-control-allow-origin", "")
        acac = h.get("access-control-allow-credentials", "").lower()
        if acao == origin and acac == "true":
            self.add_finding(
                "cors", "CORS allows any origin with credentials", "High", self.base_url,
                "The server reflects the Origin header and allows credentials.",
                "Allow only trusted origins in CORS and do not use wildcard with credentials.",
                evidence="Access-Control-Allow-Origin: %s; Access-Control-Allow-Credentials: true" % acao,
            )
        elif acao == origin:
            self.add_finding(
                "cors", "CORS reflects any origin", "Medium", self.base_url,
                "The server reflects the Origin header in Access-Control-Allow-Origin.",
                "Allow only trusted origins in CORS.",
                evidence="Access-Control-Allow-Origin: %s" % acao,
            )
        elif acao == "*" and acac == "true":
            self.add_finding(
                "cors", "CORS wildcard with credentials", "High", self.base_url,
                "Access-Control-Allow-Origin is * and credentials are allowed.",
                "Use an explicit origin list with credentials.",
                evidence="Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
            )

    # ------------------------------------------- active: api / swagger module
    def fetch_specs(self):
        if self.api_specs is not None:
            return self.api_specs
        specs = {}
        base = self.base_folder_url()
        for rel in SWAGGER_CANDIDATES:
            if self.out_of_attack_time():
                break
            url = urllib.parse.urljoin(base, rel)
            status, _, _, body, _ = self.request(url)
            if status != 200 or not body or not body.lstrip().startswith("{"):
                continue
            try:
                data = json.loads(body)
            except Exception:
                continue
            if isinstance(data, dict) and isinstance(data.get("paths"), dict) and \
                    ("openapi" in data or "swagger" in data):
                specs[url] = data
        self.api_specs = specs
        return specs

    def discover_swagger_paths(self):
        paths = []
        for url, data in self.fetch_specs().items():
            for p in data.get("paths", {}).keys():
                if isinstance(p, str) and p.startswith("/") and p not in paths:
                    paths.append(p)
        return paths

    def check_api(self):
        specs = self.fetch_specs()
        for url, data in specs.items():
            n_paths = len(data.get("paths", {}))
            ver = data.get("openapi") or data.get("swagger") or ""
            self.add_finding(
                "api", "Exposed API documentation (OpenAPI/Swagger)", "Medium", url,
                "The API specification can be downloaded without login. It lists %d path(s) "
                "and helps an attacker map the whole API." % n_paths,
                "Restrict the API documentation to authenticated users or remove it in production.",
                key="api-" + url,
                evidence="OpenAPI/Swagger version: %s; paths: %d; example: %s" % (
                    ver, n_paths, ", ".join(list(data.get("paths", {}).keys())[:3])),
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
            "syntax error at or near",
            "pg_query",
            "mysqli_sql_exception",
        ]
        lb = body.lower()
        for p in patterns:
            if p in lb:
                return p
        return None

    def _send_params(self, url, method, params, follow=True, headers=None):
        if method == "GET":
            query = urllib.parse.urlencode(params)
            parsed = urllib.parse.urlparse(url)
            target = urllib.parse.urlunparse(parsed._replace(query=query))
            return self.request(target, headers=headers, follow_redirects=follow)
        return self.request(url, method="POST", data=params, headers=headers,
                            follow_redirects=follow)

    def _param_selected(self, name):
        if not name or name in self.skip_params:
            return False
        if self.include_params and name not in self.include_params:
            return False
        return True

    def _test_params(self, url, method, params):
        all_params = list(params[:self.max_params])
        for idx, (name, value) in enumerate(all_params):
            if not self._param_selected(name):
                continue
            if self.out_of_attack_time():
                return
            if self.on("reflection"):
                token = self._marker()
                probe = token + "'\"<>"
                test = list(all_params)
                test[idx] = (name, probe)
                status, _, _, body, _ = self._send_params(url, method, test)
                if status is not None and body and probe in body:
                    self.add_finding(
                        "reflection", "Reflected input found (possible XSS)", "High", url,
                        "Parameter '" + name + "' is reflected unescaped. "
                        "Check this by hand for cross-site scripting.",
                        "Encode all output and validate input on the server.",
                        key="reflect-" + name,
                        status="Suspected", confidence="Medium", parameter=name,
                        evidence="Marker '%s' reflected in the response body" % probe,
                    )
            if self.out_of_attack_time():
                return
            if self.on("sqlerror"):
                test2 = list(all_params)
                test2[idx] = (name, str(value) + "'")
                status, _, _, body, _ = self._send_params(url, method, test2)
                if status is not None and body:
                    err = self._check_sql_error(body)
                    if err:
                        self.add_finding(
                            "sqlerror", "Possible SQL injection error", "High", url,
                            "Parameter '" + name + "' with a single quote caused a database error: " + err,
                            "Use parameterized queries and hide detailed database errors.",
                            key="sql-" + name,
                            status="Suspected", confidence="Medium", parameter=name,
                            evidence="Database error text in response: " + err,
                        )
            if self.out_of_attack_time():
                return
            if self.on("redirect") and method == "GET":
                marker = "https://%s/%s" % (REDIRECT_MARKER_HOST, self._marker())
                test3 = list(all_params)
                test3[idx] = (name, marker)
                status, headers, _, _, _ = self._send_params(url, method, test3, follow=False)
                if status in (301, 302, 303, 307, 308) and headers:
                    loc = ""
                    for k, v in dict(headers).items():
                        if k.lower() == "location":
                            loc = v
                            break
                    if loc.startswith("https://" + REDIRECT_MARKER_HOST) or loc.startswith("//" + REDIRECT_MARKER_HOST):
                        self.add_finding(
                            "redirect", "Open redirect", "Medium", url,
                            "Parameter '" + name + "' controls the redirect target. "
                            "The server redirected to a different site.",
                            "Allow only relative paths or an allow-list of redirect targets.",
                            key="redirect-" + name,
                            parameter=name, evidence="HTTP %s Location: %s" % (status, loc),
                        )

    def _param_targets(self):
        targets = {}
        order = []
        for page in self.pages:
            parsed = urllib.parse.urlparse(page["url"])
            if not parsed.query:
                continue
            key = ("GET", parsed._replace(query="").geturl())
            params = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            if not params:
                continue
            if key not in targets:
                targets[key] = [page["url"], "GET", list(params)]
                order.append(key)
            else:
                existing = targets[key][2]
                have = set(n for n, _ in existing)
                for n, v in params:
                    if n not in have:
                        existing.append((n, v))
                        have.add(n)
        for form in self.forms[:MAX_FORMS]:
            method = form["method"] if form["method"] in ("GET", "POST") else "GET"
            params = [(i["name"], i["value"]) for i in form["inputs"]
                      if i["type"] not in ("submit", "button", "file", "image")]
            if not params:
                continue
            key = (method, form["action_url"], tuple(sorted(n for n, _ in params)))
            if key in targets:
                continue
            targets[key] = [form["action_url"], method, params]
            order.append(key)
        return [tuple(targets[k]) for k in order]

    def check_active_params(self):
        if not (self.on("reflection") or self.on("sqlerror") or self.on("redirect")):
            return
        targets = []
        for url, method, params in self._param_targets():
            key = (method, url, tuple(sorted(n for n, _ in params)))
            if key in self.tested_targets:
                continue
            with self.lock:
                if key in self.tested_targets:
                    continue
                self.tested_targets.add(key)
            targets.append((url, method, params))
        if not targets:
            return
        if self.concurrency > 1 and len(targets) > 1:
            with ThreadPoolExecutor(max_workers=self.concurrency) as ex:
                list(ex.map(lambda t: self._safe_params(t), targets))
        else:
            for t in targets:
                self._safe_params(t)

    def _safe_params(self, target):
        try:
            self._test_params(*target)
        except Exception as e:
            print("[!] Active check error on %s: %s" % (target[0], e))

    # ------------------------------------------------------------- session
    def save_state(self, path=None):
        path = path or self.session_path
        if not path:
            return
        state = {
            "version": VERSION,
            "target": self.base_url,
            "scope": self.scope,
            "visited": sorted(self.visited),
            "queue": [[u, d] for u, d in self.queue],
            "pages": self.pages,
            "forms": self.forms,
            "findings": self.findings,
            "seen_checks": [list(k) for k in self.seen_checks],
            "tested_targets": [list(k) for k in self.tested_targets],
            "requests": self.requests_sent,
            "rejected_forms": self.rejected_forms,
        }
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, path)

    def load_state(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            state = json.load(fh)
        if state.get("target") != self.base_url:
            raise ValueError("session file belongs to a different target: %s" % state.get("target"))
        self.visited = set(state.get("visited", []))
        self.queue = deque((u, int(d)) for u, d in state.get("queue", []))
        self.pages = list(state.get("pages", []))
        for p in self.pages:
            p["headers"] = p.get("headers", {})
        self.forms = list(state.get("forms", []))
        self.findings = list(state.get("findings", []))
        self.seen_checks = set(tuple(k) for k in state.get("seen_checks", []))
        self.tested_targets = set(
            (k[0], k[1], tuple(k[2])) for k in state.get("tested_targets", []))
        self.requests_sent = int(state.get("requests", 0))
        self.rejected_forms = int(state.get("rejected_forms", 0))
        self.api_specs = None

    # --------------------------------------------------------------------- run
    def _runner_list(self):
        runners = [
            ("headers", self.check_headers),
            ("cookies", self.check_cookies),
            ("info", self.check_info),
            ("cleartext", self.check_cleartext),
            ("comments", self.check_comments),
            ("csrf", self.check_csrf),
            ("robots", self.check_robots),
            ("tls", self.check_tls),
            ("tech", self.check_tech),
            ("methods", self.check_methods),
            ("backup", self.check_backup),
            ("listing", self.check_listing),
            ("cors", self.check_cors),
            ("api", self.check_api),
            ("params", self.check_active_params),
        ]
        return runners

    def _run_job(self, item):
        name, fn = item
        try:
            fn()
        except Exception as e:
            msg = "Module %s failed: %s" % (name, e)
            with self.lock:
                self.module_errors.append(msg)
            print("[!] " + msg)

    def run(self):
        self.start_time = time.time()
        if self.max_time and self.max_time > 0:
            self.deadline = time.monotonic() + self.max_time
        print("[*] Target: " + self.base_url)
        print("[*] Scope: " + self.scope)
        print("[*] Modules: " + ", ".join(m for m in MODULE_NAMES if m in self.modules))
        print("[*] Crawling pages ...")
        self.crawl()
        print("[*] Pages found: %d, forms found: %d" % (len(self.pages), len(self.forms)))
        if self.rejected_forms:
            print("[*] Forms skipped (action outside scope): %d" % self.rejected_forms)
        if self.session_path:
            self.save_state()
            print("[*] Session saved: " + self.session_path)
        if self.max_attack_time and self.max_attack_time > 0:
            self.attack_deadline = time.monotonic() + self.max_attack_time

        jobs = []
        for name, fn in self._runner_list():
            if name == "params":
                if not (self.on("reflection") or self.on("sqlerror") or self.on("redirect")):
                    continue
                print("[*] Running active checks (safe mode) on URLs and forms ...")
            elif not self.on(name):
                continue
            else:
                print("[*] Module: " + name)
            jobs.append((name, fn))

        if self.concurrency > 1 and len(jobs) > 1:
            with ThreadPoolExecutor(max_workers=self.concurrency) as ex:
                list(ex.map(self._run_job, jobs))
        else:
            for job in jobs:
                self._run_job(job)

        self.end_time = time.time()
        if self.session_path:
            self.save_state()
        print("[*] Done. Findings: %d" % len(self.findings))
        return self.summary()

    def summary(self):
        end = self.end_time or time.time()
        start = self.start_time or end
        fmt = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))
        return {
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": self.base_url,
            "start_time": fmt(start),
            "end_time": fmt(end),
            "duration_seconds": round(end - start, 2),
            "scope": self.scope,
            "config": self.config,
            "pages": len(self.pages),
            "forms": len(self.forms),
            "rejected_forms": self.rejected_forms,
            "requests": self.requests_sent,
            "modules": [m for m in MODULE_NAMES if m in self.modules],
            "urls": [p["url"] for p in self.pages],
            "errors": list(self.module_errors),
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
    esc = html.escape
    rows = []
    if not findings:
        rows.append('<p class="empty">No findings. The site looks clean for these checks.</p>')
    for i, f in enumerate(findings, 1):
        extra = ""
        if f.get("parameter"):
            extra += '<div class="meta"><b>Parameter:</b> %s</div>' % esc(str(f["parameter"]))
        if f.get("evidence"):
            extra += '<div class="meta"><b>Evidence:</b> %s</div>' % esc(str(f["evidence"]))
        rows.append(
            '<div class="finding sev-%s">'
            '<div class="head"><strong>%d. %s</strong>'
            '<span class="badges"><span class="badge %s">%s</span> '
            '<span class="state">%s &middot; confidence %s</span></span></div>'
            '<div class="url">%s &nbsp;&middot;&nbsp; module: %s</div>'
            '%s'
            '<p>%s</p>'
            '<p class="fix"><b>Fix:</b> %s</p>'
            '</div>' % (
                esc(f["severity"].lower()), i, esc(f["title"]),
                esc(f["severity"].lower()), esc(f["severity"]),
                esc(f.get("status", "Confirmed")), esc(f.get("confidence", "High")),
                esc(f["url"]), esc(f.get("module", "")),
                extra,
                esc(f["detail"]),
                esc(f["fix"]),
            )
        )
    summary_bits = ", ".join("%s: %d" % (k, counts[k]) for k in ("Critical", "High", "Medium", "Low") if k in counts) or "None"
    cfg = summary.get("config", {})
    cfg_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(str(k)), esc(str(v)))
        for k, v in cfg.items()
    )
    urls = summary.get("urls", [])
    url_list = "".join("<li>%s</li>" % esc(u) for u in urls) or "<li>None</li>"
    errors = summary.get("errors", [])
    err_html = ""
    if errors:
        err_html = '<div class="box error"><b>Module errors:</b><ul>%s</ul></div>' % "".join(
            "<li>%s</li>" % esc(e) for e in errors)
    page = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Pigeon Report</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#0f1420;color:#e6ebf5;font-family:"Segoe UI",system-ui,Arial,sans-serif;line-height:1.55;padding:24px}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:24px;margin-bottom:4px}
h2{font-size:16px;margin:18px 0 8px}
.sub{color:#93a1bd;font-size:14px;margin-bottom:18px}
.box{background:#161d2c;border:1px solid #2a344a;border-radius:10px;padding:14px 16px;margin-bottom:18px;font-size:14px}
.box.error{border-color:#ff5c5c}
.box ul{padding-left:18px}
.finding{background:#161d2c;border:1px solid #2a344a;border-left:5px solid #4f8cff;border-radius:8px;padding:14px 16px;margin-bottom:10px}
.finding.sev-critical,.finding.sev-high{border-left-color:#ff5c5c}
.finding.sev-medium{border-left-color:#f5a623}
.finding.sev-low{border-left-color:#2ecc71}
.head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}
.badges{display:flex;gap:8px;align-items:center;flex:0 0 auto}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 9px;border-radius:99px}
.state{font-size:11px;color:#93a1bd;white-space:nowrap}
.badge.critical{background:rgba(255,92,92,.3);color:#ff8080}
.badge.high{background:rgba(255,92,92,.18);color:#ff5c5c}
.badge.medium{background:rgba(245,166,35,.18);color:#f5a623}
.badge.low{background:rgba(46,204,113,.18);color:#2ecc71}
.url{color:#93a1bd;font-size:12px;word-break:break-all;margin:4px 0 8px}
.meta{font-size:13px;color:#b9c6de;margin-bottom:4px;word-break:break-word}
p{font-size:14px}
.fix{margin-top:6px;color:#b9c6de}
.empty{color:#93a1bd;text-align:center;padding:20px;border:1px dashed #2a344a;border-radius:8px}
table{width:100%%;border-collapse:collapse;font-size:13px}
td{padding:3px 6px;border-top:1px solid #2a344a;vertical-align:top;word-break:break-word}
td:first-child{color:#93a1bd;width:34%%}
details summary{cursor:pointer;color:#b9c6de}
</style></head><body><div class="wrap">
<h1>Pigeon &mdash; Scan Report</h1>
<div class="sub">Target: %s<br>Started: %s &nbsp; Ended: %s &nbsp; Duration: %ss &nbsp; Version: %s</div>
<div class="box"><b>Pages:</b> %d &nbsp; <b>Forms:</b> %d &nbsp; <b>Forms skipped (external):</b> %d &nbsp; <b>Requests:</b> %d<br>
<b>Modules:</b> %s<br>
<b>Findings:</b> %s</div>
%s
%s
<h2>Scan configuration</h2>
<div class="box"><table>%s</table></div>
<h2>Discovered URLs</h2>
<div class="box"><details><summary>%d URL(s)</summary><ul>%s</ul></details></div>
<h2>Findings</h2>
%s
</div></body></html>""" % (
        esc(summary["target"]),
        esc(summary.get("start_time", "")), esc(summary.get("end_time", "")),
        esc(str(summary.get("duration_seconds", ""))), esc(summary.get("version", "")),
        summary["pages"], summary["forms"], summary.get("rejected_forms", 0),
        summary["requests"], esc(", ".join(summary.get("modules", []))),
        esc(summary_bits), err_html, "",
        cfg_rows or "<tr><td>None</td><td></td></tr>",
        len(urls), url_list, "\n".join(rows),
    )
    return page


def render_text(summary):
    lines = [
        "Pigeon report",
        "Version: " + str(summary.get("version", "")),
        "Target: " + summary["target"],
        "Started: %s  Ended: %s  Duration: %ss" % (
            summary.get("start_time", ""), summary.get("end_time", ""),
            summary.get("duration_seconds", "")),
        "Pages: %d  Forms: %d  Rejected forms: %d  Requests: %d" % (
            summary["pages"], summary["forms"], summary.get("rejected_forms", 0),
            summary["requests"]),
        "Modules: " + ", ".join(summary.get("modules", [])),
        "Findings: %d" % len(summary["findings"]),
        "",
        "Configuration:",
    ]
    for k, v in summary.get("config", {}).items():
        lines.append("  %s: %s" % (k, v))
    lines.append("")
    if not summary["findings"]:
        lines.append("No findings.")
    for i, f in enumerate(sorted_findings(summary), 1):
        lines.append("%d. [%s] %s (%s, confidence %s)" % (
            i, f["severity"], f["title"], f.get("status", "Confirmed"),
            f.get("confidence", "High")))
        lines.append("   URL: " + f["url"])
        if f.get("parameter"):
            lines.append("   Parameter: " + str(f["parameter"]))
        if f.get("evidence"):
            lines.append("   Evidence: " + str(f["evidence"]))
        lines.append("   " + f["detail"])
        lines.append("   Fix: " + f["fix"])
        lines.append("")
    if summary.get("errors"):
        lines.append("Module errors:")
        for e in summary["errors"]:
            lines.append("  " + e)
    return "\n".join(lines)


def render_json(summary):
    return json.dumps(summary, indent=2, ensure_ascii=False)


def render_csv(summary):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "status", "confidence", "module", "title", "url",
                "parameter", "evidence", "detail", "fix"])
    for f in sorted_findings(summary):
        w.writerow([f["severity"], f.get("status", ""), f.get("confidence", ""),
                    f.get("module", ""), f["title"], f["url"],
                    f.get("parameter") or "", f.get("evidence", ""),
                    f["detail"], f["fix"]])
    return buf.getvalue()


def render_md(summary):
    findings = sorted_findings(summary)
    lines = [
        "# Pigeon report", "",
        "- **Version:** " + str(summary.get("version", "")),
        "- **Target:** " + summary["target"],
        "- **Started:** %s  **Ended:** %s  **Duration:** %ss" % (
            summary.get("start_time", ""), summary.get("end_time", ""),
            summary.get("duration_seconds", "")),
        "- **Pages:** %d  **Forms:** %d  **Rejected forms:** %d  **Requests:** %d" % (
            summary["pages"], summary["forms"], summary.get("rejected_forms", 0),
            summary["requests"]),
        "- **Modules:** " + ", ".join(summary.get("modules", [])),
        "- **Findings:** %d" % len(findings), "",
        "## Scan configuration", "",
        "| Option | Value |", "|---|---|",
    ]
    for k, v in summary.get("config", {}).items():
        lines.append("| %s | %s |" % (
            str(k).replace("|", "\\|"), str(v).replace("|", "\\|")))
    lines += ["", "## Discovered URLs", ""]
    for u in summary.get("urls", []):
        lines.append("- " + u)
    if not summary.get("urls"):
        lines.append("- None")
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines += ["| # | Severity | Status | Title | URL |", "|---|---|---|---|---|"]
    for i, f in enumerate(findings, 1):
        lines.append("| %d | %s | %s | %s | %s |" % (
            i, f["severity"], f.get("status", ""),
            f["title"].replace("|", "\\|"), f["url"].replace("|", "\\|")))
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines += ["### %d. %s (%s, %s)" % (
            i, f["title"], f["severity"], f.get("status", "Confirmed")),
            "- URL: " + f["url"],
            "- Module: " + f.get("module", ""),
            "- Confidence: " + str(f.get("confidence", "High"))]
        if f.get("parameter"):
            lines.append("- Parameter: " + str(f["parameter"]))
        if f.get("evidence"):
            lines.append("- Evidence: " + str(f["evidence"]))
        lines += ["- Detail: " + f["detail"], "- Fix: " + f["fix"], ""]
    return "\n".join(lines) + "\n"


def render_xml(summary):
    def esc(v):
        return html.escape(str(v), quote=True)
    parts = ['<?xml version="1.0" encoding="UTF-8"?>', "<report>",
             "  <tool>%s</tool>" % esc(summary.get("tool", TOOL_NAME)),
             "  <version>%s</version>" % esc(summary.get("version", "")),
             "  <target>%s</target>" % esc(summary["target"]),
             "  <start_time>%s</start_time>" % esc(summary.get("start_time", "")),
             "  <end_time>%s</end_time>" % esc(summary.get("end_time", "")),
             "  <duration_seconds>%s</duration_seconds>" % esc(summary.get("duration_seconds", "")),
             "  <pages>%d</pages>" % summary["pages"],
             "  <forms>%d</forms>" % summary["forms"],
             "  <rejected_forms>%d</rejected_forms>" % summary.get("rejected_forms", 0),
             "  <requests>%d</requests>" % summary["requests"],
             "  <config>"]
    for k, v in summary.get("config", {}).items():
        parts.append('    <item key="%s">%s</item>' % (esc(k), esc(v)))
    parts += ["  </config>", "  <urls>"]
    for u in summary.get("urls", []):
        parts.append("    <url>%s</url>" % esc(u))
    parts += ["  </urls>", "  <findings>"]
    for f in sorted_findings(summary):
        parts += ["    <finding severity=\"%s\" status=\"%s\" confidence=\"%s\" module=\"%s\">" % (
                      esc(f["severity"]), esc(f.get("status", "")),
                      esc(f.get("confidence", "")), esc(f.get("module", ""))),
                  "      <title>%s</title>" % esc(f["title"]),
                  "      <url>%s</url>" % esc(f["url"]),
                  "      <parameter>%s</parameter>" % esc(f.get("parameter") or ""),
                  "      <evidence>%s</evidence>" % esc(f.get("evidence", "")),
                  "      <detail>%s</detail>" % esc(f["detail"]),
                  "      <fix>%s</fix>" % esc(f["fix"]),
                  "    </finding>"]
    parts += ["  </findings>", "</report>"]
    return "\n".join(parts) + "\n"


RENDERERS = {
    "html": render_html,
    "json": render_json,
    "txt": render_text,
    "csv": render_csv,
    "md": render_md,
    "xml": render_xml,
}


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


def build_parser():
    parser = argparse.ArgumentParser(
        description="Pigeon - a safe web vulnerability scanner. "
                    "Use it only on websites you own or have written permission to test. "
                    "Pigeon does not exploit anything; it only detects signs."
    )
    parser.add_argument("-u", "--url", help="Target URL, e.g. http://127.0.0.1:8000/")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="Show more detail (each request and page). Use -vv for even more.")
    parser.add_argument("--version", action="version", version="Pigeon " + VERSION)
    parser.add_argument("-m", "--modules", default="all",
                        help="Comma-separated module list, or 'all' (default)")
    parser.add_argument("--list-modules", action="store_true", help="List modules and exit")
    parser.add_argument("--level", type=int, choices=[1, 2, 3], default=2,
                        help="Scan level: 1 = passive only, 2 = passive + safe active "
                             "(default), 3 = same as 2 (Pigeon has no attack modules)")
    parser.add_argument("--passive-only", action="store_true", help="Skip active detection modules")
    parser.add_argument("-f", "--format", choices=["html", "json", "txt", "csv", "md", "xml"],
                        default="html", help="Report format")
    parser.add_argument("-o", "--output", default=None, help="Output file name")
    parser.add_argument("--max-pages", type=int, default=DEFAULT_MAX_PAGES, help="Maximum pages to crawl")
    parser.add_argument("-d", "--depth", type=int, default=0, help="How deep to crawl (0 = no limit)")
    parser.add_argument("--scope", choices=["url", "page", "folder", "subdomain", "domain"],
                        default="folder",
                        help="Scan scope: url/page (only that URL), folder (default), "
                             "subdomain, domain")
    parser.add_argument("-s", "--start", action="append", default=[],
                        help="Extra URL to start the scan from (must be in scope)")
    parser.add_argument("-x", "--exclude", action="append", default=[],
                        help="Exclude URLs that contain this text")
    parser.add_argument("--max-links-per-page", type=int, default=0,
                        help="Follow at most this many links per page (0 = all)")
    parser.add_argument("--max-params", type=int, default=100,
                        help="Test at most this many parameters per URL or form (default 100)")
    parser.add_argument("--max-files-per-dir", type=int, default=10,
                        help="Check at most this many backup file names per folder (default 10)")
    parser.add_argument("--max-time", type=float, default=0,
                        help="Stop the whole scan after this many seconds (0 = no limit)")
    parser.add_argument("--max-attack-time", type=float, default=0,
                        help="Stop active checks after this many seconds (0 = no limit)")
    parser.add_argument("-t", "--timeout", type=float, default=10, help="Request timeout in seconds")
    parser.add_argument("--delay", type=float, default=REQUEST_DELAY,
                        help="Pause between requests in seconds (default 0.2)")
    parser.add_argument("-H", "--header", action="append", default=[],
                        help='Custom header for every request, e.g. -H "X-Test: 1"')
    parser.add_argument("-A", "--user-agent", default=None, help="Custom User-Agent")
    parser.add_argument("-C", "--cookie", default=None,
                        help='Cookie string for every request, e.g. "session=abc; theme=dark"')
    parser.add_argument("--cookie-file", default=None,
                        help="JSON cookie file: object of name/value pairs or a list of cookie objects")
    parser.add_argument("--auth-type", choices=["basic", "digest"], default="basic",
                        help="HTTP auth type with --auth-user/--auth-password (default basic)")
    parser.add_argument("--auth-user", default=None, help="HTTP auth username")
    parser.add_argument("--auth-password", default=None, help="HTTP auth password")
    parser.add_argument("--insecure", "--no-ssl-verify", dest="insecure", action="store_true",
                        help="Do not verify TLS certificates (for local test servers)")
    parser.add_argument("--proxy", default=None,
                        help="HTTP/HTTPS proxy URL, e.g. http://127.0.0.1:8080 (SOCKS needs PySocks)")
    parser.add_argument("--concurrency", type=int, default=1,
                        help="Number of check workers (default 1). Crawling stays sequential.")
    parser.add_argument("-p", "--param", dest="params", action="append", default=[],
                        help="Only active-test parameters with this name (can repeat)")
    parser.add_argument("--skip", action="append", default=[],
                        help="Parameter name to skip in active checks")
    parser.add_argument("-r", "--remove", action="append", default=[],
                        help="Remove this parameter from crawled URLs")
    parser.add_argument("--swagger", action="store_true",
                        help="Read Swagger/OpenAPI docs and add their API paths as start URLs")
    parser.add_argument("--session", default=None, metavar="FILE",
                        help="Save scan state to FILE (for resume)")
    parser.add_argument("--resume", default=None, metavar="FILE",
                        help="Resume a saved scan from FILE")
    parser.add_argument("--clean-session", action="store_true",
                        help="Delete the session file when the scan ends")
    parser.add_argument("--log", default=None, help="Also save the scan output to a log file")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm that you have permission to test this target")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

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

    url = strip_fragment(args.url.strip())
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("Error: URL must start with http:// or https://")
        return 2

    if args.level == 1 and args.level != 2 and not args.passive_only:
        args.passive_only = True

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

    if args.proxy and args.proxy.lower().startswith("socks"):
        print("Error: SOCKS proxy needs the PySocks package (not installed). "
              "HTTP/HTTPS proxies work without extra packages.")
        return 2

    if args.resume and not os.path.isfile(args.resume):
        print("Error: session file not found: " + args.resume)
        return 2

    custom_headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            custom_headers[k.strip()] = v.strip()
    if args.user_agent:
        custom_headers["User-Agent"] = args.user_agent

    digest_auth = None
    auth_mode = "none"
    if args.auth_user is not None:
        auth_mode = args.auth_type
        if args.auth_type == "basic":
            pair = args.auth_user + ":" + (args.auth_password or "")
            token = base64.b64encode(pair.encode("utf-8")).decode("ascii")
            custom_headers["Authorization"] = "Basic " + token
        else:
            digest_auth = (args.auth_user, args.auth_password or "")

    cookie = args.cookie or ""
    if args.cookie_file:
        try:
            from_file = load_cookie_file(args.cookie_file)
        except Exception as e:
            print("Error: could not read cookie file: %s" % e)
            return 2
        cookie = (cookie + "; " if cookie else "") + from_file

    session_path = args.session or args.resume
    config = {
        "url": url,
        "scope": args.scope,
        "level": args.level,
        "passive_only": bool(args.passive_only),
        "modules": [m for m in MODULE_NAMES if m in modules and not (
            args.passive_only and m in ACTIVE_MODULES)],
        "max_pages": args.max_pages,
        "depth": args.depth,
        "max_links_per_page": args.max_links_per_page,
        "max_params": args.max_params,
        "max_files_per_dir": args.max_files_per_dir,
        "max_time": args.max_time,
        "max_attack_time": args.max_attack_time,
        "timeout": args.timeout,
        "delay": args.delay,
        "concurrency": args.concurrency,
        "auth_type": auth_mode,
        "cookie_sent": bool(cookie),
        "proxy": bool(args.proxy),
        "ssl_verify": not args.insecure,
        "swagger": bool(args.swagger),
        "start_urls": list(args.start),
        "excludes": list(args.exclude),
        "include_params": list(args.params),
        "skip_params": list(args.skip),
        "remove_params": list(args.remove),
    }

    if args.log:
        sys.stdout = Tee(args.log)

    scanner = Scanner(url, use_active=not args.passive_only, modules=modules,
                      max_pages=args.max_pages, delay=args.delay, verbose=args.verbose,
                      scope=args.scope, excludes=args.exclude, extra_starts=args.start,
                      depth=args.depth, timeout=args.timeout, headers=custom_headers,
                      cookie=cookie or None, skip_params=args.skip,
                      remove_params=args.remove, max_links_per_page=args.max_links_per_page,
                      max_params=args.max_params, max_files_per_dir=args.max_files_per_dir,
                      include_params=args.params, insecure=args.insecure, proxy=args.proxy,
                      digest_auth=digest_auth, concurrency=args.concurrency,
                      max_time=args.max_time, max_attack_time=args.max_attack_time,
                      use_swagger=args.swagger, session_path=session_path, config=config)

    if args.resume:
        try:
            scanner.load_state(args.resume)
        except Exception as e:
            print("Error: could not resume session: %s" % e)
            return 2
        print("[*] Resumed session: " + args.resume)

    summary = scanner.run()

    ext = {"html": ".html", "json": ".json", "txt": ".txt",
           "csv": ".csv", "md": ".md", "xml": ".xml"}[args.format]
    out = args.output or ("pigeon-report" + ext)
    content = RENDERERS[args.format](summary)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(content)
    print("[+] Report written to: " + out)
    if args.format != "json":
        for f in sorted_findings(summary):
            print("  [%s] %s - %s" % (f["severity"], f["title"], f["url"]))

    if args.clean_session and session_path and os.path.isfile(session_path):
        try:
            os.remove(session_path)
            print("[+] Session file removed: " + session_path)
        except OSError as e:
            print("[!] Could not remove session file: %s" % e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
