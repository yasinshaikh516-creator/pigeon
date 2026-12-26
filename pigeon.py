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
import hashlib
import html
import http.client
import io
import ipaddress
import json
import math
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
import warnings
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
MAX_REDIRECTS = 5
MAX_SITEMAP_URLS = 100

# Session file format (see load_state / save_state for validation limits)
SESSION_MAGIC = "pigeon-session"
SESSION_FORMAT_VERSION = 1
MAX_SESSION_BYTES = 20 * 1024 * 1024
MAX_SESSION_URLS = 10000
MAX_SESSION_PAGES = 1000
MAX_SESSION_FORMS = 1000
MAX_SESSION_FINDINGS = 5000
MAX_SESSION_CHECKS = 50000
MAX_SESSION_BODY = 1_000_000

SENSITIVE_PARAM_HINTS = (
    "pass", "pwd", "token", "secret", "api_key", "apikey", "api-key",
    "auth", "session", "sid", "cookie", "csrf", "jwt", "otp",
    "signature", "credential",
)
_SENSITIVE_HEADER_EXACT = {
    "authorization", "cookie", "proxy-authorization", "x-api-key", "api-key",
    "x-auth-token", "x-session-token", "x-access-token",
}
_SENSITIVE_HEADER_PARTS = (
    "authorization", "cookie", "token", "secret", "session", "api-key", "apikey",
)

# Common multi-label public suffixes used by registered_domain(). This is a
# small built-in list (no extra package). Unknown ccTLD suffixes stay
# conservative and never widen the scan scope.
_MULTI_SUFFIX = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "co.in", "net.in", "org.in", "ac.in", "gov.in",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "com.tr", "com.sg", "com.hk", "com.tw", "com.ar",
    "com.co", "com.pe", "com.ng", "com.eg", "com.sa", "com.pk",
    "com.bd", "com.my", "com.ph", "com.vn", "com.ua", "com.pl",
    "co.nz", "co.za", "co.kr", "co.id", "co.il", "co.th", "co.ke",
}
_SECOND_LEVEL_PUBLIC = {
    "co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go",
    "mil", "sch", "gob", "gouv",
}
REDIRECT_CODES = (301, 302, 303, 307, 308)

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


# Thread-local validated IP for the next connection (DNS pinning).
_pin_state = threading.local()


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to the IP address that passed the safety gate."""

    def connect(self):
        ip = getattr(_pin_state, "ip", None)
        if not ip or self._tunnel_host:
            return super().connect()
        self.sock = socket.create_connection((ip, self.port), self.timeout,
                                             self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to the validated IP, with TLS SNI for the host."""

    def connect(self):
        ip = getattr(_pin_state, "ip", None)
        if not ip or self._tunnel_host:
            return super().connect()
        self.sock = socket.create_connection((ip, self.port), self.timeout,
                                             self.source_address)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


def build_opener(proxy=None, ssl_ctx=None, digest_auth=None, follow_redirects=True,
                 digest_uri=None):
    handlers = [_PinnedHTTPHandler(),
                _PinnedHTTPSHandler(context=ssl_ctx if ssl_ctx is not None
                                    else ssl.create_default_context())]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if digest_auth:
        user, password = digest_auth
        pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pm.add_password(None, digest_uri, user, password)
        handlers.append(urllib.request.HTTPDigestAuthHandler(pm))
        handlers.append(urllib.request.HTTPBasicAuthHandler(pm))
    if not follow_redirects:
        handlers.append(NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def http_request(url, method="GET", data=None, timeout=10, headers=None, opener=None):
    """Send one request (no automatic redirects). Internal low-level helper.
    All Scanner traffic goes through Scanner.request(), which runs the
    centralized safety checks and pinning before calling this function.
    Return (status, headers, set_cookie_list, body, final_url)."""
    req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        req_headers.update(headers)
    encoded = None
    if data is not None:
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=encoded, headers=req_headers, method=method)
    if opener is None:
        opener = build_opener(follow_redirects=False)
    try:
        resp = opener.open(req, timeout=timeout)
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
# Validation, scope and redaction helpers
# ---------------------------------------------------------------------------

def _has_control_chars(text):
    return any(ord(c) < 0x20 or ord(c) == 0x7f for c in text)


def normalize_hostname(host):
    """Lowercase hostname, with IDNA (punycode) normalization for names."""
    if not host:
        return ""
    h = host.strip().rstrip(".").lower()
    if not h:
        return ""
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    try:
        return h.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("invalid hostname: %r" % (host,))


def split_url_or_none(url):
    """Parse and validate a URL. Return a dict or None. Rejects userinfo,
    control characters, bad schemes, bad ports and invalid hostnames."""
    if not isinstance(url, str) or not url:
        return None
    if _has_control_chars(url) or any(c.isspace() for c in url):
        return None
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    scheme = (p.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    if p.username is not None or p.password is not None:
        return None
    try:
        port = p.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    try:
        host = normalize_hostname(p.hostname or "")
    except ValueError:
        return None
    if not host:
        return None
    default_port = 443 if scheme == "https" else 80
    return {
        "scheme": scheme,
        "host": host,
        "port": port or default_port,
        "explicit_port": port,
        "path": p.path or "/",
        "query": p.query,
    }


def validate_target_url(raw):
    """CLI/Scanner target URL validation. Return a normalized URL string."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("URL is empty")
    url = raw.strip()
    if _has_control_chars(url) or any(c.isspace() for c in url):
        raise ValueError("URL must not contain spaces or control characters")
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        raise ValueError("URL could not be parsed")
    scheme = (p.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    if p.username is not None or p.password is not None:
        raise ValueError("URL must not contain user:password@ (userinfo)")
    try:
        port = p.port
    except ValueError:
        raise ValueError("URL has an invalid port")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("URL port must be between 1 and 65535")
    if not p.hostname:
        raise ValueError("URL has no hostname")
    host = normalize_hostname(p.hostname)
    if ":" in host:
        hostpart = "[" + host + "]"
    else:
        hostpart = host
    netloc = hostpart + ((":" + str(port)) if port is not None else "")
    path = p.path or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, p.query, ""))


def normalize_path(path):
    """Canonical path for scope checks. Decodes percent-encoding (a few
    rounds), turns backslashes into slashes, collapses repeated slashes and
    removes dot segments. Used only for scope decisions."""
    if not path:
        return "/"
    p = path.replace("\\", "/")
    for _ in range(3):
        dec = urllib.parse.unquote(p)
        if dec == p:
            break
        p = dec
    if _has_control_chars(p):
        return "\x00invalid"
    p = re.sub(r"/{2,}", "/", p)
    trailing = p.endswith("/") or p.endswith("/.") or p.endswith("/..")
    out = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    norm = "/" + "/".join(out)
    if trailing and norm != "/":
        norm += "/"
    return norm


def is_ip_host(host):
    try:
        ipaddress.ip_address((host or "").split("%")[0])
        return True
    except ValueError:
        return False


def domain_scope_suffix(host):
    """Suffix that domain scope may widen to. Uses a built-in public suffix
    list (no extra package). Unknown two-letter ccTLD patterns stay
    conservative: only the base host itself and its own subdomains match.
    Returns None for IP address hosts (no subdomain widening)."""
    host = normalize_hostname(host)
    if is_ip_host(host):
        return None
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last2 = ".".join(labels[-2:])
    tld = labels[-1]
    if last2 in _MULTI_SUFFIX:
        return ".".join(labels[-3:])
    if len(tld) == 2 and labels[-2] in _SECOND_LEVEL_PUBLIC:
        return ".".join(labels[-3:])
    if len(tld) == 2:
        # Unknown two-letter TLD: do not widen beyond the base host.
        return host
    return ".".join(labels[-2:])


def registered_domain(host):
    """Backward-friendly alias: registrable-domain estimate for scope use."""
    suffix = domain_scope_suffix(host)
    return suffix if suffix is not None else normalize_hostname(host)


def ip_kind(ip):
    """Classify an IP address string. Returns one of: public, loopback,
    private, linklocal, reserved, invalid."""
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return "invalid"
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "linklocal"
    if addr.is_private:
        return "private"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return "reserved"
    if addr.is_global:
        return "public"
    return "reserved"


def is_public_ip(ip):
    """True only for globally routable unicast addresses."""
    return ip_kind(ip) == "public"


def is_local_host(host):
    """True for 'localhost', '*.localhost' and literal loopback IPs only.
    A normal domain name that happens to resolve to loopback is NOT local
    here (DNS could point it anywhere)."""
    if not host:
        return False
    h = host.lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def _is_sensitive_name(name):
    n = (name or "").lower()
    return any(h in n for h in SENSITIVE_PARAM_HINTS)


def redact_url(url):
    """Mask sensitive query values (and userinfo) for logs and reports."""
    if not isinstance(url, str):
        return url
    try:
        p = urllib.parse.urlsplit(url)
    except ValueError:
        return "***"
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    sensitive = any(_is_sensitive_name(k) for k, _ in pairs)
    has_userinfo = p.username is not None or p.password is not None
    if not sensitive and not has_userinfo:
        return url
    netloc = p.netloc
    if has_userinfo:
        host = p.hostname or ""
        if ":" in host:
            host = "[" + host + "]"
        try:
            port = p.port
        except ValueError:
            port = None
        netloc = host + ((":" + str(port)) if port else "")
    query = p.query
    if sensitive:
        new_pairs = [(k, "***" if _is_sensitive_name(k) else v) for k, v in pairs]
        query = urllib.parse.urlencode(new_pairs, safe="*")
    return urllib.parse.urlunsplit((p.scheme, netloc, p.path, query, ""))


def redact_text(text):
    """Mask URLs with sensitive parameters and credential-like fields."""
    s = str(text)

    def repl(m):
        u = m.group(0)
        trail = ""
        while u and u[-1] in ".,;:)]}'\"":
            trail = u[-1] + trail
            u = u[:-1]
        return redact_url(u) + trail

    s = re.sub(r"https?://[^\s\"'<>]+", repl, s)
    s = re.sub(
        r"(?i)\b(authorization|cookie|proxy-authorization|password|passwd|token|secret)"
        r"(\s*[:=]\s*)([^\s,;]+)",
        r"\1\2***", s)
    # Also mask values of compound key names such as SECRET_KEY=...,
    # API_KEY: ..., X-Api-Key: ..., SESSIONID=... .
    s = re.sub(
        r"(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret|token|"
        r"api[_-]?key|apikey|private[_-]?key|authorization|cookie|session)"
        r"[A-Za-z0-9_.-]*)(\s*[:=]\s*)([^\s,;]+)",
        r"\1\2***", s)
    return s


def is_sensitive_header(name):
    n = (name or "").strip().lower()
    if n in _SENSITIVE_HEADER_EXACT:
        return True
    return any(h in n for h in _SENSITIVE_HEADER_PARTS)


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def validate_header(name, value):
    if not isinstance(name, str) or not _HEADER_NAME_RE.match(name.strip()):
        raise ValueError("invalid header name: %r" % (name,))
    if not isinstance(value, str):
        raise ValueError("header value must be text")
    if "\r" in value or "\n" in value or "\x00" in value or \
            _has_control_chars(value.replace("\t", "")):
        raise ValueError("invalid header value for %s" % name.strip())
    return name.strip(), value.strip()


def validate_cookie_string(cookie):
    if cookie is None:
        return None
    if not isinstance(cookie, str):
        raise ValueError("cookie must be text")
    if _has_control_chars(cookie):
        raise ValueError("cookie contains control characters")
    for part in cookie.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError("cookie must be in name=value form")
        cname = part.split("=", 1)[0].strip()
        if not cname:
            raise ValueError("cookie has an empty name")
    return cookie


def validate_proxy(proxy):
    if not proxy:
        return None
    if not isinstance(proxy, str) or _has_control_chars(proxy) or \
            any(c.isspace() for c in proxy):
        raise ValueError("invalid proxy URL")
    p = urllib.parse.urlsplit(proxy)
    if p.scheme.lower() not in ("http", "https"):
        raise ValueError("proxy must start with http:// or https://")
    if p.username is not None or p.password is not None:
        raise ValueError("proxy URL must not contain userinfo")
    if not p.hostname:
        raise ValueError("proxy URL has no host")
    try:
        port = p.port
    except ValueError:
        raise ValueError("proxy URL has an invalid port")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("proxy port must be between 1 and 65535")
    normalize_hostname(p.hostname)
    return proxy


def session_checksum(payload):
    """SHA-256 over the session payload (without the checksum field).
    This detects accidental edits or corruption. It is NOT a secret-key
    signature, so it does not stop a deliberate attacker from recomputing
    it; load_state() validates every field again regardless."""
    data = {k: v for k, v in payload.items() if k != "checksum"}
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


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


def reflection_snippet(body, needle, radius=40):
    """Short context around a reflected marker, for finding evidence."""
    idx = body.find(needle)
    if idx < 0:
        return ""
    start = max(0, idx - radius)
    end = min(len(body), idx + len(needle) + radius)
    snippet = " ".join(body[start:end].split())
    return snippet[:200]


def normalize_body_text(text):
    """Lowercase and collapse whitespace for response comparison."""
    return re.sub(r"\s+", " ", (text or "").lower())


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
    {"name": ..., "value": ...} objects. Returns a Cookie header string.
    Input is validated: no control characters or newlines."""
    if os.path.getsize(path) > 1024 * 1024:
        raise ValueError("cookie file is too large (max 1 MB)")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    def one(name, value):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("cookie name must be non-empty text")
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ValueError("cookie value must be text or a number")
        item = "%s=%s" % (name.strip(), value)
        validate_cookie_string(item)
        return item

    parts = []
    if isinstance(data, dict):
        for k, v in data.items():
            parts.append(one(k, v))
    elif isinstance(data, list):
        for c in data:
            if not isinstance(c, dict) or c.get("name") is None:
                raise ValueError("cookie list items must be objects with a name")
            parts.append(one(c["name"], c.get("value", "")))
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
                 allow_private=False, sitemap=False, config=None):
        self.base_url = validate_target_url(base_url)
        parsed = urllib.parse.urlsplit(self.base_url)
        self.base_scheme = parsed.scheme.lower()
        self.base_hostname = normalize_hostname(parsed.hostname or "")
        self.base_port = parsed.port or (443 if self.base_scheme == "https" else 80)
        self.base_netloc = parsed.netloc
        self.base_host = parsed.netloc.lower()
        self.base_is_local = is_local_host(self.base_hostname)
        if scope not in ("url", "page", "folder", "subdomain", "domain"):
            raise ValueError("unsupported scope: %r" % (scope,))
        self.scope = scope

        def _is_int(v):
            return isinstance(v, int) and not isinstance(v, bool)

        if not _is_int(max_pages) or max_pages < 1:
            raise ValueError("max_pages must be 1 or more")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or \
                not math.isfinite(timeout) or timeout <= 0 or timeout > 3600:
            raise ValueError("timeout must be greater than 0 and at most 3600 seconds")
        if isinstance(delay, bool) or not isinstance(delay, (int, float)) or \
                not math.isfinite(delay) or delay < 0 or delay > 3600:
            raise ValueError("delay must be between 0 and 3600 seconds")
        if isinstance(max_time, bool) or not isinstance(max_time, (int, float)) or \
                not math.isfinite(max_time) or max_time < 0:
            raise ValueError("max_time must be 0 or more seconds")
        if isinstance(max_attack_time, bool) or not isinstance(max_attack_time, (int, float)) or \
                not math.isfinite(max_attack_time) or max_attack_time < 0:
            raise ValueError("max_attack_time must be 0 or more seconds")
        if not _is_int(depth) or depth < 0:
            raise ValueError("depth must be 0 or more")
        if not _is_int(max_links_per_page) or max_links_per_page < 0:
            raise ValueError("max_links_per_page must be 0 or more")
        if not _is_int(max_params) or max_params < 1:
            raise ValueError("max_params must be 1 or more")
        if not _is_int(max_files_per_dir) or max_files_per_dir < 1:
            raise ValueError("max_files_per_dir must be 1 or more")
        if not _is_int(concurrency) or concurrency < 1 or concurrency > 32:
            raise ValueError("concurrency must be between 1 and 32")

        raw_path = parsed.path or "/"
        if raw_path == "/":
            self.base_prefix = "/"
        elif raw_path.endswith("/"):
            self.base_prefix = raw_path
        else:
            last = raw_path.rsplit("/", 1)[-1]
            if "." in last:
                self.base_prefix = raw_path.rsplit("/", 1)[0] + "/"
            else:
                # /app without a trailing slash is treated as a folder, not as
                # a file in the site root (that would widen the scope).
                self.base_prefix = raw_path + "/"
        self.base_path_norm = normalize_path(raw_path)
        self.base_query = parsed.query

        validated_headers = {}
        for k, v in dict(headers or {}).items():
            nk, nv = validate_header(k, v)
            validated_headers[nk] = nv
        self.headers = validated_headers
        self.cookie = validate_cookie_string(cookie) if cookie else None
        self.proxy = validate_proxy(proxy)
        self.proxy_used = bool(self.proxy)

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
        self.excludes = list(excludes or [])
        self.extra_starts = list(extra_starts or [])
        self.depth = depth
        self.timeout = timeout
        self.skip_params = set(skip_params or [])
        self.include_params = set(include_params or [])
        self.remove_params = set(remove_params or [])
        self.max_links_per_page = max_links_per_page
        self.max_params = max_params
        self.max_files_per_dir = max_files_per_dir
        self.max_time = max_time
        self.max_attack_time = max_attack_time
        self.concurrency = concurrency
        self.use_swagger = bool(use_swagger)
        self.use_sitemap = bool(sitemap)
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
        self.blocked_requests = []
        self.stop_reason = None
        self.tls_status = None
        self.allow_private = bool(allow_private)
        self.allow_https_downgrade = False

        self.modules = set(modules or MODULE_NAMES)
        if not use_active:
            self.modules -= ACTIVE_MODULES

        self.ssl_ctx = make_ssl_context(insecure)
        self.digest_auth = digest_auth
        self.opener = build_opener(proxy=self.proxy, ssl_ctx=self.ssl_ctx,
                                   digest_auth=digest_auth, follow_redirects=False,
                                   digest_uri=self.base_url)
        self.opener_cross = build_opener(proxy=self.proxy, ssl_ctx=self.ssl_ctx,
                                         digest_auth=None, follow_redirects=False)
        self.no_redirect_opener = self.opener

    def on(self, module):
        return module in self.modules

    # -------------------------------------------------------------- findings
    def add_finding(self, module, title, severity, url, detail, fix, key=None,
                    status="Confirmed", confidence="High", parameter=None,
                    evidence=None):
        url = redact_url(url)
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
                "evidence": redact_text(evidence or ""),
                "detail": redact_text(detail),
                "fix": redact_text(fix),
            })

    # ------------------------------------------------- time and stop reason
    def _mark_time_stop(self, reason):
        if not self.stop_reason:
            self.stop_reason = reason

    def out_of_time(self):
        if self.deadline and time.monotonic() > self.deadline:
            self._mark_time_stop("max_time")
            return True
        return False

    def out_of_attack_time(self):
        if self.out_of_time():
            return True
        if self.attack_deadline and time.monotonic() > self.attack_deadline:
            self._mark_time_stop("max_attack_time")
            return True
        return False

    def _remaining_timeout(self):
        """Timeout for one network operation, limited by the remaining
        max_time deadline. Returns None when the deadline is reached."""
        if not self.deadline:
            return self.timeout
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            self._mark_time_stop("max_time")
            return None
        return max(0.05, min(self.timeout, remaining))

    # ---------------------------------------------- centralized request gate
    def _record_blocked(self, url, reason):
        entry = {"url": redact_url(url), "reason": reason}
        with self.lock:
            self.blocked_requests.append(entry)
        if self.verbose:
            print("  [blocked] %s (%s)" % (entry["url"], reason))

    def _resolve_ips(self, host, port):
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        ips = []
        for info in infos:
            ip = str(info[4][0])
            if "%" in ip:
                ip = ip.split("%")[0]
            if ip not in ips:
                ips.append(ip)
        return ips

    def authorize_request(self, url):
        """The single network authorization gate. Returns
        (blocked_reason_or_None, pinned_ip_or_None). Checks: URL format,
        scan scope, DNS resolution and IP address class for EVERY resolved
        address. Policy:
        - Public addresses: always allowed.
        - Loopback: allowed only for local test targets whose configured
          host is 'localhost' or a literal loopback IP. A normal domain name
          that resolves to loopback is blocked.
        - Private (RFC1918 / ULA): blocked by default for every host,
          including the base host. Requires explicit opt-in
          (--allow-private) and only for the configured base host.
        - Link-local, reserved, multicast and unspecified: always blocked.
        - Any host other than the base host must resolve to public addresses
          only.
        The chosen validated IP is pinned for the actual connection (DNS
        rebinding protection)."""
        parts = split_url_or_none(url)
        if parts is None:
            return "invalid URL (scheme, host, port or userinfo)", None
        if not self.in_scope(url):
            return "URL is outside the configured scan scope", None
        host = parts["host"]
        port = parts["port"]
        try:
            ips = self._resolve_ips(host, port)
        except (OSError, UnicodeError):
            return "DNS resolution failed for %s" % host, None
        if not ips:
            return "DNS resolution returned no address for %s" % host, None
        is_base = (host == self.base_hostname)
        chosen = None
        for ip in ips:
            kind = ip_kind(ip)
            allowed = False
            if kind == "public":
                allowed = True
            elif is_base and kind == "loopback" and self.base_is_local:
                # Local test target: literal loopback IP or localhost.
                allowed = True
            elif is_base and kind in ("private", "loopback") and self.allow_private:
                # Explicit opt-in (--allow-private) for the base host only.
                allowed = True
            if not allowed:
                if kind == "private":
                    return ("blocked non-public address %s (private) for host %s "
                            "(use --allow-private only for networks you own)" % (ip, host)), None
                if kind == "loopback":
                    return ("blocked non-public address %s (loopback) for host %s "
                            "(loopback is allowed only for localhost or loopback targets)"
                            % (ip, host)), None
                return ("blocked non-public address %s (%s) for host %s"
                        % (ip, kind, host)), None
            if chosen is None:
                chosen = ip
        return None, chosen

    def _same_origin(self, url):
        parts = split_url_or_none(url)
        if parts is None:
            return False
        return (parts["scheme"], parts["host"], parts["port"]) == (
            self.base_scheme, self.base_hostname, self.base_port)

    @staticmethod
    def _header_value(headers, wanted):
        if not headers:
            return ""
        try:
            val = headers.get(wanted)
            if val:
                return str(val)
        except Exception:
            pass
        try:
            for k, v in dict(headers).items():
                if str(k).lower() == wanted.lower():
                    return str(v)
        except Exception:
            pass
        return ""

    def request(self, url, method="GET", data=None, headers=None,
                follow_redirects=True):
        """All Scanner HTTP traffic goes through here. It enforces the
        central authorization gate on every hop, handles redirects manually
        with loop/chain/downgrade checks, strips credentials on cross-origin
        hops, pins validated IPs and applies time limits."""
        current = strip_fragment(url)
        seen_urls = {current}
        redirects = 0
        first_origin = None
        while True:
            if self.out_of_time():
                return None, {}, [], "", current
            reason, pin = self.authorize_request(current)
            if reason:
                self._record_blocked(current, reason)
                return None, {}, [], "", current
            if first_origin is None:
                p = split_url_or_none(current)
                first_origin = (p["scheme"], p["host"], p["port"])
            cross_origin = not self._same_origin(current)

            merged = dict(self.headers)
            if self.cookie:
                merged["Cookie"] = self.cookie
            if headers:
                merged.update(headers)
            if cross_origin:
                merged = {k: v for k, v in merged.items()
                          if not is_sensitive_header(k)}

            remaining = None
            if self.deadline:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    self._mark_time_stop("max_time")
                    return None, {}, [], "", current
            timeout = self.timeout
            if remaining is not None:
                timeout = max(0.05, min(timeout, remaining))
            if self.delay:
                sleep_for = self.delay
                if remaining is not None:
                    sleep_for = min(sleep_for, max(0.0, remaining))
                if sleep_for > 0:
                    time.sleep(sleep_for)
                if self.out_of_time():
                    return None, {}, [], "", current

            with self.lock:
                self.requests_sent += 1
            if self.verbose:
                print("    -> %s %s" % (method, redact_url(current)))
            opener = self.opener if not cross_origin else self.opener_cross
            target_url = current
            if "\r" in target_url or "\n" in target_url:
                self._record_blocked(current, "URL contains control characters")
                return None, {}, [], "", current
            _pin_state.ip = None if self.proxy_used else pin
            try:
                status, hdrs, scookies, body, _ = http_request(
                    current, method=method, data=data, headers=merged,
                    timeout=timeout, opener=opener)
            finally:
                _pin_state.ip = None

            if status in REDIRECT_CODES:
                loc = self._header_value(hdrs, "Location").strip()
                if not loc:
                    return status, hdrs, scookies, body, current
                if not follow_redirects:
                    return status, hdrs, scookies, body, current
                newurl = strip_fragment(urllib.parse.urljoin(current, loc))
                redirects += 1
                if redirects > MAX_REDIRECTS:
                    self._record_blocked(newurl, "too many redirects (limit %d)" % MAX_REDIRECTS)
                    return None, {}, [], "", current
                old_parts = split_url_or_none(current)
                new_parts = split_url_or_none(newurl)
                if new_parts is None:
                    self._record_blocked(newurl, "invalid redirect target")
                    return None, {}, [], "", current
                if old_parts and old_parts["scheme"] == "https" and \
                        new_parts["scheme"] == "http" and not self.allow_https_downgrade:
                    self._record_blocked(newurl, "redirect blocked: HTTPS to HTTP downgrade")
                    return None, {}, [], "", current
                if newurl in seen_urls:
                    self._record_blocked(newurl, "redirect loop detected")
                    return None, {}, [], "", current
                seen_urls.add(newurl)
                if status in (301, 302, 303) and method not in ("GET", "HEAD"):
                    method = "GET"
                    data = None
                current = newurl
                continue
            return status, hdrs, scookies, body, current

    # ---------------------------------------------------------------- scope
    def in_scope(self, url, depth=0):
        if self.depth and depth > self.depth:
            return False
        for ex in self.excludes:
            if ex and ex in url:
                return False
        parts = split_url_or_none(url)
        if parts is None:
            return False
        scheme = parts["scheme"]
        host = parts["host"]
        port = parts["port"]
        path = normalize_path(parts["path"])
        if path.startswith("/\x00"):
            return False
        if self.scope in ("url", "page"):
            return (scheme == self.base_scheme and host == self.base_hostname and
                    port == self.base_port and path == self.base_path_norm and
                    parts["query"] == self.base_query)
        if self.scope in ("subdomain", "domain"):
            # Scope widening never changes the scheme or the port.
            if scheme != self.base_scheme or port != self.base_port:
                return False
            if is_ip_host(self.base_hostname):
                # IP-address base: only that exact host is in scope.
                return host == self.base_hostname
            if self.scope == "subdomain":
                return host == self.base_hostname or host.endswith("." + self.base_hostname)
            if host == self.base_hostname:
                return True
            suffix = domain_scope_suffix(self.base_hostname)
            if not suffix:
                return False
            return host == suffix or host.endswith("." + suffix)
        # folder scope (default): same scheme, host and port, and the
        # normalized path must stay inside the configured folder prefix.
        if scheme != self.base_scheme or host != self.base_hostname or port != self.base_port:
            return False
        prefix = self.base_prefix
        if prefix == "/":
            return True
        return path.startswith(prefix) or path == prefix.rstrip("/")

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
    def _sitemap_urls(self):
        """Discover URLs from one scoped sitemap.xml (base folder only).
        Every URL must pass the scope check and the count is limited."""
        if self.scope in ("url", "page") or self.out_of_time():
            return []
        url = urllib.parse.urljoin(self.base_folder_url(), "sitemap.xml")
        if not self.in_scope(url):
            return []
        status, _, _, body, _ = self.request(url)
        if status != 200 or not body:
            return []
        found = []
        for m in re.finditer(r"<loc>\s*([^<\s]{1,2048})\s*</loc>", body, re.I):
            if len(found) >= MAX_SITEMAP_URLS:
                break
            raw = html.unescape(m.group(1)).strip()
            u = normalize_url(url, raw)
            if not u:
                continue
            u = self.clean_link(u)
            if self.in_scope(u, 0) and u not in found:
                found.append(u)
        return found

    def _seed_queue(self):
        for start in [self.base_url] + self.extra_starts:
            if self.in_scope(start, 0) and (start, 0) not in self.queue:
                self.queue.append((start, 0))
        for start in self._sitemap_urls() if self.use_sitemap else []:
            if (start, 0) not in self.queue:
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
                    print("  [fail] %s" % redact_url(url))
                continue
            if self.verbose:
                print("  [page] %s  status=%s  size=%d" % (redact_url(url), status, len(body)))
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
                        print("  [skip form] action outside scope: %s" % redact_url(action_url))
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
            if self.out_of_time():
                return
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
            if self.out_of_time():
                return
            for cookie in page["cookies"]:
                lc = cookie.lower()
                name = cookie.split("=")[0].strip()
                if "secure" not in lc and page["url"].lower().startswith("https://"):
                    self.add_finding(
                        "cookies", "Cookie without Secure flag", "Medium", page["url"],
                        "Cookie '" + name + "' is set without the Secure attribute.",
                        "Add the Secure flag to the cookie.",
                        key="cookie-secure-" + name,
                        evidence="Set-Cookie: " + name + "=*** (value redacted)",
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
            if self.out_of_time():
                return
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
            if self.out_of_time():
                return
            if page["url"].lower().startswith("http://"):
                self.add_finding(
                    "cleartext", "Page uses plain HTTP", "Medium", page["url"],
                    "The page is served over HTTP without encryption.",
                    "Use HTTPS for all pages.",
                )
        for form in self.forms:
            if self.out_of_time():
                return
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
            if self.out_of_time():
                return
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
        """Heuristic only. A token-like field name is treated as a sign that a
        token may exist. Pigeon does NOT verify token randomness, rotation or
        server-side enforcement. Missing token fields are reported as
        Suspected with low confidence, never as Confirmed."""
        token_hint = ("token", "csrf", "nonce", "authenticity", "_token", "requestverification")
        for form in self.forms:
            if self.out_of_time():
                return
            if form["method"] != "POST":
                continue
            names = [i["name"].lower() for i in form["inputs"]]
            if not any(any(h in n for h in token_hint) for n in names):
                self.add_finding(
                    "csrf", "POST form may lack CSRF token", "Medium", form["action_url"],
                    "Heuristic result: no token-like field name was found. "
                    "Form fields: " + ", ".join(names) + ". This does not prove the form is "
                    "vulnerable. CSRF protection can also use SameSite cookies, Origin/Referer "
                    "checks or custom headers, and a token field may exist without being checked "
                    "by the server. Pigeon cannot verify server-side token validation.",
                    "Add a per-session CSRF token, check it on the server, and set "
                    "SameSite=Lax or SameSite=Strict on session cookies. Verify manually.",
                    status="Suspected", confidence="Low",
                    evidence="No token-like input name. Form fields: " + ", ".join(names),
                )

    # ---------------------------------------------- passive: robots module
    def check_robots(self):
        url = "%s://%s/robots.txt" % (self.base_scheme, self.base_netloc)
        if not self.in_scope(url):
            # Folder scope (for example /app/): root robots.txt is outside the
            # approved scope, so Pigeon does not request it.
            if self.verbose:
                print("  [skip] robots.txt outside scope: " + redact_url(url))
            return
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
        """Limited TLS checks: negotiated protocol version (legacy probe) and
        certificate verification/expiry. Pigeon does NOT audit cipher suites,
        renegotiation, OCSP or the full chain. This check does not use
        --proxy (a direct socket would bypass the proxy), so it is skipped
        and the reason is written to module_errors. Connection or TLS errors
        are recorded visibly and are never reported as a pass."""
        p = urllib.parse.urlsplit(self.base_url)
        if p.scheme != "https" or not p.hostname:
            self.tls_status = "not applicable (target is not HTTPS)"
            return None
        if self.proxy_used:
            msg = "tls: skipped because --proxy is set (a direct TLS socket would bypass the proxy)"
            self.tls_status = "skipped (proxy configured)"
            with self.lock:
                self.module_errors.append(msg)
            if self.verbose:
                print("[!] " + msg)
            return None
        host = self.base_hostname
        port = self.base_port
        if self.out_of_time():
            self.tls_status = "skipped (max_time reached)"
            with self.lock:
                self.module_errors.append("tls: skipped because max_time was reached")
            return None
        reason, pin = self.authorize_request(self.base_url)
        if reason:
            self._record_blocked(self.base_url, reason)
            self.tls_status = "skipped (blocked)"
            with self.lock:
                self.module_errors.append("tls: skipped (%s)" % reason)
            return None
        connect_ip = pin or host
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    ctx.minimum_version = ssl.TLSVersion.TLSv1
            except (AttributeError, ValueError):
                pass
            tmo = self._remaining_timeout()
            if tmo is None:
                self.tls_status = "skipped (max_time reached)"
                with self.lock:
                    self.module_errors.append("tls: skipped because max_time was reached")
                return None
            with socket.create_connection((connect_ip, port), timeout=tmo) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as s:
                    version = s.version() or ""
            if version in ("SSLv3", "TLSv1", "TLSv1.1"):
                self.tls_status = "legacy protocol detected"
                self.add_finding(
                    "tls", "Old TLS version negotiated", "High", self.base_url,
                    "The server negotiated " + version + ". Old TLS versions have known weaknesses.",
                    "Allow only TLS 1.2 and TLS 1.3 on the server.",
                    evidence="Negotiated protocol: " + version,
                )
            else:
                self.tls_status = "protocol version checked (%s)" % (version or "unknown")
        except (OSError, ssl.SSLError) as e:
            self.tls_status = "protocol probe failed"
            msg = "tls: protocol probe failed: %s" % redact_text(str(e) or e.__class__.__name__)
            with self.lock:
                self.module_errors.append(msg)
            if self.verbose:
                print("[!] " + msg)
        except Exception as e:
            self.tls_status = "protocol probe failed"
            msg = "tls: protocol probe error: %s" % redact_text(str(e) or e.__class__.__name__)
            with self.lock:
                self.module_errors.append(msg)
        if self.out_of_time():
            return None
        tmo2 = self._remaining_timeout()
        if tmo2 is None:
            self.tls_status = "skipped (max_time reached)"
            with self.lock:
                self.module_errors.append("tls: skipped because max_time was reached")
            return None
        try:
            vctx = ssl.create_default_context()
            with socket.create_connection((connect_ip, port), timeout=tmo2) as raw:
                with vctx.wrap_socket(raw, server_hostname=host) as s2:
                    cert = s2.getpeercert()
            self.tls_status = "certificate verified"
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
            self.tls_status = "certificate verification failed"
            self.add_finding(
                "tls", "TLS certificate could not be verified", "Medium", self.base_url,
                "Certificate verification failed. The certificate may be self-signed, "
                "expired or issued for another name. This can also happen with a private CA.",
                "Use a certificate from a trusted CA that matches the host name.",
                status="Suspected", confidence="Medium",
                evidence=str(e)[:200],
            )
        except (OSError, ssl.SSLError) as e:
            self.tls_status = "certificate check failed"
            msg = "tls: certificate check failed: %s" % redact_text(str(e) or e.__class__.__name__)
            with self.lock:
                self.module_errors.append(msg)
            if self.verbose:
                print("[!] " + msg)
        except Exception as e:
            self.tls_status = "certificate check failed"
            msg = "tls: certificate check error: %s" % redact_text(str(e) or e.__class__.__name__)
            with self.lock:
                self.module_errors.append(msg)
        return None

    # ------------------------------------------------ passive: tech module
    def check_tech(self):
        found = []
        evidence = []
        for page in self.pages[:3]:
            if self.out_of_time():
                return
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
        if self.out_of_attack_time():
            return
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
                    evidence="HTTP %d, %d bytes (file content not written to the report)" % (
                        status, len(body)),
                )

    # ------------------------------------------------- active: listing module
    def check_listing(self):
        for page in self.pages:
            if self.out_of_time():
                return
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
        if self.out_of_attack_time():
            return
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
            if self.out_of_attack_time():
                return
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
            "mysql_num_rows",
            "warning: mysql",
            "sqlite3.operationalerror",
            "sqlite error",
            "ora-01756",
            "ora-00933",
            "ora-00942",
            "ora-00904",
            "ora-01722",
            "ora-06512",
            "postgresql query failed",
            "quoted string not properly terminated",
            "syntax error at or near",
            "pg_query",
            "mysqli_sql_exception",
            "sqlstate",
            "microsoft ole db provider",
            "odbc sql server driver",
            "incorrect syntax near",
            "unclosed quotation mark after the character string",
            "sql command not properly ended",
            "unterminated string literal",
            "unterminated quoted string",
        ]
        lb = normalize_body_text(body)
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
                if status is not None and body:
                    if probe in body:
                        ctx = reflection_snippet(body, probe)
                        self.add_finding(
                            "reflection", "Reflected input found (possible XSS)", "High", url,
                            "Heuristic result: parameter '" + name + "' reflected the whole test "
                            "marker (including quotes and angle brackets) raw in the response body. "
                            "This is only a sign of possible cross-site scripting. Pigeon does NOT "
                            "confirm script execution or browser rendering. Check by hand.",
                            "Encode all output for the correct context and validate input on the server. "
                            "Verify the finding manually in a safe test page.",
                            key="reflect-" + name,
                            status="Suspected", confidence="Medium", parameter=name,
                            evidence="Parameter '%s': raw marker '%s' reflected (not HTML-encoded). "
                                     "Context: %s" % (name, probe, ctx or "(none)"),
                        )
                    # HTML-encoded-only reflection is not reported: encoding removes
                    # the direct script-injection sign in an HTML context.
            if self.out_of_attack_time():
                return
            if self.on("sqlerror"):
                test2 = list(all_params)
                test2[idx] = (name, str(value) + "'")
                status, _, _, body, _ = self._send_params(url, method, test2)
                if status is not None and body:
                    err = self._check_sql_error(body)
                    if err:
                        # Baseline request with the original value: report only
                        # if the error text was not already present (whitespace
                        # and case normalized).
                        base_status, _, _, base_body, _ = self._send_params(url, method, list(all_params))
                        if base_status is not None and base_body is not None and \
                                err not in normalize_body_text(base_body):
                            self.add_finding(
                                "sqlerror", "Possible SQL injection error", "High", url,
                                "Heuristic result: parameter '" + name + "' with an added single "
                                "quote produced database error text ('" + err + "'), and the "
                                "same request with the original value did not. This is only a "
                                "sign. Pigeon does NOT confirm SQL injection, extract data or "
                                "run blind/time-based tests. Check by hand.",
                                "Use parameterized queries and hide detailed database errors. "
                                "Verify the finding manually.",
                                key="sql-" + name,
                                status="Suspected", confidence="Medium", parameter=name,
                                evidence="Parameter '%s': database error text after single quote: %s" % (name, err),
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
            msg = "Active check error on %s: %s" % (redact_url(target[0]), redact_text(e))
            with self.lock:
                self.module_errors.append(msg)
            print("[!] " + msg)

    # ------------------------------------------------------------- session
    def save_state(self, path=None):
        """Save scan state. Credentials, cookies, sensitive headers and
        sensitive form values are removed before writing:
        - page cookies are not stored (list is emptied)
        - Set-Cookie / Cookie / Authorization / Proxy-Authorization response
          headers are dropped
        - password and token-like form input values are blanked
        The file still contains crawled page bodies and URLs (target data),
        so treat it as private."""
        path = path or self.session_path
        if not path:
            return
        pages_payload = []
        for p in self.pages:
            hdrs = {}
            for k, v in dict(p.get("headers", {}) or {}).items():
                if is_sensitive_header(str(k)):
                    continue
                hdrs[str(k)] = str(v)[:1000]
            pages_payload.append({
                "url": p.get("url"),
                "status": p.get("status"),
                "headers": hdrs,
                "cookies": [],
                "body": p.get("body", ""),
                "final_url": p.get("final_url"),
            })
        forms_payload = []
        for f in self.forms:
            inputs = []
            for i in f.get("inputs", []):
                nm = i.get("name", "")
                val = i.get("value", "")
                if i.get("type") == "password" or _is_sensitive_name(nm):
                    val = ""
                inputs.append({"name": nm, "type": i.get("type", "text"),
                               "value": val})
            forms_payload.append({
                "action": f.get("action", ""),
                "method": f.get("method", "GET"),
                "inputs": inputs,
                "page": f.get("page"),
                "action_url": f.get("action_url"),
            })
        state = {
            "pigeon_session": SESSION_MAGIC,
            "format_version": SESSION_FORMAT_VERSION,
            "version": VERSION,
            "target": self.base_url,
            "scope": self.scope,
            "visited": sorted(self.visited),
            "queue": [[u, d] for u, d in self.queue],
            "pages": pages_payload,
            "forms": forms_payload,
            "findings": self.findings,
            "seen_checks": [list(k) for k in self.seen_checks],
            "tested_targets": [list(k) for k in self.tested_targets],
            "requests": self.requests_sent,
            "rejected_forms": self.rejected_forms,
        }
        state["checksum"] = session_checksum(state)
        tmp = path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            os.replace(tmp, path)
        except OSError as e:
            raise ValueError("cannot write session file: %s" % (e.strerror or e))

    def load_state(self, path):
        """Load a saved session as UNTRUSTED input. The schema, format
        version, checksum, types, lengths and collection sizes are checked.
        Every URL-bearing field that can cause a request (visited, queue,
        pages, forms, form actions, tested targets) must be valid and inside
        the CURRENT scan scope. Any failure raises ValueError and leaves the
        scanner state unchanged."""
        try:
            size = os.path.getsize(path)
        except OSError as e:
            raise ValueError("cannot read session file: %s" % (e.strerror or e))
        if size > MAX_SESSION_BYTES:
            raise ValueError("session file is too large (limit %d bytes)" % MAX_SESSION_BYTES)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = fh.read(MAX_SESSION_BYTES + 1)
        except (OSError, UnicodeDecodeError) as e:
            raise ValueError("cannot read session file: %s" % e)
        if len(raw) > MAX_SESSION_BYTES:
            raise ValueError("session file is too large (limit %d bytes)" % MAX_SESSION_BYTES)
        try:
            state = json.loads(raw)
        except Exception:
            raise ValueError("session file is not valid JSON")
        if not isinstance(state, dict):
            raise ValueError("invalid session: root must be an object")
        if state.get("pigeon_session") != SESSION_MAGIC:
            raise ValueError("invalid session: missing or wrong format marker")
        if state.get("format_version") != SESSION_FORMAT_VERSION:
            raise ValueError("invalid session: unsupported format_version")
        if state.get("version") != VERSION:
            raise ValueError("invalid session: version %r does not match Pigeon %s" % (
                state.get("version"), VERSION))
        stored_sum = state.get("checksum")
        if not isinstance(stored_sum, str) or stored_sum != session_checksum(state):
            raise ValueError("session file checksum mismatch (file is corrupted or was edited)")
        if not isinstance(state.get("target"), str) or not isinstance(state.get("scope"), str):
            raise ValueError("invalid session: missing or wrong target/scope")
        if state.get("target") != self.base_url:
            raise ValueError("session file belongs to a different target: %s" %
                             redact_url(state.get("target")))
        if state.get("scope") != self.scope:
            raise ValueError("session file was created for a different scope: %s" %
                             state.get("scope"))
        for name in ("visited", "queue", "pages", "forms", "findings",
                     "seen_checks", "tested_targets", "requests", "rejected_forms"):
            if name not in state:
                raise ValueError("invalid session: missing required field %s" % name)

        def bad(msg):
            return ValueError("invalid session: " + msg)

        def is_int(v):
            return isinstance(v, int) and not isinstance(v, bool)

        def check_str(v, what, max_len):
            if not isinstance(v, str):
                raise bad("%s must be text" % what)
            if len(v) > max_len:
                raise bad("%s is too long" % what)
            if _has_control_chars(v) or any(c.isspace() for c in v):
                raise bad("%s contains spaces or control characters" % what)
            return v

        def check_text(v, what, max_len):
            if not isinstance(v, str):
                raise bad("%s must be text" % what)
            if len(v) > max_len:
                raise bad("%s is too long" % what)
            if any((ord(c) < 0x20 and c not in "\r\n\t") or ord(c) == 0x7f for c in v):
                raise bad("%s contains control characters" % what)
            return v

        def check_url(v, what, scope_required=True):
            check_str(v, what, 2048)
            if split_url_or_none(v) is None:
                raise bad("%s is not a valid URL" % what)
            if scope_required and not self.in_scope(v):
                raise bad("%s is outside the current scan scope: %s" % (what, redact_url(v)))
            return v

        def check_list(name, max_len):
            v = state[name]
            if not isinstance(v, list):
                raise bad("%s must be a list" % name)
            if len(v) > max_len:
                raise bad("%s has too many items (limit %d)" % (name, max_len))
            return v

        visited = set()
        for item in check_list("visited", MAX_SESSION_URLS):
            visited.add(check_url(item, "visited URL"))

        queue = deque()
        for item in check_list("queue", MAX_SESSION_URLS):
            if not isinstance(item, list) or len(item) != 2:
                raise bad("queue entries must be [url, depth] pairs")
            u = check_url(item[0], "queue URL")
            d = item[1]
            if not is_int(d) or d < 0 or d > 100:
                raise bad("queue depth must be an integer between 0 and 100")
            queue.append((u, d))

        pages = []
        for item in check_list("pages", MAX_SESSION_PAGES):
            if not isinstance(item, dict):
                raise bad("page entries must be objects")
            if "url" not in item or "final_url" not in item:
                raise bad("page entry is missing url/final_url")
            url = check_url(item["url"], "page URL")
            final_url = check_url(item["final_url"], "page final_url")
            status = item.get("status")
            if not is_int(status) or status < 100 or status > 599:
                raise bad("page status must be an HTTP status code")
            hdrs_raw = item.get("headers", {})
            if not isinstance(hdrs_raw, dict) or len(hdrs_raw) > 200:
                raise bad("page headers must be an object with at most 200 items")
            hdrs = {}
            for k, v in hdrs_raw.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise bad("page headers must be text pairs")
                hdrs[k[:200]] = v[:4000]
            body = check_text(item.get("body", ""), "page body", MAX_SESSION_BODY)
            cookies = item.get("cookies", [])
            if not isinstance(cookies, list) or len(cookies) > 100 or \
                    any(not isinstance(c, str) or len(c) > 2000 for c in cookies):
                raise bad("page cookies must be a list of short strings")
            pages.append({"url": url, "status": status, "headers": hdrs,
                          "cookies": [], "body": body, "final_url": final_url})

        forms = []
        for item in check_list("forms", MAX_SESSION_FORMS):
            if not isinstance(item, dict):
                raise bad("form entries must be objects")
            for key in ("method", "inputs", "page", "action_url"):
                if key not in item:
                    raise bad("form entry is missing %s" % key)
            page = check_url(item["page"], "form page")
            action_url = check_url(item["action_url"], "form action_url")
            method = check_str(item["method"], "form method", 10).upper()
            action = check_text(item.get("action", ""), "form action", 2048)
            inputs_raw = item["inputs"]
            if not isinstance(inputs_raw, list) or len(inputs_raw) > 200:
                raise bad("form inputs must be a list")
            inputs = []
            for inp in inputs_raw:
                if not isinstance(inp, dict):
                    raise bad("form input must be an object")
                nm = inp.get("name")
                if not isinstance(nm, str) or not nm or len(nm) > 200 or _has_control_chars(nm):
                    raise bad("form input name is invalid")
                itype = inp.get("type", "text")
                if not isinstance(itype, str) or len(itype) > 30 or _has_control_chars(itype):
                    raise bad("form input type is invalid")
                val = inp.get("value", "")
                if not isinstance(val, str) or len(val) > 2000:
                    raise bad("form input value is invalid")
                if itype == "password" or _is_sensitive_name(nm):
                    val = ""
                inputs.append({"name": nm, "type": itype, "value": val})
            forms.append({"action": action, "method": method, "inputs": inputs,
                          "page": page, "action_url": action_url})

        findings = []
        for item in check_list("findings", MAX_SESSION_FINDINGS):
            if not isinstance(item, dict):
                raise bad("finding entries must be objects")
            for key in ("module", "title", "severity", "status", "confidence",
                        "url", "detail", "fix"):
                if key not in item or not isinstance(item[key], str):
                    raise bad("finding field %s must be text" % key)
            if item["severity"] not in SEVERITY_ORDER:
                raise bad("finding has an invalid severity")
            if item["status"] not in ("Confirmed", "Suspected"):
                raise bad("finding has an invalid status")
            if item["confidence"] not in ("High", "Medium", "Low"):
                raise bad("finding has an invalid confidence")
            f_url = check_url(item["url"], "finding URL", scope_required=False)
            limits = (("module", 60), ("title", 300), ("detail", 4000),
                      ("fix", 4000), ("evidence", 4000))
            for key, lim in limits:
                val = item.get(key, "")
                if not isinstance(val, str) or len(val) > lim:
                    raise bad("finding field %s is invalid" % key)
            param = item.get("parameter")
            if param is not None and (not isinstance(param, str) or len(param) > 200):
                raise bad("finding parameter is invalid")
            findings.append({
                "module": item["module"], "title": item["title"],
                "severity": item["severity"], "status": item["status"],
                "confidence": item["confidence"], "url": f_url,
                "parameter": param, "evidence": item.get("evidence", ""),
                "detail": item["detail"], "fix": item["fix"],
            })

        seen_checks = set()
        for item in check_list("seen_checks", MAX_SESSION_CHECKS):
            if not isinstance(item, list) or len(item) != 3 or \
                    any(not isinstance(x, str) or len(x) > 2048 for x in item):
                raise bad("seen_checks entries must be lists of 3 short strings")
            seen_checks.add(tuple(item))

        tested = set()
        for item in check_list("tested_targets", MAX_SESSION_CHECKS):
            if not isinstance(item, list) or len(item) != 3:
                raise bad("tested_targets entries must be [method, url, params]")
            if item[0] not in ("GET", "POST"):
                raise bad("tested_targets method must be GET or POST")
            t_url = check_url(item[1], "tested target URL")
            names = item[2]
            if not isinstance(names, list) or len(names) > 500 or \
                    any(not isinstance(n, str) or len(n) > 200 for n in names):
                raise bad("tested_targets params must be a list of short names")
            tested.add((item[0], t_url, tuple(names)))

        requests_sent = state["requests"]
        rejected_forms = state["rejected_forms"]
        if not is_int(requests_sent) or requests_sent < 0:
            raise bad("requests must be a non-negative integer")
        if not is_int(rejected_forms) or rejected_forms < 0:
            raise bad("rejected_forms must be a non-negative integer")

        # All checks passed: apply the validated state.
        self.visited = visited
        self.queue = queue
        self.pages = pages
        self.forms = forms
        self.findings = findings
        self.seen_checks = seen_checks
        self.tested_targets = tested
        self.requests_sent = requests_sent
        self.rejected_forms = rejected_forms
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
        if self.out_of_time():
            return
        try:
            fn()
        except Exception as e:
            msg = "Module %s failed: %s" % (name, redact_text(e))
            with self.lock:
                self.module_errors.append(msg)
            print("[!] " + msg)

    def run(self):
        self.start_time = time.time()
        if self.max_time and self.max_time > 0:
            self.deadline = time.monotonic() + self.max_time
        print("[*] Target: " + redact_url(self.base_url))
        print("[*] Scope: " + self.scope)
        if self.allow_private:
            print("[!] Private target mode enabled (--allow-private)")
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
                if self.out_of_time():
                    break
                self._run_job(job)

        self.end_time = time.time()
        if self.session_path:
            self.save_state()
        if self.stop_reason:
            label = ("max_time" if self.stop_reason == "max_time"
                     else "max_attack_time")
            print("[!] Scan stopped early: %s limit reached" % label)
        if self.blocked_requests:
            print("[*] Blocked requests: %d (see report)" % len(self.blocked_requests))
        print("[*] Done. Findings: %d" % len(self.findings))
        return self.summary()

    def summary(self):
        end = self.end_time or time.time()
        start = self.start_time or end
        fmt = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))
        return {
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": redact_url(self.base_url),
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
            "urls": [redact_url(p["url"]) for p in self.pages],
            "blocked_requests": list(self.blocked_requests),
            "stopped_by_time": bool(self.stop_reason),
            "stop_reason": self.stop_reason,
            "tls_status": self.tls_status,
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
    extra_html = ""
    if summary.get("stopped_by_time"):
        extra_html += ('<div class="box error"><b>Scan stopped early:</b> time limit reached (%s)</div>'
                       % esc(str(summary.get("stop_reason") or "time limit")))
    blocked = summary.get("blocked_requests", [])
    if blocked:
        extra_html += '<div class="box error"><b>Blocked requests:</b><ul>%s</ul></div>' % "".join(
            "<li>%s &mdash; %s</li>" % (esc(str(b.get("url", ""))), esc(str(b.get("reason", ""))))
            for b in blocked)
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
        esc(summary_bits), err_html, extra_html,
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
        "TLS status: " + str(summary.get("tls_status") or "n/a"),
        "Findings: %d" % len(summary["findings"]),
        "",
        "Configuration:",
    ]
    for k, v in summary.get("config", {}).items():
        lines.append("  %s: %s" % (k, v))
    lines.append("")
    if summary.get("stopped_by_time"):
        lines.append("Scan stopped early: time limit reached (%s)" %
                     summary.get("stop_reason", "time limit"))
    blocked = summary.get("blocked_requests", [])
    if blocked:
        lines.append("Blocked requests: %d" % len(blocked))
        for b in blocked:
            lines.append("  %s - %s" % (b.get("url", ""), b.get("reason", "")))
    if summary.get("stopped_by_time") or blocked:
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
        "- **TLS status:** " + str(summary.get("tls_status") or "n/a"),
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
    if summary.get("stopped_by_time"):
        lines += ["", "Scan stopped early: time limit reached (%s)" %
                  summary.get("stop_reason", "time limit")]
    blocked = summary.get("blocked_requests", [])
    if blocked:
        lines += ["", "## Blocked requests", ""]
        for b in blocked:
            lines.append("- %s - %s" % (b.get("url", ""), b.get("reason", "")))
    if summary.get("errors"):
        lines += ["", "## Module errors", ""]
        for e in summary["errors"]:
            lines.append("- " + str(e))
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
             "  <stopped_by_time>%s</stopped_by_time>" % (
                 "true" if summary.get("stopped_by_time") else "false"),
             "  <stop_reason>%s</stop_reason>" % esc(summary.get("stop_reason") or ""),
             "  <tls_status>%s</tls_status>" % esc(summary.get("tls_status") or ""),
             "  <config>"]
    for k, v in summary.get("config", {}).items():
        parts.append('    <item key="%s">%s</item>' % (esc(k), esc(v)))
    parts += ["  </config>", "  <urls>"]
    for u in summary.get("urls", []):
        parts.append("    <url>%s</url>" % esc(u))
    parts += ["  </urls>", "  <blocked_requests>"]
    for b in summary.get("blocked_requests", []):
        parts.append('    <blocked url="%s" reason="%s"/>' % (
            esc(b.get("url", "")), esc(b.get("reason", ""))))
    parts += ["  </blocked_requests>", "  <errors>"]
    for e in summary.get("errors", []):
        parts.append("    <error>%s</error>" % esc(e))
    parts += ["  </errors>", "  <findings>"]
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
    parts = split_url_or_none(url)
    if parts is None:
        return False
    return is_local_host(parts["host"])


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
    parser.add_argument("--sitemap", action="store_true",
                        help="Read a scoped sitemap.xml and add its in-scope URLs as start URLs")
    parser.add_argument("--session", default=None, metavar="FILE",
                        help="Save scan state to FILE (for resume)")
    parser.add_argument("--resume", default=None, metavar="FILE",
                        help="Resume a saved scan from FILE")
    parser.add_argument("--clean-session", action="store_true",
                        help="Delete the session file when the scan ends")
    parser.add_argument("--log", default=None, help="Also save the scan output to a log file")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm that you have permission to test this target")
    parser.add_argument("--allow-private", action="store_true",
                        help="Allow the target on a private (RFC1918/ULA) address that you own. "
                             "Loopback targets (localhost, 127.x, ::1) work without this flag. "
                             "Link-local, reserved and multicast addresses stay blocked.")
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

    def fail(msg):
        print("Error: " + msg)
        return 2

    if args.timeout <= 0 or args.timeout > 3600:
        return fail("--timeout must be greater than 0 and at most 3600 seconds")
    if args.delay < 0 or args.delay > 3600:
        return fail("--delay must be between 0 and 3600 seconds")
    if args.max_time < 0:
        return fail("--max-time must be 0 or more seconds")
    if args.max_attack_time < 0:
        return fail("--max-attack-time must be 0 or more seconds")
    if args.max_pages < 1:
        return fail("--max-pages must be 1 or more")
    if args.depth < 0:
        return fail("--depth must be 0 or more")
    if args.max_links_per_page < 0:
        return fail("--max-links-per-page must be 0 or more")
    if args.max_params < 1:
        return fail("--max-params must be 1 or more")
    if args.max_files_per_dir < 1:
        return fail("--max-files-per-dir must be 1 or more")
    if args.concurrency < 1 or args.concurrency > 32:
        return fail("--concurrency must be between 1 and 32")
    for opt_name, opt_val in (("--timeout", args.timeout), ("--delay", args.delay),
                              ("--max-time", args.max_time),
                              ("--max-attack-time", args.max_attack_time)):
        if not math.isfinite(opt_val):
            return fail(opt_name + " must be a finite number")
    if args.auth_password is not None and args.auth_user is None:
        return fail("--auth-password requires --auth-user")

    try:
        url = validate_target_url(args.url.strip())
    except ValueError as e:
        return fail(str(e))

    if args.level == 1:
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

    proxy = None
    if args.proxy:
        if args.proxy.lower().startswith("socks"):
            print("Error: SOCKS proxy needs the PySocks package (not installed). "
                  "HTTP/HTTPS proxies work without extra packages.")
            return 2
        try:
            proxy = validate_proxy(args.proxy)
        except ValueError as e:
            return fail(str(e))

    if args.resume and not os.path.isfile(args.resume):
        print("Error: session file not found: " + args.resume)
        return 2

    custom_headers = {}
    for h in args.header:
        if ":" not in h:
            return fail("invalid header (expected 'Name: value'): " + redact_text(h))
        k, v = h.split(":", 1)
        try:
            nk, nv = validate_header(k, v)
        except ValueError as e:
            return fail(str(e))
        custom_headers[nk] = nv
    if args.user_agent:
        try:
            _, ua = validate_header("User-Agent", args.user_agent)
        except ValueError as e:
            return fail(str(e))
        custom_headers["User-Agent"] = ua

    digest_auth = None
    auth_mode = "none"
    if args.auth_user is not None:
        if _has_control_chars(args.auth_user) or _has_control_chars(args.auth_password or ""):
            return fail("auth user/password must not contain control characters")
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
    try:
        cookie = validate_cookie_string(cookie) or ""
    except ValueError as e:
        return fail("invalid cookie: " + str(e))

    session_path = args.session or args.resume
    if session_path:
        if os.path.isdir(session_path):
            return fail("session path is a directory: " + session_path)
        sp_parent = os.path.dirname(os.path.abspath(session_path))
        if not os.path.isdir(sp_parent):
            return fail("session directory does not exist: " + sp_parent)
    config = {
        "url": redact_url(url),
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
        "allow_private": bool(args.allow_private),
        "proxy": bool(args.proxy),
        "ssl_verify": not args.insecure,
        "swagger": bool(args.swagger),
        "sitemap": bool(args.sitemap),
        "start_urls": [redact_url(u) for u in args.start],
        "excludes": list(args.exclude),
        "include_params": list(args.params),
        "skip_params": list(args.skip),
        "remove_params": list(args.remove),
    }

    if args.log:
        try:
            sys.stdout = Tee(args.log)
        except OSError as e:
            return fail("could not open log file: %s" % redact_text(str(e)))

    try:
        scanner = Scanner(url, use_active=not args.passive_only, modules=modules,
                          max_pages=args.max_pages, delay=args.delay, verbose=args.verbose,
                          scope=args.scope, excludes=args.exclude, extra_starts=args.start,
                          depth=args.depth, timeout=args.timeout, headers=custom_headers,
                          cookie=cookie or None, skip_params=args.skip,
                          remove_params=args.remove, max_links_per_page=args.max_links_per_page,
                          max_params=args.max_params, max_files_per_dir=args.max_files_per_dir,
                          include_params=args.params, insecure=args.insecure, proxy=proxy,
                          digest_auth=digest_auth, concurrency=args.concurrency,
                          max_time=args.max_time, max_attack_time=args.max_attack_time,
                          use_swagger=args.swagger, session_path=session_path,
                          allow_private=args.allow_private, sitemap=args.sitemap,
                          config=config)
    except ValueError as e:
        return fail(str(e))

    if args.resume:
        try:
            scanner.load_state(args.resume)
        except Exception as e:
            print("Error: could not resume session: %s" % redact_text(e))
            return 2
        print("[*] Resumed session: " + args.resume)

    try:
        summary = scanner.run()
    except ValueError as e:
        print("Error: " + redact_text(str(e)))
        return 2

    ext = {"html": ".html", "json": ".json", "txt": ".txt",
           "csv": ".csv", "md": ".md", "xml": ".xml"}[args.format]
    out = args.output or ("pigeon-report" + ext)
    content = RENDERERS[args.format](summary)
    try:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(content)
    except OSError as e:
        print("Error: could not write report: %s" % redact_text(str(e)))
        return 2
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
