#!/usr/bin/env python3
"""Automated tests for Pigeon. Run: python -m unittest discover -s tests -v

All security tests run against a local test server on 127.0.0.1 only.
"""

import html
import itertools
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pigeon  # noqa: E402

BASE_HTML = """<!DOCTYPE html>
<html><head><title>Test home</title>
<script src="/js/jquery.min.js"></script></head>
<body>
<!-- todo password reset for admin -->
<h1>Test site</h1>
<a href="/page2">page 2</a>
<a href="/item?id=1">item</a>
<a href="/search?q=hello">search</a>
<a href="/search?q=hello&x=1">search two params</a>
<a href="/redirect?next=home">go</a>
<a href="/always-sql?id=1">always sql error</a>
<a href="/encoded?q=hello">encoded</a>
<a href="/token-form">token form</a>
<a href="/dir/">dir</a>
<form action="/search" method="GET"><input name="q" value=""></form>
<form action="/comment" method="POST"><input name="name" value=""></form>
<form action="https://evil.example/collect" method="POST"><input name="x" value="1"></form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "TestServer/1.0")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _record(self):
        with self.server.lock:
            self.server.requests.append({
                "method": self.command,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            })

    def do_OPTIONS(self):
        self._record()
        self._send(200, "", extra={"Allow": "GET, HEAD, POST, OPTIONS, TRACE"})

    def do_HEAD(self):
        self._record()
        self._send(200, "")

    def do_GET(self):
        self._record()
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if path == "/":
            self._send(200, BASE_HTML, extra={"Set-Cookie": "sid=abc123; Path=/"})
        elif path == "/page2":
            self._send(200, "<html><body><h1>Page 2</h1><a href='/'>home</a></body></html>")
        elif path == "/item":
            iid = (qs.get("id") or [""])[0]
            if "'" in iid:
                self._send(200, "<html><body>You have an error in your SQL syntax near '" + iid + "</body></html>")
            else:
                self._send(200, "<html><body>Item " + iid + "</body></html>")
        elif path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(200, "<html><body>Results for " + q + "</body></html>")
        elif path == "/redirect":
            nxt = (qs.get("next") or ["/"])[0]
            if nxt.startswith("http"):
                self._send(302, "", extra={"Location": nxt})
            else:
                self._send(302, "", extra={"Location": "/"})
        elif path == "/dir/":
            self._send(200, "<html><body><h1>Index of /</h1><a href='a.txt'>a.txt</a></body></html>")
        elif path == "/app/":
            self._send(200, "<html><body><a href='/app/page'>app page</a>"
                            "<a href='/other'>outside</a></body></html>")
        elif path == "/app/page":
            self._send(200, "<html><body>app page</body></html>")
        elif path == "/landing":
            self._send(200, "<html><body>landed</body></html>")
        elif path == "/redir-target":
            self._send(200, "<html><body>should not be reached</body></html>")
        elif path == "/redir-same":
            self._send(302, "", extra={"Location": "/page2"})
        elif path == "/redir-external":
            self._send(302, "", extra={"Location": "http://example.org/"})
        elif path == "/redir-chain-out":
            self._send(302, "", extra={"Location": "/redir-external"})
        elif path == "/redir-localhost":
            self._send(302, "", extra={
                "Location": "http://localhost:%d/redir-target" % self.server.server_address[1]})
        elif path == "/redir-private":
            self._send(302, "", extra={"Location": "http://10.0.0.1/redir-target"})
        elif path == "/redir-linklocal":
            self._send(302, "", extra={"Location": "http://169.254.169.254/latest/meta-data/"})
        elif path == "/redir-loop":
            self._send(302, "", extra={"Location": "/redir-loop"})
        elif path == "/redir-a":
            self._send(302, "", extra={"Location": "/redir-b"})
        elif path == "/redir-b":
            self._send(302, "", extra={"Location": "/redir-a"})
        elif path == "/redir-chain1":
            self._send(302, "", extra={"Location": "/redir-chain2"})
        elif path == "/redir-chain2":
            self._send(302, "", extra={"Location": "/page2"})
        elif path == "/redir-cross":
            to = (qs.get("to") or ["/"])[0].replace("\r", "").replace("\n", "")
            self._send(302, "", extra={"Location": to})
        elif path.startswith("/redir-hop/"):
            try:
                n = int(path.rsplit("/", 1)[1])
            except ValueError:
                n = 99
            if n < 20:
                self._send(302, "", extra={"Location": "/redir-hop/%d" % (n + 1)})
            else:
                self._send(200, "<html><body>done</body></html>")
        elif path == "/.env":
            self._send(200, "SECRET_KEY=abc\nDEBUG=1\n", "text/plain")
        elif path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
        elif path == "/swagger.json":
            spec = {"openapi": "3.0.0", "paths": {"/api/user": {}, "/api/item": {}}}
            self._send(200, json.dumps(spec), "application/json")
        elif path == "/cookie":
            self._send(200, "cookie=" + self.headers.get("Cookie", ""), "text/plain")
        elif path == "/slow":
            time.sleep(1.5)
            self._send(200, "<html><body>slow</body></html>")
        elif path == "/robots.txt":
            self._send(404, "not found", "text/plain")
        elif path.startswith("/protected"):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Basic "):
                self._send(401, "login required", "text/plain",
                           extra={"WWW-Authenticate": 'Basic realm="test"'})
            else:
                self._send(200, "<html><body>Protected area</body></html>")
        elif path == "/always-sql":
            iid = (qs.get("id") or [""])[0]
            self._send(200, "<html><body>You have an error in your SQL syntax near '" + iid + "</body></html>")
        elif path == "/encoded":
            q = (qs.get("q") or [""])[0]
            self._send(200, "<html><body>Results for " + html.escape(q) + "</body></html>")
        elif path == "/token-form":
            self._send(200, "<html><body><form action='/comment-token' method='POST'>"
                            "<input type='hidden' name='csrf_token' value='abc'>"
                            "<input name='name' value=''></form></body></html>")
        elif path == "/sitemap-only":
            self._send(200, "<html><body>only in sitemap</body></html>")
        elif path == "/sitemap.xml":
            port = self.server.server_address[1]
            xml = ("<?xml version='1.0'?><urlset>"
                   "<url><loc>http://127.0.0.1:%d/sitemap-only</loc></url>"
                   "<url><loc>http://evil.example/x</loc></url></urlset>") % port
            self._send(200, xml, "application/xml")
        elif path.startswith("/digest/protected"):
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Digest ") and 'username="user"' in auth:
                self._send(200, "<html><body>Digest OK</body></html>")
            else:
                self._send(401, "digest login required", "text/plain", extra={
                    "WWW-Authenticate":
                        'Digest realm="test", nonce="abc123nonce", qop="auth", algorithm=MD5'})
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        self._record()
        length = int(self.headers.get("Content-Length", "0") or "0")
        try:
            self.rfile.read(length)
        except Exception:
            pass
        self._send(200, "ok")


class ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        with self.server.lock:
            self.server.requests.append({
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            })
        body = b"<html><body>via proxy</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass


class PigeonTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server.lock = threading.Lock()
        cls.server.requests = []
        cls.port = cls.server.server_address[1]
        cls.base = "http://127.0.0.1:%d/" % cls.port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        with self.server.lock:
            self.server.requests = []

    def scan(self, modules=None, **kwargs):
        kwargs.setdefault("delay", 0)
        kwargs.setdefault("max_pages", 15)
        sc = pigeon.Scanner(self.base, modules=modules or ["headers"], **kwargs)
        return sc, sc.run()

    def titles(self, summary):
        return [f["title"] for f in summary["findings"]]

    # ------------------------------------------------------------- basics
    def test_normalize_url(self):
        b = "http://127.0.0.1:8000/dir/page"
        self.assertEqual(pigeon.normalize_url(b, "a.html"), "http://127.0.0.1:8000/dir/a.html")
        self.assertEqual(pigeon.normalize_url(b, "/x?y=1#frag"), "http://127.0.0.1:8000/x?y=1")
        self.assertIsNone(pigeon.normalize_url(b, "mailto:a@b.c"))
        self.assertIsNone(pigeon.normalize_url(b, "javascript:alert(1)"))
        self.assertIsNone(pigeon.normalize_url(b, "#top"))

    def test_scope_enforcement(self):
        sc = pigeon.Scanner("http://127.0.0.1:8000/app/", scope="folder")
        self.assertTrue(sc.in_scope("http://127.0.0.1:8000/app/page"))
        self.assertTrue(sc.in_scope("http://127.0.0.1:8000/app"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/other"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:9000/app/page"))
        self.assertFalse(sc.in_scope("https://other.example/app/"))
        sc.excludes = ["logout"]
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/app/logout"))
        sc2 = pigeon.Scanner("http://example.com/", scope="subdomain")
        self.assertTrue(sc2.in_scope("http://example.com/a"))
        self.assertTrue(sc2.in_scope("http://api.example.com/a"))
        self.assertFalse(sc2.in_scope("http://evil-example.com/a"))
        self.assertFalse(sc2.in_scope("http://example.org/a"))
        sc3 = pigeon.Scanner("http://www.example.com/", scope="domain")
        self.assertTrue(sc3.in_scope("http://api.example.com/a"))
        self.assertFalse(sc3.in_scope("http://evil.org/a"))
        sc4 = pigeon.Scanner("http://example.com/a?x=1", scope="url")
        self.assertTrue(sc4.in_scope("http://example.com/a?x=1"))
        self.assertFalse(sc4.in_scope("http://example.com/a?x=2"))
        self.assertFalse(sc4.in_scope("http://example.com/b"))
        sc5 = pigeon.Scanner("http://example.com/a", scope="page", depth=1)
        self.assertFalse(sc5.in_scope("http://example.com/a", 2))
        self.assertTrue(sc5.in_scope("http://example.com/a", 1))

    def test_external_form_rejected(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        sc.crawl()
        actions = [f["action_url"] for f in sc.forms]
        self.assertGreaterEqual(sc.rejected_forms, 1)
        self.assertTrue(actions)
        self.assertTrue(all(a.startswith(self.base) for a in actions))
        self.assertFalse(any("evil.example" in a for a in actions))

    def test_crawler_discovery_and_dedupe(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, max_pages=15)
        sc.crawl()
        urls = [p["url"] for p in sc.pages]
        self.assertEqual(len(urls), len(set(urls)))
        self.assertIn(self.base, urls)
        self.assertIn(self.base + "page2", urls)
        self.assertNotIn(self.base + "slow", urls)
        names = set(i["name"] for f in sc.forms for i in f["inputs"])
        self.assertIn("q", names)
        self.assertIn("name", names)

    def test_max_links_per_page(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, max_pages=15,
                            max_links_per_page=1)
        sc.crawl()
        self.assertLessEqual(len(sc.pages), 2)

    # --------------------------------------------------------- detections
    def test_passive_headers_cookies_comments(self):
        _, summary = self.scan(modules=["headers", "cookies", "comments", "cleartext",
                                        "info", "tech"])
        t = self.titles(summary)
        self.assertIn("Missing Content-Security-Policy header", t)
        self.assertIn("Cookie without HttpOnly flag", t)
        self.assertIn("Suspicious HTML comment", t)
        self.assertIn("Page uses plain HTTP", t)
        self.assertIn("Server header shows version information", t)
        self.assertTrue(any(x.startswith("Technology detected") for x in t))
        for f in summary["findings"]:
            self.assertIn(f["status"], ("Confirmed", "Suspected"))
            self.assertIn(f["confidence"], ("High", "Medium", "Low"))

    def test_csrf_suspected(self):
        _, summary = self.scan(modules=["csrf"])
        csrf = [f for f in summary["findings"] if f["module"] == "csrf"]
        self.assertEqual(len(csrf), 1)
        self.assertEqual(csrf[0]["status"], "Suspected")
        self.assertIn("/comment", csrf[0]["url"])

    def test_backup_listing_api(self):
        _, summary = self.scan(modules=["backup", "listing", "api"])
        t = self.titles(summary)
        self.assertIn("Exposed file: .env", t)
        self.assertIn("Exposed file: .git/HEAD", t)
        self.assertIn("Directory listing enabled", t)
        self.assertIn("Exposed API documentation (OpenAPI/Swagger)", t)
        api = [f for f in summary["findings"] if f["module"] == "api"][0]
        self.assertIn("2", api["evidence"])

    def test_reflection_and_sqlerror_are_suspected(self):
        _, summary = self.scan(modules=["reflection", "sqlerror"])
        ref = [f for f in summary["findings"] if f["module"] == "reflection"]
        sql = [f for f in summary["findings"] if f["module"] == "sqlerror"]
        self.assertTrue(ref)
        self.assertTrue(sql)
        self.assertTrue(all(f["status"] == "Suspected" for f in ref + sql))
        self.assertTrue(any(f["parameter"] == "q" for f in ref))
        self.assertTrue(any(f["parameter"] == "id" for f in sql))
        self.assertTrue(all(f["evidence"] for f in ref + sql))

    def test_open_redirect(self):
        _, summary = self.scan(modules=["redirect"])
        red = [f for f in summary["findings"] if f["module"] == "redirect"]
        self.assertEqual(len(red), 1)
        self.assertEqual(red[0]["title"], "Open redirect")
        self.assertEqual(red[0]["parameter"], "next")
        self.assertEqual(red[0]["status"], "Confirmed")
        self.assertIn("pigeon-check.invalid", red[0]["evidence"])

    def test_methods_cors_tls(self):
        _, summary = self.scan(modules=["methods", "cors", "tls"])
        t = self.titles(summary)
        self.assertIn("HTTP TRACE method enabled", t)
        self.assertFalse(any(f["module"] == "tls" for f in summary["findings"]))
        sc = pigeon.Scanner(self.base, modules=["cors"], delay=0)
        self.assertEqual(sc.check_tls(), None)

    def test_param_include_and_skip(self):
        _, summary = self.scan(modules=["reflection"], include_params=["q"])
        ref = [f for f in summary["findings"] if f["module"] == "reflection"]
        self.assertTrue(ref)
        self.assertTrue(all(f["parameter"] == "q" for f in ref))
        _, summary2 = self.scan(modules=["reflection"], skip_params=["q", "id"])
        self.assertFalse([f for f in summary2["findings"] if f["module"] == "reflection"])

    def test_max_params_limit(self):
        sc = pigeon.Scanner(self.base, modules=["reflection"], delay=0, max_params=1)
        sc.crawl()
        targets = sc._param_targets()
        self.assertTrue(any(len(p) > 1 for _, _, p in targets))
        sc.run()
        self.assertTrue(all(f["module"] == "reflection" for f in sc.findings))

    # ------------------------------------------------------------- auth
    def test_basic_auth(self):
        sc = pigeon.Scanner(self.base + "protected/", modules=["headers"], delay=0,
                            headers={"Authorization": "Basic dXNlcjpwYXNz"})
        sc.crawl()
        self.assertEqual(len(sc.pages), 1)
        self.assertEqual(sc.pages[0]["status"], 200)
        self.assertIn("Protected area", sc.pages[0]["body"])

    def test_protected_without_auth_is_401(self):
        sc = pigeon.Scanner(self.base + "protected/", modules=["headers"], delay=0)
        sc.crawl()
        self.assertEqual(sc.pages[0]["status"], 401)

    def test_cookie_string_and_file(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, cookie="session=xyz")
        status, _, _, body, _ = sc.request(self.base + "cookie")
        self.assertEqual(status, 200)
        self.assertIn("session=xyz", body)
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "c1.json")
            with open(p1, "w", encoding="utf-8") as fh:
                json.dump({"a": "1", "b": "2"}, fh)
            self.assertEqual(pigeon.load_cookie_file(p1), "a=1; b=2")
            p2 = os.path.join(td, "c2.json")
            with open(p2, "w", encoding="utf-8") as fh:
                json.dump([{"name": "sid", "value": "9"}], fh)
            self.assertEqual(pigeon.load_cookie_file(p2), "sid=9")
            p3 = os.path.join(td, "bad.json")
            with open(p3, "w", encoding="utf-8") as fh:
                fh.write('"nope"')
            with self.assertRaises(ValueError):
                pigeon.load_cookie_file(p3)

    def test_custom_header_and_user_agent(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0,
                            headers={"User-Agent": "PigeonTest/1.0", "X-Test": "yes"})
        sc.request(self.base + "page2")
        req = [r for r in self.server.requests if r["path"] == "/page2"][0]
        self.assertEqual(req["headers"].get("user-agent"), "PigeonTest/1.0")
        self.assertEqual(req["headers"].get("x-test"), "yes")

    # ----------------------------------------------------------- reports
    def test_reports_all_formats(self):
        _, summary = self.scan(modules=["headers", "reflection", "backup"])
        self.assertIn("Pigeon", summary["tool"])
        self.assertEqual(summary["version"], pigeon.VERSION)
        self.assertTrue(summary["start_time"] and summary["end_time"])
        self.assertTrue(summary["urls"])
        self.assertNotIn("Authorization", json.dumps(summary["config"]))
        h = pigeon.render_html(summary)
        self.assertIn("Scan configuration", h)
        self.assertIn("Evidence:", h)
        self.assertIn("Discovered URLs", h)
        j = json.loads(pigeon.render_json(summary))
        self.assertEqual(j["target"], self.base)
        self.assertTrue(any("status" in f and "confidence" in f for f in j["findings"]))
        t = pigeon.render_text(summary)
        self.assertIn("Parameter:", t)
        self.assertIn("Evidence:", t)
        c = pigeon.render_csv(summary)
        self.assertIn("status", c.splitlines()[0])
        self.assertIn("confidence", c.splitlines()[0])
        m = pigeon.render_md(summary)
        self.assertIn("Scan configuration", m)
        self.assertIn("Confidence", m)
        x = pigeon.render_xml(summary)
        root = ET.fromstring(x)
        self.assertEqual(root.findtext("target"), self.base)
        self.assertTrue(root.findall("./findings/finding"))
        for renderer in pigeon.RENDERERS.values():
            self.assertTrue(renderer(summary).strip())

    def test_empty_report(self):
        summary = {"tool": "Pigeon", "version": pigeon.VERSION, "target": self.base,
                   "start_time": "", "end_time": "", "duration_seconds": 0,
                   "pages": 0, "forms": 0, "rejected_forms": 0, "requests": 0,
                   "modules": [], "urls": [], "config": {}, "errors": [],
                   "findings": []}
        self.assertIn("No findings", pigeon.render_html(summary))
        self.assertIn("No findings", pigeon.render_text(summary))
        self.assertIn("No findings", pigeon.render_md(summary))
        self.assertIsNotNone(ET.fromstring(pigeon.render_xml(summary)))

    # --------------------------------------------------- session and errors
    def test_session_save_and_resume(self):
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "state.json")
            sc1 = pigeon.Scanner(self.base, modules=["headers", "reflection"], delay=0,
                                 max_pages=15, session_path=sp)
            s1 = sc1.run()
            self.assertTrue(os.path.isfile(sp))
            with open(sp, "r", encoding="utf-8") as fh:
                raw = fh.read()
            self.assertNotIn("dXNlcjpwYXNz", raw)
            sc2 = pigeon.Scanner(self.base, modules=["headers", "reflection"], delay=0,
                                 max_pages=15, session_path=sp)
            sc2.load_state(sp)
            self.assertEqual(len(sc2.pages), len(sc1.pages))
            self.assertEqual(len(sc2.findings), len(sc1.findings))
            self.assertTrue(sc2.tested_targets)
            s2 = sc2.run()
            self.assertEqual(len(s2["findings"]), len(s1["findings"]))
            self.assertEqual(len(s2["urls"]), len(s1["urls"]))
            bad = pigeon.Scanner("http://127.0.0.1:9/", delay=0)
            with self.assertRaises(ValueError):
                bad.load_state(sp)

    def test_connection_failure_graceful(self):
        sc = pigeon.Scanner("http://127.0.0.1:1/", modules=["headers"], delay=0, timeout=0.5)
        summary = sc.run()
        self.assertEqual(summary["pages"], 0)
        self.assertEqual(summary["findings"], [])

    def test_timeout_graceful(self):
        sc = pigeon.Scanner(self.base + "slow", modules=["headers"], delay=0, timeout=0.3)
        summary = sc.run()
        self.assertEqual(summary["pages"], 0)
        self.assertEqual(summary["findings"], [])

    def test_time_limits(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0.05, max_pages=15,
                            max_time=0.12)
        summary = sc.run()
        self.assertGreaterEqual(summary["pages"], 1)
        self.assertLessEqual(summary["pages"], 3)

    def test_concurrency_and_module_error_isolation(self):
        sc = pigeon.Scanner(self.base, modules=["headers", "reflection"], delay=0,
                            max_pages=10, concurrency=2)
        summary = sc.run()
        self.assertTrue(summary["findings"])
        self.assertEqual(summary["errors"], [])

    def test_swagger_paths(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, max_pages=10,
                            use_swagger=True)
        sc.crawl()
        urls = [p["url"] for p in sc.pages]
        self.assertIn(self.base + "api/user", urls)

    # ------------------------------------------------- A: redirect safety
    def test_redirect_same_origin_followed(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, body, final = sc.request(self.base + "redir-same")
        self.assertEqual(status, 200)
        self.assertIn("Page 2", body)
        self.assertEqual(final, self.base + "page2")
        self.assertEqual(sc.blocked_requests, [])

    def test_redirect_external_out_of_scope_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-external")
        self.assertIsNone(status)
        self.assertEqual(len(sc.blocked_requests), 1)
        self.assertIn("scope", sc.blocked_requests[0]["reason"])
        paths = [r["path"] for r in self.server.requests]
        self.assertEqual(paths, ["/redir-external"])

    def test_redirect_to_localhost_literal_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-localhost")
        self.assertIsNone(status)
        self.assertEqual(len(sc.blocked_requests), 1)
        paths = [r["path"] for r in self.server.requests]
        self.assertEqual(paths, ["/redir-localhost"])

    def test_redirect_to_private_ip_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-private")
        self.assertIsNone(status)
        self.assertEqual(len(sc.blocked_requests), 1)
        self.assertTrue("scope" in sc.blocked_requests[0]["reason"] or
                        "non-public" in sc.blocked_requests[0]["reason"])

    def test_redirect_to_link_local_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-linklocal")
        self.assertIsNone(status)
        self.assertTrue(sc.blocked_requests)
        paths = [r["path"] for r in self.server.requests]
        self.assertEqual(paths, ["/redir-linklocal"])

    def test_redirect_chain_same_origin_followed(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, body, final = sc.request(self.base + "redir-chain1")
        self.assertEqual(status, 200)
        self.assertIn("Page 2", body)
        self.assertEqual(final, self.base + "page2")
        paths = [r["path"] for r in self.server.requests]
        self.assertEqual(paths, ["/redir-chain1", "/redir-chain2", "/page2"])

    def test_redirect_chain_into_out_of_scope_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-chain-out")
        self.assertIsNone(status)
        self.assertTrue(sc.blocked_requests)
        self.assertIn("scope", sc.blocked_requests[0]["reason"])
        paths = [r["path"] for r in self.server.requests]
        self.assertEqual(paths, ["/redir-chain-out", "/redir-external"])

    def test_redirect_loop_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-loop")
        self.assertIsNone(status)
        self.assertIn("loop", sc.blocked_requests[0]["reason"])
        self.assertEqual(len(self.server.requests), 1)
        sc2 = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status2, _, _, _, _ = sc2.request(self.base + "redir-a")
        self.assertIsNone(status2)
        self.assertIn("loop", sc2.blocked_requests[0]["reason"])
        self.assertEqual(len(self.server.requests), 3)

    def test_redirect_chain_too_long_blocked(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        status, _, _, _, _ = sc.request(self.base + "redir-hop/0")
        self.assertIsNone(status)
        self.assertIn("too many redirects", sc.blocked_requests[0]["reason"])
        self.assertEqual(len(self.server.requests), 6)

    def test_cross_origin_redirect_strips_credentials(self):
        # Domain scope keeps the same scheme and port, so a cross-origin
        # redirect inside scope goes to a subdomain on the same scheme/port.
        calls = []

        def fake_gai(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                     ("93.184.216.34", port or 80))]

        def fake_http(url, method="GET", data=None, timeout=10, headers=None, opener=None):
            calls.append({"url": url, "headers": dict(headers or {}), "opener": opener})
            if url.endswith("/start"):
                return 302, {"Location": "http://sub.scan.example.com/landing"}, [], "", url
            return 200, {}, [], "landed", url

        sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain",
                            headers={"Authorization": "Basic dXNlcjpwYXNz",
                                     "X-Api-Key": "secret-key-1"},
                            cookie="session=xyz")
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=fake_gai), \
                mock.patch("pigeon.http_request", side_effect=fake_http):
            status, _, _, body, _ = sc.request("http://scan.example.com/start")
        self.assertEqual(status, 200)
        self.assertEqual(body, "landed")
        self.assertEqual(sc.blocked_requests, [])
        self.assertEqual(len(calls), 2)
        first, second = calls
        self.assertIn("Authorization", first["headers"])
        self.assertIn("Cookie", first["headers"])
        self.assertIn("X-Api-Key", first["headers"])
        self.assertNotIn("Authorization", second["headers"])
        self.assertNotIn("Cookie", second["headers"])
        self.assertNotIn("X-Api-Key", second["headers"])
        self.assertTrue(second["url"].startswith("http://sub.scan.example.com/landing"))
        self.assertIs(first["opener"], sc.opener)
        self.assertIs(second["opener"], sc.opener_cross)

    def test_domain_and_subdomain_scope_keep_scheme_and_port(self):
        sc = pigeon.Scanner("https://example.com/", scope="domain")
        self.assertTrue(sc.in_scope("https://sub.example.com/a"))
        self.assertFalse(sc.in_scope("http://example.com/a"))
        self.assertFalse(sc.in_scope("http://sub.example.com/a"))
        self.assertFalse(sc.in_scope("https://example.com:8443/a"))
        sc2 = pigeon.Scanner("http://example.com:8080/", scope="subdomain")
        self.assertTrue(sc2.in_scope("http://sub.example.com:8080/a"))
        self.assertFalse(sc2.in_scope("http://sub.example.com/a"))
        self.assertFalse(sc2.in_scope("https://sub.example.com:8080/a"))
        self.assertFalse(sc2.in_scope("http://example.com/a"))
        sc3 = pigeon.Scanner("http://127.0.0.1:8000/", scope="subdomain")
        self.assertTrue(sc3.in_scope("http://127.0.0.1:8000/a"))
        self.assertFalse(sc3.in_scope("http://x.127.0.0.1:8000/a"))
        self.assertFalse(sc3.in_scope("http://127.0.0.1:9000/a"))
        sc4 = pigeon.Scanner("http://127.0.0.1:8000/", scope="domain")
        self.assertTrue(sc4.in_scope("http://127.0.0.1:8000/a"))
        self.assertFalse(sc4.in_scope("http://127.0.0.1:9000/a"))

    def test_same_origin_redirect_keeps_credentials(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0,
                            headers={"Authorization": "Basic dXNlcjpwYXNz"},
                            cookie="session=xyz")
        status, _, _, body, _ = sc.request(self.base + "redir-cross?to=/cookie")
        self.assertEqual(status, 200)
        self.assertIn("session=xyz", body)
        cookie_req = [r for r in self.server.requests if r["path"] == "/cookie"][0]
        self.assertIn("authorization", cookie_req["headers"])

    # ---------------------------------------------------- C/D: scope fixes
    def test_folder_scope_no_root_widening(self):
        sc = pigeon.Scanner("http://127.0.0.1:8000/app/", scope="folder")
        self.assertTrue(sc.in_scope("http://127.0.0.1:8000/app/"))
        self.assertTrue(sc.in_scope("http://127.0.0.1:8000/app/page"))
        self.assertTrue(sc.in_scope("http://127.0.0.1:8000/app//page"))
        self.assertTrue(sc.in_scope("http://127.0.0.1:8000/app/./page"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/application/"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/app/../admin"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/app/%2e%2e/admin"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/app/%252e%252e/admin"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/app/..%2fadmin"))
        self.assertFalse(sc.in_scope("http://127.0.0.1:8000/app/%2e%2e%2fadmin"))
        root = pigeon.Scanner("http://127.0.0.1:8000/", scope="folder")
        self.assertTrue(root.in_scope("http://127.0.0.1:8000/"))
        self.assertTrue(root.in_scope("http://127.0.0.1:8000/anything"))
        no_slash = pigeon.Scanner("http://127.0.0.1:8000/app", scope="folder")
        self.assertTrue(no_slash.in_scope("http://127.0.0.1:8000/app"))
        self.assertTrue(no_slash.in_scope("http://127.0.0.1:8000/app/x"))
        self.assertFalse(no_slash.in_scope("http://127.0.0.1:8000/other"))

    def test_robots_folder_scope_does_not_request_root(self):
        sc = pigeon.Scanner(self.base + "app/", modules=["robots"], delay=0, max_pages=5)
        sc.run()
        paths = [r["path"] for r in self.server.requests]
        self.assertIn("/app/", paths)
        self.assertNotIn("/robots.txt", paths)

    def test_robots_root_scope_requests_it(self):
        sc = pigeon.Scanner(self.base, modules=["robots"], delay=0, max_pages=1)
        sc.run()
        paths = [r["path"] for r in self.server.requests]
        self.assertIn("/robots.txt", paths)

    # ------------------------------------------------- E: domain scope
    def test_domain_scope_public_suffix(self):
        sc = pigeon.Scanner("http://example.co.uk/", scope="domain")
        self.assertTrue(sc.in_scope("http://example.co.uk/a"))
        self.assertTrue(sc.in_scope("http://sub.example.co.uk/a"))
        self.assertFalse(sc.in_scope("http://another.co.uk/a"))
        self.assertFalse(sc.in_scope("http://co.uk/a"))
        self.assertFalse(sc.in_scope("http://evil-example.co.uk/a"))
        sc2 = pigeon.Scanner("http://example.com/", scope="domain")
        self.assertTrue(sc2.in_scope("http://example.com/a"))
        self.assertTrue(sc2.in_scope("http://sub.example.com/a"))
        self.assertFalse(sc2.in_scope("http://example.org/a"))
        self.assertFalse(sc2.in_scope("http://notexample.com/a"))
        sc3 = pigeon.Scanner("http://www.example.unknownzz/", scope="domain")
        self.assertTrue(sc3.in_scope("http://www.example.unknownzz/a"))
        self.assertTrue(sc3.in_scope("http://api.example.unknownzz/a"))
        self.assertTrue(sc3.in_scope("http://example.unknownzz/a"))
        self.assertFalse(sc3.in_scope("http://other.test/a"))
        sc4 = pigeon.Scanner("http://www.example.zz/", scope="domain")
        # Unknown two-letter TLD: conservative, no widening to sibling hosts.
        self.assertTrue(sc4.in_scope("http://www.example.zz/a"))
        self.assertTrue(sc4.in_scope("http://sub.www.example.zz/a"))
        self.assertFalse(sc4.in_scope("http://api.example.zz/a"))
        self.assertFalse(sc4.in_scope("http://example.zz/a"))

    def test_idna_hostname_normalization(self):
        sc = pigeon.Scanner("http://bücher.example/", scope="domain")
        self.assertEqual(sc.base_hostname, "xn--bcher-kva.example")
        self.assertTrue(sc.in_scope("http://xn--bcher-kva.example/a"))
        self.assertTrue(sc.in_scope("http://sub.xn--bcher-kva.example/a"))
        self.assertTrue(sc.in_scope("http://bücher.example/a"))
        self.assertFalse(sc.in_scope("http://other.example/a"))

    # ------------------------------------------------------- B: sessions
    def make_session(self, td, **kwargs):
        sp = os.path.join(td, "state.json")
        kwargs.setdefault("modules", ["headers", "reflection"])
        kwargs.setdefault("delay", 0)
        kwargs.setdefault("max_pages", 15)
        sc = pigeon.Scanner(self.base, session_path=sp, **kwargs)
        sc.run()
        return sc, sp

    def read_json(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def rewrite_session(self, sp, state):
        state["checksum"] = pigeon.session_checksum(state)
        with open(sp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)

    def assert_bad_session(self, sp, word):
        bad = pigeon.Scanner(self.base, modules=["headers"], delay=0)
        with self.assertRaises(ValueError) as cm:
            bad.load_state(sp)
        self.assertIn(word, str(cm.exception))
        self.assertEqual(bad.pages, [])
        self.assertEqual(len(bad.queue), 0)
        self.assertEqual(bad.findings, [])

    def test_session_rejects_external_queue_url(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            state = self.read_json(sp)
            state["queue"].append(["http://evil.example/x", 0])
            self.rewrite_session(sp, state)
            self.assert_bad_session(sp, "scope")

    def test_session_rejects_localhost_and_private_queue_urls(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            original = self.read_json(sp)
            for bad_url in ("http://localhost:%d/x" % self.port,
                            "http://10.0.0.1/x", "http://169.254.169.254/latest/meta-data/"):
                with self.subTest(url=bad_url):
                    state = json.loads(json.dumps(original))
                    state["queue"].append([bad_url, 0])
                    self.rewrite_session(sp, state)
                    self.assert_bad_session(sp, "scope")

    def test_session_rejects_out_of_scope_form_action(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            state = self.read_json(sp)
            state["forms"][0]["action_url"] = "https://evil.example/collect"
            self.rewrite_session(sp, state)
            self.assert_bad_session(sp, "scope")

    def test_session_rejects_page_final_url_out_of_scope(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            state = self.read_json(sp)
            state["pages"][0]["final_url"] = "http://localhost:%d/" % self.port
            self.rewrite_session(sp, state)
            self.assert_bad_session(sp, "scope")

    def test_session_rejects_malformed_json(self):
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "bad.json")
            with open(sp, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assert_bad_session(sp, "not valid JSON")

    def test_session_rejects_missing_fields(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            original = self.read_json(sp)
            for field in ("queue", "pages", "forms", "target", "scope",
                          "pigeon_session", "format_version", "version"):
                with self.subTest(field=field):
                    state = json.loads(json.dumps(original))
                    state.pop(field, None)
                    self.rewrite_session(sp, state)
                    bad = pigeon.Scanner(self.base, modules=["headers"], delay=0)
                    with self.assertRaises(ValueError):
                        bad.load_state(sp)

    def test_session_rejects_unexpected_types(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            original = self.read_json(sp)
            mutations = [
                ("queue", "not-a-list"),
                ("visited", {"a": 1}),
                ("pages", "nope"),
                ("forms", ["not-an-object"]),
                ("findings", [{"module": 1}]),
                ("seen_checks", ["abc"]),
                ("tested_targets", [["GET", 123, []]]),
                ("requests", "many"),
                ("rejected_forms", -1),
                ("version", 3.0),
            ]
            for field, value in mutations:
                with self.subTest(field=field):
                    state = json.loads(json.dumps(original))
                    state[field] = value
                    self.rewrite_session(sp, state)
                    bad = pigeon.Scanner(self.base, modules=["headers"], delay=0)
                    with self.assertRaises(ValueError):
                        bad.load_state(sp)

    def test_session_rejects_oversized_file_and_collections(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            state = self.read_json(sp)
            with mock.patch.object(pigeon, "MAX_SESSION_BYTES", 50):
                self.assert_bad_session(sp, "too large")
            state["queue"] = state["queue"] + [
                [self.base + "x", 0]] * (pigeon.MAX_SESSION_URLS + 1)
            self.rewrite_session(sp, state)
            self.assert_bad_session(sp, "too many items")

    def test_session_rejects_different_scope_or_target(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, scope="subdomain")
            with self.assertRaises(ValueError) as cm:
                sc.load_state(sp)
            self.assertIn("different scope", str(cm.exception))
            sc2 = pigeon.Scanner("http://127.0.0.1:9/", modules=["headers"], delay=0)
            with self.assertRaises(ValueError) as cm2:
                sc2.load_state(sp)
            self.assertIn("different target", str(cm2.exception))

    def test_session_detects_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            _, sp = self.make_session(td)
            state = self.read_json(sp)
            state["queue"].append([self.base + "tampered", 0])
            with open(sp, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            self.assert_bad_session(sp, "checksum")

    def test_session_contains_no_credentials_or_cookies(self):
        with tempfile.TemporaryDirectory() as td:
            sp = os.path.join(td, "state.json")
            sc = pigeon.Scanner(self.base, modules=["headers", "cookies"], delay=0,
                                max_pages=5, session_path=sp,
                                headers={"Authorization": "Basic dXNlcjpwYXNz"},
                                cookie="session=xyz")
            sc.run()
            with open(sp, "r", encoding="utf-8") as fh:
                raw = fh.read()
            self.assertNotIn("dXNlcjpwYXNz", raw)
            self.assertNotIn("session=xyz", raw)
            self.assertNotIn("abc123", raw)
            self.assertNotIn("Set-Cookie:", raw)
            self.assertNotIn("sid=", raw)
            self.assertNotIn("Authorization", raw)

    # ------------------------------------------------------- G: time limits
    def test_max_time_stops_scan_and_reports(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0.08,
                            max_pages=15, max_time=0.2)
        summary = sc.run()
        self.assertTrue(summary["stopped_by_time"])
        self.assertEqual(summary["stop_reason"], "max_time")
        self.assertGreaterEqual(summary["pages"], 1)
        self.assertLess(summary["pages"], 15)

    def test_passive_checks_respect_deadline(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, max_pages=2)
        sc.crawl()
        self.assertTrue(sc.pages)
        sc.deadline = time.monotonic() - 1
        sc.check_headers()
        self.assertEqual(sc.findings, [])
        self.assertEqual(sc.stop_reason, "max_time")
        summary = sc.run()
        self.assertTrue(summary["stopped_by_time"])
        self.assertEqual(summary["findings"], [])

    def test_max_attack_time_skips_active_checks(self):
        sc = pigeon.Scanner(self.base, modules=["headers", "reflection"], delay=0,
                            max_pages=8, max_attack_time=1)
        # Deterministic clock: each call advances 10 seconds, so the 1 second
        # active-check deadline is clearly expired when active checks start.
        clock = itertools.count(1000.0, 10.0)
        with mock.patch.object(pigeon.time, "monotonic", side_effect=lambda: next(clock)):
            summary = sc.run()
        self.assertTrue(summary["stopped_by_time"])
        self.assertEqual(summary["stop_reason"], "max_attack_time")
        self.assertFalse([f for f in summary["findings"] if f["module"] == "reflection"])
        self.assertTrue([f for f in summary["findings"] if f["module"] == "headers"])
        marker_requests = [r for r in self.server.requests if "pgn" in r["path"]]
        self.assertEqual(marker_requests, [])

    # ------------------------------------------------------- H: TLS visible
    def test_tls_proxy_skip_is_visible(self):
        sc = pigeon.Scanner("https://scan.example.com/", modules=["tls"], delay=0,
                            proxy="http://127.0.0.1:8080")
        self.assertIsNone(sc.check_tls())
        self.assertTrue(any("proxy" in e for e in sc.module_errors))
        self.assertEqual(sc.findings, [])
        self.assertIn("skipped", sc.tls_status or "")

    def test_tls_connection_failure_is_visible(self):
        sc = pigeon.Scanner("https://127.0.0.1:1/", modules=["tls"], delay=0, timeout=0.3)
        self.assertIsNone(sc.check_tls())
        self.assertTrue(any(e.startswith("tls:") for e in sc.module_errors))
        self.assertFalse(any(f["title"].startswith("Old TLS") for f in sc.findings))

    # ------------------------------------------------- K: redaction
    def test_redaction_helpers(self):
        u = "http://example.com/a?q=1&token=SECRET123&sessionid=abc"
        r = pigeon.redact_url(u)
        self.assertNotIn("SECRET123", r)
        self.assertIn("token=***", r)
        self.assertIn("q=1", r)
        self.assertNotIn("sessionid=abc", r)
        self.assertEqual(pigeon.redact_url("http://example.com/a?q=1"),
                         "http://example.com/a?q=1")
        t = pigeon.redact_text("failed at http://x/a?token=SECRET123 password=hunter2")
        self.assertNotIn("SECRET123", t)
        self.assertNotIn("hunter2", t)
        t2 = pigeon.redact_text("SECRET_KEY=abc123 API_KEY: zzz999 X-Api-Key=key777")
        self.assertNotIn("abc123", t2)
        self.assertNotIn("zzz999", t2)
        self.assertNotIn("key777", t2)

    def test_backup_evidence_does_not_leak_file_content(self):
        _, summary = self.scan(modules=["backup"])
        env = [f for f in summary["findings"] if f["title"] == "Exposed file: .env"]
        self.assertEqual(len(env), 1)
        self.assertNotIn("SECRET_KEY=abc", env[0]["evidence"])
        for name, renderer in pigeon.RENDERERS.items():
            out = renderer(summary)
            self.assertNotIn("SECRET_KEY=abc", out, msg=name)

    def test_verbose_and_reports_redact_tokens(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "r.json")
            log = os.path.join(td, "l.log")
            target = self.base + "page2?token=TOPSECRET99&id=5"
            r = self.run_cli("-u", target, "-m", "headers", "--scope", "url",
                             "--level", "1", "--delay", "0", "-v",
                             "-f", "json", "-o", out, "--log", log)
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            with open(out, "r", encoding="utf-8") as fh:
                report = fh.read()
            with open(log, "r", encoding="utf-8") as fh:
                logtext = fh.read()
            self.assertNotIn("TOPSECRET99", r.stdout + r.stderr)
            self.assertNotIn("TOPSECRET99", report)
            self.assertNotIn("TOPSECRET99", logtext)
            self.assertIn("token=***", logtext)

    def test_cookie_value_not_in_report(self):
        _, summary = self.scan(modules=["cookies"])
        raw = pigeon.render_json(summary)
        self.assertNotIn("abc123", raw)
        self.assertTrue(any("Cookie" in f["title"] for f in summary["findings"]))

    # ------------------------------------------------------- L: CLI checks
    def test_cli_numeric_and_url_validation(self):
        bad_cases = [
            (["-u", self.base, "-t", "0"], "timeout"),
            (["-u", self.base, "-t", "-1"], "timeout"),
            (["-u", self.base, "--delay", "-1"], "delay"),
            (["-u", self.base, "--concurrency", "0"], "concurrency"),
            (["-u", self.base, "--concurrency", "99"], "concurrency"),
            (["-u", self.base, "--max-pages", "0"], "max-pages"),
            (["-u", self.base, "--max-params", "0"], "max-params"),
            (["-u", self.base, "--max-files-per-dir", "0"], "max-files-per-dir"),
            (["-u", self.base, "--max-time", "-1"], "max-time"),
            (["-u", self.base, "--max-attack-time", "-1"], "max-attack-time"),
            (["-u", self.base, "--max-links-per-page", "-1"], "max-links-per-page"),
            (["-u", self.base, "--depth", "-1"], "depth"),
            (["-u", "http://127.0.0.1:99999/"], "port"),
            (["-u", "http://127.0.0.1:abc/"], "port"),
            (["-u", "http://user:pass@127.0.0.1:8000/"], "userinfo"),
            (["-u", "http://127.0.0.1:8000/a b"], "url"),
            (["-u", self.base, "-H", "BadHeader"], "header"),
            (["-u", self.base, "-H", "X-Test: a\nInjected: 1"], "header"),
            (["-u", self.base, "-C", "a=b\nInjected: 1"], "cookie"),
            (["-u", self.base, "--proxy", "127.0.0.1:8080"], "proxy"),
            (["-u", self.base, "--proxy", "http://127.0.0.1:notaport"], "proxy"),
            (["-u", self.base, "--scope", "galaxy"], "scope"),
        ]
        for args, word in bad_cases:
            with self.subTest(args=args):
                r = self.run_cli(*args)
                self.assertEqual(r.returncode, 2, msg=r.stdout + r.stderr)
                self.assertIn(word, (r.stdout + r.stderr).lower())

    def test_cli_invalid_cookie_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "c.json")
            for content in ('{"a": "b\\nInjected: 1"}', '["not-an-object"]',
                            '{"a": {"nested": 1}}', '{not-json'):
                with self.subTest(content=content):
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write(content)
                    r = self.run_cli("-u", self.base, "--cookie-file", p, "--delay", "0",
                                     "--passive-only", "-m", "headers")
                    self.assertEqual(r.returncode, 2, msg=content + r.stdout + r.stderr)
                    self.assertIn("cookie", (r.stdout + r.stderr).lower())

    def test_cli_accepts_ipv6_loopback_target(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "r.json")
            r = self.run_cli("-u", "http://[::1]:1/", "-m", "headers", "--delay", "0",
                             "-t", "0.3", "--passive-only", "-f", "json", "-o", out)
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)

    # ---------------------------------------------------------------- CLI
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "pigeon.py")] + list(args),
                              capture_output=True, text=True, timeout=60)

    def test_cli_version_and_modules(self):
        r = self.run_cli("--version")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "Pigeon " + pigeon.VERSION)
        r = self.run_cli("--list-modules")
        self.assertEqual(r.returncode, 0)
        for m in ("headers", "tls", "tech", "api", "redirect", "sqlerror"):
            self.assertIn(m, r.stdout)

    def test_cli_guard_blocks_non_local(self):
        r = self.run_cli("-u", "http://example.com/")
        self.assertEqual(r.returncode, 2)
        self.assertIn("STOP", r.stdout)

    def test_cli_errors(self):
        r = self.run_cli("-u", "ftp://example.com/")
        self.assertEqual(r.returncode, 2)
        r = self.run_cli("-u", self.base, "-m", "nosuchmodule")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown module", r.stdout)
        r = self.run_cli("-u", self.base, "--resume", "definitely-missing.json")
        self.assertEqual(r.returncode, 2)
        r = self.run_cli("-u", self.base, "--proxy", "socks5://127.0.0.1:9050")
        self.assertEqual(r.returncode, 2)
        self.assertIn("SOCKS", r.stdout)
        r = self.run_cli("-u", self.base, "--cookie-file", "missing-cookie.json")
        self.assertEqual(r.returncode, 2)

    def test_cli_end_to_end_scan(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "report.html")
            log = os.path.join(td, "scan.log")
            sp = os.path.join(td, "state.json")
            r = self.run_cli("-u", self.base, "--delay", "0", "--max-pages", "8",
                             "--passive-only", "--level", "1", "-o", out,
                             "--log", log, "--session", sp, "--clean-session")
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertTrue(os.path.isfile(out))
            self.assertTrue(os.path.isfile(log))
            self.assertFalse(os.path.exists(sp))
            with open(out, "r", encoding="utf-8") as fh:
                html_text = fh.read()
            self.assertIn("Pigeon", html_text)
            self.assertNotIn("Open redirect", html_text)
            self.assertIn("Scan configuration", html_text)

    # ------------------------------------------- Part 4/5 extra regression tests
    def test_digest_auth_positive(self):
        sc = pigeon.Scanner(self.base + "digest/protected/", modules=["headers"],
                            delay=0, max_pages=1, digest_auth=("user", "pass"))
        sc.crawl()
        self.assertEqual(len(sc.pages), 1)
        self.assertEqual(sc.pages[0]["status"], 200)
        self.assertIn("Digest OK", sc.pages[0]["body"])

    def test_sitemap_discovery_in_scope_only(self):
        sc = pigeon.Scanner(self.base, modules=["headers"], delay=0, max_pages=20,
                            sitemap=True)
        sc.crawl()
        urls = [p["url"] for p in sc.pages]
        self.assertIn(self.base + "sitemap-only", urls)
        self.assertIn("/sitemap.xml", [r["path"] for r in self.server.requests])
        self.assertFalse(any("evil.example" in u for u in sc.visited))
        self.assertFalse(any("evil.example" in u for u, _ in sc.queue))

    def test_sql_baseline_suppresses_false_positive(self):
        _, summary = self.scan(modules=["sqlerror"], max_pages=20)
        sql = [f for f in summary["findings"] if f["module"] == "sqlerror"]
        self.assertTrue(sql)
        self.assertFalse(any("/always-sql" in f["url"] for f in sql))
        self.assertTrue(all(f["status"] == "Suspected" for f in sql))

    def test_html_encoded_reflection_not_reported(self):
        _, summary = self.scan(modules=["reflection"], max_pages=20)
        ref = [f for f in summary["findings"] if f["module"] == "reflection"]
        self.assertTrue(any(f["parameter"] == "q" for f in ref))
        self.assertFalse(any("/encoded" in f["url"] for f in ref))
        self.assertTrue(all(f["status"] == "Suspected" for f in ref))
        self.assertTrue(any("Context:" in f["evidence"] for f in ref))

    def test_csrf_form_with_token_field_not_reported(self):
        _, summary = self.scan(modules=["csrf"], max_pages=20)
        csrf = [f for f in summary["findings"] if f["module"] == "csrf"]
        self.assertEqual(len(csrf), 1)
        self.assertNotIn("/comment-token", csrf[0]["url"])

    def test_all_report_formats_no_secret_leak(self):
        target = self.base + "page2?token=TOPSECRET77&id=5"
        sc = pigeon.Scanner(target, modules=["headers"], delay=0, scope="url",
                            headers={"Authorization": "Basic dXNlcjpwYXNz",
                                     "X-Api-Key": "KEY12345"},
                            cookie="session=COOKIEVAL9")
        sc.crawl()
        sc.add_finding("headers", "Test finding", "Low", target,
                       "detail with http://x/?token=TOPSECRET77", "fix",
                       evidence="password=hunter2 cookie=COOKIEVAL9")
        summary = sc.summary()
        secrets = ("TOPSECRET77", "dXNlcjpwYXNz", "KEY12345", "COOKIEVAL9", "hunter2")
        for name, renderer in pigeon.RENDERERS.items():
            out = renderer(summary)
            for secret in secrets:
                self.assertNotIn(secret, out, msg="%s leaked %s" % (name, secret))

    def test_report_consistency_metadata(self):
        sc = pigeon.Scanner("http://127.0.0.1:1/", modules=["headers"], delay=0, timeout=0.2)
        summary = sc.run()
        summary["blocked_requests"].append({"url": "http://x/", "reason": "test-reason"})
        summary["errors"].append("mod-error-x")
        summary["stopped_by_time"] = True
        summary["stop_reason"] = "max_time"
        for name in ("html", "txt", "md", "xml", "json"):
            out = pigeon.RENDERERS[name](summary)
            self.assertIn("test-reason", out, msg=name)
            self.assertIn("max_time", out, msg=name)
        for name in ("html", "txt", "md", "xml"):
            out = pigeon.RENDERERS[name](summary)
            self.assertIn("mod-error-x", out, msg=name)
        csv_text = pigeon.render_csv(summary)
        self.assertIn("severity", csv_text.splitlines()[0])

    def test_duplicate_findings_are_deduplicated(self):
        sc, summary = self.scan(modules=["headers"])
        n = len(summary["findings"])
        self.assertGreater(n, 0)
        sc.add_finding("headers", "Missing Content-Security-Policy header", "Medium",
                       self.base, "duplicate detail", "fix")
        self.assertEqual(len(sc.findings), n)

    def test_tls_module_respects_scan_deadline(self):
        sc = pigeon.Scanner("https://127.0.0.1:1/", modules=["tls"], delay=0, timeout=1)
        sc.deadline = time.monotonic() - 0.01
        self.assertIsNone(sc.check_tls())
        self.assertEqual(sc.stop_reason, "max_time")
        self.assertIn("skipped", sc.tls_status or "")
        self.assertTrue(any("max_time" in e for e in sc.module_errors))

    def test_cli_more_validation(self):
        r = self.run_cli("-u", self.base, "--auth-password", "x")
        self.assertEqual(r.returncode, 2)
        self.assertIn("auth-user", r.stdout.lower())
        r = self.run_cli("-u", self.base, "--max-time", "nan")
        self.assertEqual(r.returncode, 2)
        self.assertIn("finite", r.stdout.lower())
        with tempfile.TemporaryDirectory() as td:
            r = self.run_cli("-u", self.base, "--session", td)
            self.assertEqual(r.returncode, 2)
            self.assertIn("directory", r.stdout.lower())
            r = self.run_cli("-u", self.base, "--session", os.path.join(td, "no_dir", "s.json"))
            self.assertEqual(r.returncode, 2)
            self.assertIn("does not exist", r.stdout.lower())


class MockedDnsTests(unittest.TestCase):
    """Redirect/IP gate tests with mocked DNS. No real network traffic."""

    TABLE = {
        "scan.example.com": "93.184.216.34",
        "internal.example.com": "10.5.5.5",
        "link.example.com": "169.254.169.254",
        "local.example.com": "127.0.0.1",
        "rebind.example.com": "10.9.9.9",
        "example.org": "93.184.216.35",
    }

    def fake_getaddrinfo(self, host, port, *args, **kwargs):
        ip = self.TABLE.get(host, "93.184.216.34")
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(fam, socket.SOCK_STREAM, 6, "", (ip, port or 80))]

    def run_redirect(self, location, base="http://scan.example.com/",
                     base_path="start", scope="domain"):
        calls = []

        def fake_http(url, method="GET", data=None, timeout=10, headers=None, opener=None):
            calls.append({"url": url,
                          "pin": getattr(pigeon._pin_state, "ip", None),
                          "headers": headers or {}})
            return 302, {"Location": location}, [], "", url

        sc = pigeon.Scanner(base, modules=["headers"], delay=0, scope=scope)
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo), \
                mock.patch("pigeon.http_request", side_effect=fake_http):
            result = sc.request(base + base_path)
        return sc, result, calls

    def test_dns_pin_public_address(self):
        calls = []

        def fake_http(url, method="GET", data=None, timeout=10, headers=None, opener=None):
            calls.append(getattr(pigeon._pin_state, "ip", None))
            return 200, {}, [], "<html>ok</html>", url

        sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain")
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo), \
                mock.patch("pigeon.http_request", side_effect=fake_http):
            status = sc.request("http://scan.example.com/page")[0]
        self.assertEqual(status, 200)
        self.assertEqual(calls, ["93.184.216.34"])
        self.assertEqual(sc.blocked_requests, [])

    def test_redirect_to_private_ip_blocked(self):
        sc, result, calls = self.run_redirect("http://internal.example.com/secret")
        self.assertIsNone(result[0])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["pin"], "93.184.216.34")
        self.assertIn("blocked non-public address 10.5.5.5", sc.blocked_requests[0]["reason"])

    def test_redirect_to_link_local_blocked(self):
        sc, result, calls = self.run_redirect("http://link.example.com/")
        self.assertIsNone(result[0])
        self.assertEqual(len(calls), 1)
        self.assertIn("169.254.169.254", sc.blocked_requests[0]["reason"])

    def test_redirect_to_loopback_hostname_blocked(self):
        sc, result, calls = self.run_redirect("http://local.example.com/")
        self.assertIsNone(result[0])
        self.assertEqual(len(calls), 1)
        self.assertIn("127.0.0.1", sc.blocked_requests[0]["reason"])

    def test_redirect_dns_rebinding_private_blocked(self):
        sc, result, calls = self.run_redirect("http://rebind.example.com/")
        self.assertIsNone(result[0])
        self.assertEqual(len(calls), 1)
        self.assertIn("10.9.9.9", sc.blocked_requests[0]["reason"])

    def test_redirect_to_literal_localhost_and_reserved_blocked(self):
        for location in ("http://localhost/", "http://127.0.0.1/",
                         "http://169.254.169.254/", "http://[::1]/"):
            with self.subTest(location=location):
                sc, result, calls = self.run_redirect(location)
                self.assertIsNone(result[0])
                self.assertEqual(len(calls), 1)
                self.assertTrue(sc.blocked_requests)

    def test_https_to_http_downgrade_blocked(self):
        calls = []

        def fake_http(url, method="GET", data=None, timeout=10, headers=None, opener=None):
            calls.append(url)
            return 302, {"Location": "http://scan.example.com/page"}, [], "", url

        sc = pigeon.Scanner("https://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain")
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo), \
                mock.patch("pigeon.http_request", side_effect=fake_http):
            status = sc.request("https://scan.example.com/start")[0]
        self.assertIsNone(status)
        self.assertEqual(len(calls), 1)
        self.assertIn("downgrade", sc.blocked_requests[0]["reason"])

    def test_dns_resolution_failure_blocked(self):
        def boom(host, port, *args, **kwargs):
            raise socket.gaierror("name not known")

        sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain")
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=boom), \
                mock.patch("pigeon.http_request", side_effect=AssertionError("must not send")):
            status = sc.request("http://scan.example.com/start")[0]
        self.assertIsNone(status)
        self.assertIn("DNS resolution failed", sc.blocked_requests[0]["reason"])

    # ---------------------------------------- private IP policy correction
    def test_private_base_blocked_without_opt_in_and_allowed_with_it(self):
        calls = []

        def fake_http(url, method="GET", data=None, timeout=10, headers=None, opener=None):
            calls.append(getattr(pigeon._pin_state, "ip", None))
            return 200, {}, [], "<html>ok</html>", url

        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo):
            sc = pigeon.Scanner("http://internal.example.com/", modules=["headers"],
                                delay=0, scope="domain")
            with mock.patch("pigeon.http_request", side_effect=fake_http):
                status = sc.request("http://internal.example.com/")[0]
            self.assertIsNone(status)
            self.assertEqual(calls, [])
            self.assertIn("blocked non-public address 10.5.5.5 (private)",
                          sc.blocked_requests[0]["reason"])
            self.assertIn("allow-private", sc.blocked_requests[0]["reason"])
            sc2 = pigeon.Scanner("http://internal.example.com/", modules=["headers"],
                                 delay=0, scope="domain", allow_private=True)
            with mock.patch("pigeon.http_request", side_effect=fake_http):
                status2 = sc2.request("http://internal.example.com/")[0]
            self.assertEqual(status2, 200)
            self.assertEqual(calls, ["10.5.5.5"])
            self.assertEqual(sc2.blocked_requests, [])

    def test_link_local_blocked_even_with_opt_in(self):
        sc = pigeon.Scanner("http://link.example.com/", modules=["headers"], delay=0,
                            scope="domain", allow_private=True)
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo):
            reason, pin = sc.authorize_request("http://link.example.com/")
        self.assertIsNone(pin)
        self.assertIn("169.254.169.254", reason)
        self.assertIn("linklocal", reason)

    def test_loopback_hostname_requires_explicit_opt_in(self):
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo):
            sc = pigeon.Scanner("http://local.example.com/", modules=["headers"],
                                delay=0, scope="domain")
            reason, pin = sc.authorize_request("http://local.example.com/")
            self.assertIsNone(pin)
            self.assertIn("127.0.0.1", reason)
            self.assertFalse(sc.base_is_local)
            sc2 = pigeon.Scanner("http://local.example.com/", modules=["headers"],
                                 delay=0, scope="domain", allow_private=True)
            reason2, pin2 = sc2.authorize_request("http://local.example.com/")
            self.assertIsNone(reason2)
            self.assertEqual(pin2, "127.0.0.1")
            sc3 = pigeon.Scanner("http://localhost:8000/", modules=["headers"], delay=0)
            self.assertTrue(sc3.base_is_local)

    def test_cross_host_private_stays_blocked_with_allow_private(self):
        sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain", allow_private=True)
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=self.fake_getaddrinfo):
            reason, pin = sc.authorize_request("http://internal.example.com/secret")
        self.assertIsNone(pin)
        self.assertIn("blocked non-public address", reason)
        self.assertIn("10.5.5.5", reason)

    def test_all_dns_answers_must_be_allowed(self):
        def mixed(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.5.5.5", port or 80))]

        sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain")
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=mixed), \
                mock.patch("pigeon.http_request", side_effect=AssertionError("must not send")):
            status = sc.request("http://scan.example.com/")[0]
        self.assertIsNone(status)
        self.assertIn("10.5.5.5", sc.blocked_requests[0]["reason"])

    def test_dns_rebinding_second_resolution_private_blocked(self):
        responses = [
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.9.9.9", 80))],
        ]
        calls = []

        def fake_http(url, method="GET", data=None, timeout=10, headers=None, opener=None):
            calls.append(url)
            return 200, {}, [], "<html>ok</html>", url

        sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                            scope="domain")
        with mock.patch("pigeon.socket.getaddrinfo", side_effect=responses), \
                mock.patch("pigeon.http_request", side_effect=fake_http):
            first = sc.request("http://scan.example.com/a")
            second = sc.request("http://scan.example.com/b")
        self.assertEqual(first[0], 200)
        self.assertIsNone(second[0])
        self.assertEqual(len(calls), 1)
        self.assertIn("10.9.9.9", sc.blocked_requests[0]["reason"])

    def test_http_proxy_positive_local(self):
        proxy = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        proxy.lock = threading.Lock()
        proxy.requests = []
        th = threading.Thread(target=proxy.serve_forever, daemon=True)
        th.start()
        real_gai = socket.getaddrinfo
        try:
            def fake_gai(host, port, *args, **kwargs):
                if host == "scan.example.com":
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                             ("93.184.216.34", port or 80))]
                return real_gai(host, port, *args, **kwargs)

            pport = proxy.server_address[1]
            sc = pigeon.Scanner("http://scan.example.com/", modules=["headers"], delay=0,
                                scope="domain", proxy="http://127.0.0.1:%d" % pport)
            with mock.patch("pigeon.socket.getaddrinfo", side_effect=fake_gai):
                status, _, _, body, _ = sc.request("http://scan.example.com/page")
            self.assertEqual(status, 200)
            self.assertIn("via proxy", body)
            self.assertEqual(len(proxy.requests), 1)
            self.assertIn("scan.example.com", proxy.requests[0]["path"])
            self.assertEqual(sc.blocked_requests, [])
        finally:
            proxy.shutdown()
            proxy.server_close()


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class TlsModuleTests(unittest.TestCase):
    def test_tls_module_self_signed_local(self):
        with tempfile.TemporaryDirectory() as td:
            cert = os.path.join(td, "cert.pem")
            key = os.path.join(td, "key.pem")
            r = subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key,
                 "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"],
                capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                self.skipTest("openssl could not create a test certificate")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(5)
            srv.settimeout(0.5)
            port = srv.getsockname()[1]
            stop = threading.Event()

            def serve():
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    try:
                        conn.settimeout(2)
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            try:
                                tls.recv(64)
                            except Exception:
                                pass
                    except Exception:
                        try:
                            conn.close()
                        except Exception:
                            pass

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                sc = pigeon.Scanner("https://127.0.0.1:%d/" % port, modules=["tls"],
                                    delay=0, timeout=1)
                self.assertIsNone(sc.check_tls())
                titles = [f["title"] for f in sc.findings]
                self.assertIn("TLS certificate could not be verified", titles)
                self.assertNotIn("Old TLS version negotiated", titles)
                self.assertIn("certificate verification failed", sc.tls_status or "")
                tls_f = [x for x in sc.findings if x["module"] == "tls"][0]
                self.assertEqual(tls_f["status"], "Suspected")
            finally:
                stop.set()
                try:
                    srv.close()
                except Exception:
                    pass
                th.join(timeout=2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
