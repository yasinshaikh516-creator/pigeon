#!/usr/bin/env python3
"""Automated tests for Pigeon. Run: python -m unittest discover -s tests -v

All security tests run against a local test server on 127.0.0.1 only.
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
