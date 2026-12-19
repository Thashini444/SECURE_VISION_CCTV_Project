"""Static checks of the frontend files: no secrets, no unsafe sinks, no external resources, no browser storage."""

import re
import unittest
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "src" / "securevision" / "ui_static"
FILES = sorted(p for p in STATIC.iterdir() if p.is_file())
JS = [p for p in FILES if p.suffix == ".js"]
HTML = [p for p in FILES if p.suffix == ".html"]


def text(path):
    return path.read_text(encoding="utf-8")


class StaticAssetTests(unittest.TestCase):
    def test_expected_files_exist(self):
        self.assertEqual({p.name for p in FILES}, {"login.html", "dashboard.html", "login.js", "app.js", "style.css"})

    def test_no_markup_injection_sinks(self):
        banned = (r"\binnerHTML\b", r"\bouterHTML\b", r"insertAdjacentHTML", r"document\.write", r"\beval\s*\(", r"new\s+Function",
                  r"setTimeout\s*\(\s*[\"']", r"setInterval\s*\(\s*[\"']", r"\bimportScripts\b", r"createContextualFragment",
                  r"DOMParser", r"\.srcdoc\b", r"javascript:")
        for path in JS + HTML:
            for pattern in banned:
                self.assertIsNone(re.search(pattern, text(path)), f"{path.name}: {pattern}")

    def test_untrusted_data_is_rendered_with_text_nodes_only(self):
        source = text(STATIC / "app.js")
        self.assertIn("textContent", source)
        self.assertIn("createTextNode", source)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
            self.assertNotIn(forbidden, source)

    def test_no_browser_storage_and_no_cookie_access(self):
        for path in JS + HTML:
            for needle in ("localStorage", "sessionStorage", "indexedDB", "document.cookie", "caches.", "openDatabase", "cookieStore"):
                self.assertNotIn(needle, text(path), f"{path.name}: {needle}")

    def test_no_external_urls_or_protocols(self):
        for path in FILES:
            content = text(path)
            self.assertIsNone(re.search(r"https?:", content), f"{path.name} mentions an http(s) URL")
            self.assertIsNone(re.search(r"(?<![\w-])//[\w.-]+\.\w{2,}", content), f"{path.name} has a protocol-relative URL")
            self.assertNotIn("@import", content)
            self.assertNotIn("@font-face", content)
            self.assertNotIn("url(", content)
            for scheme in ("ws:", "wss:", "ftp:", "data:", "blob:", "file:"):
                self.assertNotIn(scheme, content, f"{path.name}: {scheme}")

    def test_html_loads_only_same_origin_static_files(self):
        for path in HTML:
            content = text(path)
            refs = re.findall(r"""(?:src|href|action)\s*=\s*["']([^"']*)["']""", content)
            self.assertTrue(refs)
            for ref in refs:
                self.assertRegex(ref, r"^/static/(style\.css|login\.js|app\.js)$", f"{path.name}: {ref}")
            self.assertNotIn("<iframe", content.lower())
            self.assertNotIn("<object", content.lower())
            self.assertNotIn("<embed", content.lower())

    def test_no_inline_script_style_or_handlers(self):
        for path in HTML:
            content = text(path)
            for tag in re.findall(r"<script\b[^>]*>", content, flags=re.I):
                self.assertIn("src=", tag, f"{path.name}: inline script")
            for body in re.findall(r"<script\b[^>]*>(.*?)</script>", content, flags=re.I | re.S):
                self.assertEqual(body.strip(), "", f"{path.name}: script has inline code")
            self.assertIsNone(re.search(r"<style\b", content, flags=re.I), f"{path.name}: inline <style>")
            self.assertIsNone(re.search(r"\sstyle\s*=", content, flags=re.I), f"{path.name}: style attribute")
            self.assertIsNone(re.search(r"\son[a-z]+\s*=", content, flags=re.I), f"{path.name}: inline event handler")

    def test_no_credentials_or_token_values_in_frontend_files(self):
        for path in FILES:
            content = text(path)
            self.assertIsNone(re.search(r"svt_[0-9a-f]{4}", content), f"{path.name}: token-like value")
            self.assertIsNone(re.search(r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{40,}", content), f"{path.name}: long random-looking string")
            self.assertNotIn("Bearer", content)
            self.assertNotIn("Authorization", content)
            self.assertIsNone(re.search(r"(?i)(password|secret|api[_-]?key)\s*[:=]\s*[\"'][^\"']+[\"']", content), path.name)

    def test_login_form_does_not_invite_saving_the_secret(self):
        html = text(STATIC / "login.html")
        self.assertRegex(html, r'type="password"')
        self.assertIn('autocomplete="off"', html)
        self.assertIn('maxlength="128"', html)
        js = text(STATIC / "login.js")
        self.assertIn('input.value = ""', js)  # cleared as soon as it is submitted
        self.assertNotIn("location.search", js)
        self.assertNotIn("location.href", js)

    def test_token_never_placed_in_a_url(self):
        js = text(STATIC / "login.js")
        self.assertIn("JSON.stringify({ token: value })", js)
        self.assertNotIn("?token", js)
        self.assertIsNone(re.search(r"fetch\([^)]*\+\s*value", js))

    def test_state_changing_requests_carry_the_csrf_header(self):
        app = text(STATIC / "app.js")
        self.assertIn('"X-CSRF-Token"', app)
        self.assertEqual(len(re.findall(r'method:\s*"POST"', app)), 1)  # logout is the only write
        self.assertNotRegex(app, r'method:\s*"(PUT|PATCH|DELETE)"')

    def test_pages_carry_the_honesty_banner(self):
        for name in ("login.html", "dashboard.html"):
            content = " ".join(text(STATIC / name).split()).lower()
            for phrase in ("local only", "loopback", "without tls", "tcp reachability only", "no camera is verified operational", "read-only"):
                self.assertIn(phrase, content, f"{name}: {phrase}")

    def test_banner_describes_the_optional_rtsp_probe_honestly(self):
        for name in ("login.html", "dashboard.html"):
            content = " ".join(text(STATIC / name).split()).lower()
            for phrase in ("optional rtsp probe", "never decoded, stored or shown", "fake camera", "no camera is verified operational"):
                self.assertIn(phrase, content, f"{name}: {phrase}")
            self.assertNotIn("is operational", content.replace("verified operational", ""))

    def test_dashboard_labels_what_the_health_state_means_for_the_stream(self):
        app = text(STATIC / "app.js")
        self.assertIn("function streamCheck", app)
        self.assertIn('"valid frame received"', app)
        self.assertIn("Stream check", app)
        self.assertIn("Operational (valid frame received)", app)
        self.assertNotIn("Verified operational", app)  # the old label implied more than the check proves

    def test_background_refresh_does_not_extend_idle_time(self):
        app = text(STATIC / "app.js")
        self.assertEqual(app.count('"X-SV-Activity"'), 1)
        self.assertIn("noteActivity", app)
        refresh = app[app.index("window.setInterval(function () { if (!document.hidden)"):]
        self.assertNotIn("X-SV-Activity", refresh.split("\n")[0])

    def test_pages_are_utf8_and_small(self):
        for path in FILES:
            path.read_bytes().decode("utf-8")
            self.assertLess(path.stat().st_size, 20000, path.name)


if __name__ == "__main__":
    unittest.main()
