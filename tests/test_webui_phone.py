"""
The config page on phones (Playwright, Chromium): the page never scrolls
sideways, tables scroll inside their own box, the reason for the disabled
Check and Apply buttons shows beside them, buttons are 40 px or taller, and an
empty Registrations table shows a short empty state. The page is the one the Go
test in internal/webui writes; sample data only, no server is started.

    python3 -m unittest tests/test_webui_phone.py

Skipped when Playwright, Chromium or the Go toolchain is missing, so the
harness job (which runs unittest discover) loads it without them.
"""

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

try:
    from playwright.sync_api import sync_playwright
except ImportError as e:  # pragma: no cover - depends on the test machine
    raise unittest.SkipTest(f"no browser test dependencies: {e}")

ROOT = pathlib.Path(__file__).resolve().parent.parent

SAMPLE_VIEW = {
    "peer_socket": {"listen": "10.0.0.1:5060", "advertise": "203.0.113.5:5060", "transport": "udp"},
    "lan_socket": {"listen": "192.168.1.10:5060", "advertise": "192.168.1.10:5060", "transport": "udp"},
    "peers": [],
    "rules": [
        {"name": "Sample route with a long name for the phone test", "number": "5550100",
         "to_host": "example.net", "from_user": "", "pool": "sample-pool", "target": "sample-target"},
        {"name": "Sample route B", "number": "5550101", "to_host": "192.0.2.10", "from_user": "",
         "pool": "", "target": "sample-target-b"},
    ],
    "pools": [],
    "registrations": [],
}


class WebuiPhone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("go") is None:
            raise unittest.SkipTest("needs the Go toolchain on PATH")
        cls.tmp = tempfile.mkdtemp(prefix="webui-page-")
        env = dict(os.environ, CALLSTORK_DUMP_PAGE=cls.tmp)
        subprocess.run(["go", "test", "-count=1", "-run", "TestPagePhoneFixes", "./internal/webui/"],
                       cwd=ROOT, env=env, check=True, capture_output=True, timeout=300)
        cls.page_path = pathlib.Path(cls.tmp) / "page.html"
        cls.pw = sync_playwright().start()
        try:
            cls.browser = cls.pw.chromium.launch()
        except Exception as e:  # no Chromium installed
            cls.pw.stop()
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest(f"no Chromium for the browser test: {e}")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "browser"):
            cls.browser.close()
            cls.pw.stop()
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def _open(self, width: int):
        page = self.browser.new_page(viewport={"width": width, "height": 900})
        page.goto(self.page_path.as_uri())
        self.addCleanup(page.close)
        return page

    @staticmethod
    def _sideways(page) -> int:
        return page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")

    def test_phone_page_and_tables_do_not_scroll_sideways(self):
        page = self._open(390)
        page.evaluate("show(%s)" % json.dumps(SAMPLE_VIEW))
        self.assertLessEqual(self._sideways(page), 0, "page scrolls sideways on a phone")
        wrapper = page.evaluate(
            "(() => { const t = document.querySelector('#view table'); const w = t.closest('.scroll');"
            " return w ? w.scrollWidth - w.clientWidth : -1; })()")
        self.assertNotEqual(wrapper, -1, "table is not in a scroll box")

    def test_controls_are_40px_or_taller_on_phone(self):
        page = self._open(390)
        for sel in ["#load", "#check", "#apply"]:
            height = page.locator(sel).bounding_box()["height"]
            self.assertGreaterEqual(height, 40, f"{sel} is {height}px tall")

    def test_reason_shows_beside_disabled_buttons_until_token_entered(self):
        page = self._open(390)
        hint = page.locator("#why")
        self.assertTrue(hint.is_visible())
        self.assertEqual(hint.inner_text(), "Enter the editor token to check or apply a draft.")
        self.assertTrue(page.locator("#check").is_disabled())
        page.fill("#editor-token", "sample-editor")
        self.assertTrue(hint.is_hidden())
        self.assertFalse(page.locator("#apply").is_disabled())

    def test_empty_registrations_has_an_empty_state(self):
        page = self._open(1100)
        page.evaluate("show(%s)" % json.dumps(SAMPLE_VIEW))
        self.assertTrue(page.get_by_text("No registrations yet. They appear here once a device signs in.").is_visible())

    def test_desktop_tables_still_show_their_columns(self):
        page = self._open(1100)
        page.evaluate("show(%s)" % json.dumps(SAMPLE_VIEW))
        self.assertEqual(page.locator("#view table thead th").first.inner_text(), "side")
        self.assertLessEqual(self._sideways(page), 0)


if __name__ == "__main__":
    unittest.main()
