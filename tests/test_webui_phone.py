"""
The config page on phones (Playwright, Chromium): the page never scrolls
sideways, tables scroll inside their own box, the reason for the disabled
Check and Apply buttons shows beside them, buttons are 40 px or taller, and an
empty Registrations table shows a short empty state. The page is the one the Go
test in internal/webui writes; sample data only, no server is started.

    python -m pytest tests/test_webui_phone.py
"""

import os
import pathlib
import shutil
import subprocess

import pytest

pytest.importorskip("playwright")
from playwright.sync_api import sync_playwright  # noqa: E402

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


@pytest.fixture(scope="module")
def page_path(tmp_path_factory):
    if shutil.which("go") is None:
        pytest.skip("needs the Go toolchain on PATH")
    out = tmp_path_factory.mktemp("page")
    env = dict(os.environ, CALLSTORK_DUMP_PAGE=str(out))
    subprocess.run(["go", "test", "-count=1", "-run", "TestPagePhoneFixes", "./internal/webui/"],
                   cwd=ROOT, env=env, check=True, capture_output=True, timeout=300)
    return out / "page.html"


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch()
        yield b
        b.close()


def _open(browser, width: int, path: pathlib.Path):
    page = browser.new_page(viewport={"width": width, "height": 900})
    page.goto(path.as_uri())
    return page


def _sideways(page) -> int:
    return page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")


def test_phone_page_and_tables_do_not_scroll_sideways(browser, page_path):
    page = _open(browser, 390, page_path)
    page.evaluate("show(%s)" % __import__("json").dumps(SAMPLE_VIEW))
    assert _sideways(page) <= 0, "page scrolls sideways on a phone"
    wrapper = page.evaluate(
        "(() => { const t = document.querySelector('#view table'); const w = t.closest('.scroll');"
        " return w ? w.scrollWidth - w.clientWidth : -1; })()")
    assert wrapper != -1, "table is not in a scroll box"
    page.close()


def test_controls_are_40px_or_taller_on_phone(browser, page_path):
    page = _open(browser, 390, page_path)
    for sel in ["#load", "#check", "#apply"]:
        height = page.locator(sel).bounding_box()["height"]
        assert height >= 40, f"{sel} is {height}px tall"
    page.close()


def test_reason_shows_beside_disabled_buttons_until_token_entered(browser, page_path):
    page = _open(browser, 390, page_path)
    hint = page.locator("#why")
    assert hint.is_visible()
    assert hint.inner_text() == "Enter the editor token to check or apply a draft."
    assert page.locator("#check").is_disabled()
    page.fill("#editor-token", "sample-editor")
    assert hint.is_hidden()
    assert not page.locator("#apply").is_disabled()
    page.close()


def test_empty_registrations_has_an_empty_state(browser, page_path):
    page = _open(browser, 1100, page_path)
    page.evaluate("show(%s)" % __import__("json").dumps(SAMPLE_VIEW))
    assert page.get_by_text("No registrations yet. They appear here once a device signs in.").is_visible()
    page.close()


def test_desktop_tables_still_show_their_columns(browser, page_path):
    page = _open(browser, 1100, page_path)
    page.evaluate("show(%s)" % __import__("json").dumps(SAMPLE_VIEW))
    assert page.locator("#view table thead th").first.inner_text() == "side"
    assert _sideways(page) <= 0
    page.close()
