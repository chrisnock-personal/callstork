"""
The web UI in a real browser (Playwright, Chromium) against a callstork binary
built from this tree, on loopback, with a made-up config. One call is sent from
a fake caller to a fake PBX that answers busy, so the call list and ladder have
something real to show.

    python3 -m pytest tests/browser

Needs Go, pytest and Playwright with Chromium. Without the browser the test is
skipped, unless CALLSTORK_REQUIRE_BROWSER=1, which makes that a failure.
"""

import os
import pathlib
import re
import socket
import subprocess
import threading
import time

import pytest

REQUIRED = os.environ.get("CALLSTORK_REQUIRE_BROWSER") == "1"
try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:
    if REQUIRED:
        raise
    pytest.skip("needs Playwright", allow_module_level=True)

ROOT = pathlib.Path(__file__).resolve().parents[2]
VIEWER = "sample-viewer-token"
EDITOR = "sample-editor-token"
NUMBER = "447700900123"
MASKED = "•••••••••123"

CONFIG = """\
version: 1
listen:
  peer: {{ address: 127.0.0.1, port: {sip}, transport: udp }}
  lan:  {{ address: 127.0.0.1, port: {sip}, transport: udp }}
peers:
  - name: sample-caller
    allow: [127.0.0.0/8]
    match_field: request_uri_user
  - name: sample-trunk
    allow: [198.51.100.0/24]
    match_field: to_user
    register:
      registrar: sip:127.0.0.1:{registrar}
      username: 'sample'
      password_env: SAMPLE_PASSWORD
      expires: 600
rules:
  - name: sample-line
    match: {{ number: '^{number}$' }}
    action: {{ pool: sample-pool }}
pools:
  sample-pool:
    strategy: first-available
    members:
      - uri: 'sip:127.0.0.1:{pbx}'
"""


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(10)
    return s


def busy_pbx(sock):
    """Answer the first INVITE with 486."""
    while True:
        try:
            data, addr = sock.recvfrom(65535)
        except OSError:
            return
        lines = data.decode().split("\r\n")
        if not lines[0].startswith("INVITE "):
            continue
        keep = [l for l in lines if l.split(":")[0] in ("Via", "From", "Call-ID", "CSeq")]
        to = next(l for l in lines if l.startswith("To:"))
        reply = ["SIP/2.0 486 Busy Here", *keep, to + ";tag=samplepbx", "Content-Length: 0", "", ""]
        sock.sendto("\r\n".join(reply).encode(), addr)


def place_call(sip_port):
    with udp() as caller:
        me = caller.getsockname()[1]
        invite = [
            f"INVITE sip:{NUMBER}@127.0.0.1:{sip_port} SIP/2.0",
            f"Via: SIP/2.0/UDP 127.0.0.1:{me};branch=z9hG4bKsample1",
            "Max-Forwards: 70",
            "From: <sip:1000@127.0.0.1>;tag=samplecaller",
            f"To: <sip:{NUMBER}@127.0.0.1>",
            "Call-ID: sample-call@127.0.0.1",
            "CSeq: 1 INVITE",
            f"Contact: <sip:1000@127.0.0.1:{me}>",
            "Content-Length: 0",
            "",
            "",
        ]
        caller.sendto("\r\n".join(invite).encode(), ("127.0.0.1", sip_port))
        while True:
            status = caller.recvfrom(65535)[0].split(b"\r\n")[0]
            if not status.startswith(b"SIP/2.0 1"):
                assert status.startswith(b"SIP/2.0 486"), status
                return


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as error:
            if REQUIRED:
                raise
            pytest.skip(f"no Chromium: {error}")
        yield b
        b.close()


@pytest.fixture(scope="module")
def binary(tmp_path_factory):
    out = tmp_path_factory.mktemp("bin") / "callstork"
    subprocess.run(["go", "build", "-o", str(out), "./cmd/callstork"], cwd=ROOT, check=True, timeout=600)
    return out


def start(binary, args, env, web, log):
    """Start callstork and wait until it listens on SIP as well as the web port."""
    proc = subprocess.Popen([str(binary), *args], env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 20
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.2)
        log.seek(0)
        out = log.read()
        if "msg=listening " in out:
            time.sleep(0.3)
            if proc.poll() is None:
                socket.create_connection(("127.0.0.1", web), timeout=1).close()
                return proc
    proc.kill()
    proc.wait()
    log.seek(0)
    pytest.fail("callstork did not start:\n" + log.read())


@pytest.fixture
def leaf(binary, tmp_path):
    """A running callstork with its web UI; yields the UI address and config text."""
    pbx, registrar = udp(), udp()
    pbx.settimeout(None)  # startup can take longer than a socket timeout
    threading.Thread(target=busy_pbx, args=(pbx,), daemon=True).start()
    sip, web = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_STREAM)
    text = CONFIG.format(sip=sip, number=NUMBER, pbx=pbx.getsockname()[1],
                         registrar=registrar.getsockname()[1])
    path = tmp_path / "config.yaml"
    path.write_text(text)
    env = dict(os.environ, CALLSTORK_UI_TOKEN=VIEWER, CALLSTORK_UI_EDITOR_TOKEN=EDITOR,
               SAMPLE_PASSWORD="made-up")
    log = (tmp_path / "callstork.log").open("w+")
    proc = None
    try:
        proc = start(binary, ["run", "--web-listen", f"127.0.0.1:{web}", str(path)], env, web, log)
        place_call(sip)
        yield {"url": f"http://127.0.0.1:{web}/", "yaml": text, "sip": sip, "path": path}
    finally:
        if proc:
            proc.terminate()
            proc.wait(timeout=20)
        log.close()
        pbx.close()
        registrar.close()


@pytest.fixture
def page(browser):
    p = browser.new_page()
    p.set_default_timeout(10_000)
    errors = []
    p.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    p.on("pageerror", lambda e: errors.append(str(e)))
    p.expected_errors = []
    yield p
    p.close()
    assert [e for e in errors if not any(x in e for x in p.expected_errors)] == []


def section(page, heading):
    """The first table after an h2 in the live config view."""
    return page.locator(f'#view h2:text-is("{heading}") ~ *').locator("xpath=descendant-or-self::table").first


def sign_in(page, url, editor=False):
    page.goto(url)
    page.fill("#token", VIEWER)
    if editor:
        page.fill("#editor-token", EDITOR)
    page.click("#load")
    expect(page.locator("#view h2").first).to_have_text("Listeners")


def test_wrong_token_shows_nothing(leaf, page):
    page.expected_errors = ["401"]
    page.goto(leaf["url"])
    page.fill("#token", "not-the-token")
    with page.expect_response("**/api/v1/config") as response:
        page.click("#load")
    assert response.value.status == 401
    expect(page.get_by_text("sample-line")).to_have_count(0)


def test_viewer_sees_every_list_the_call_and_its_ladder(leaf, page):
    sign_in(page, leaf["url"])
    expect(section(page, "Listeners")).to_contain_text(f"127.0.0.1:{leaf['sip']}")
    expect(section(page, "Peers")).to_contain_text("sample-trunk")
    expect(section(page, "Rules in order")).to_contain_text("sample-line")
    expect(page.locator("#view h3")).to_contain_text("sample-pool")
    expect(section(page, "Pools")).to_contain_text("sip:127.0.0.1:")
    expect(section(page, "Registrations")).to_contain_text("sample-trunk")

    expect(page.locator("#calls")).to_contain_text(MASKED)
    expect(page.locator("#calls")).to_contain_text("rejected")
    page.locator("#calls button", has_text="sample-call").click()
    expect(page.locator("#ladder h3")).to_contain_text("sample-line")
    expect(page.locator("#ladder table")).to_contain_text("INVITE")
    expect(page.locator("#ladder table")).to_contain_text("SIP 486")

    expect(page.locator("#check")).to_be_disabled()
    expect(page.locator("#apply")).to_be_disabled()


def test_editor_checks_and_applies_and_history_records_it(leaf, page):
    sign_in(page, leaf["url"], editor=True)
    expect(page.locator("#yaml")).to_have_value(leaf["yaml"])

    page.fill("#yaml", leaf["yaml"].replace("pool: sample-pool", "pool: missing-pool"))
    page.click("#check")
    expect(page.locator("#diags")).to_contain_text("missing-pool")
    assert leaf["path"].read_text() == leaf["yaml"], "Check must not write the file"

    changed = leaf["yaml"].replace("sample-line", "sample-line-renamed")
    page.fill("#yaml", changed)
    page.click("#check")
    expect(page.locator("#diags")).not_to_contain_text("missing-pool")
    page.click("#apply")
    expect(page.locator("#history")).to_contain_text("applied")
    expect(section(page, "Rules in order")).to_contain_text("sample-line-renamed")
    assert leaf["path"].read_text() == changed

    # A listen port change needs a restart: refused, rolled back and recorded.
    page.expected_errors = ["500"]
    page.fill("#yaml", changed.replace(f"port: {leaf['sip']}", f"port: {free_port(socket.SOCK_DGRAM)}"))
    page.click("#apply")
    expect(page.locator("#diags")).to_contain_text("previous config restored")
    assert leaf["path"].read_text() == changed
    page.click("#load")
    expect(page.locator("#history")).to_contain_text("rolled back")


def apply(page, text):
    page.fill("#yaml", text)
    with page.expect_response("**/api/v1/config/versions"):
        page.click("#apply")


def test_saved_versions_diff_and_roll_back(leaf, page):
    sign_in(page, leaf["url"], editor=True)
    expect(page.locator("#versions")).to_contain_text("No saved versions yet")

    changed = leaf["yaml"].replace("sample-line", "sample-line-renamed")
    apply(page, changed)
    rows = page.locator("#versions tbody tr")
    expect(rows).to_have_count(2)
    expect(rows.first).to_contain_text("v2 (live)")
    expect(rows.first).to_contain_text("applied")
    expect(rows.nth(1)).to_contain_text("found on disk")

    page.get_by_role("button", name="Diff version 2").click()
    expect(page.locator("#diff h3")).to_have_text("Version 2 vs 1")
    expect(page.locator("#diff .down")).to_contain_text("name: sample-line")
    expect(page.locator("#diff .up")).to_contain_text("name: sample-line-renamed")

    page.click("#rollback")
    expect(page.locator("#diff")).to_have_text("Rolled back to version 1.")
    expect(rows).to_have_count(3)
    expect(rows.first).to_contain_text("restored v1")
    expect(page.locator("#yaml")).to_have_value(leaf["yaml"])
    expect(section(page, "Rules in order")).not_to_contain_text("renamed")
    assert leaf["path"].read_text() == leaf["yaml"]


def test_viewer_reads_a_masked_diff_and_cannot_roll_back(leaf, page):
    sign_in(page, leaf["url"], editor=True)
    apply(page, leaf["yaml"].replace("sample-line", "sample-line-renamed"))
    expect(page.locator("#versions tbody tr")).to_have_count(2)

    page.fill("#editor-token", "")
    page.click("#load")
    page.get_by_role("button", name="Diff version 1").click()
    expect(page.locator("#diff h3")).to_have_text("Version 1 (first saved)")
    expect(page.locator("#diff")).to_contain_text("•••••••••123")
    expect(page.locator("#diff")).not_to_contain_text(NUMBER)
    expect(page.locator("#rollback")).to_have_count(0)
    page.get_by_role("button", name="Diff version 2").click()
    expect(page.locator("#rollback")).to_be_disabled()


def test_viewer_sees_masked_numbers_everywhere(leaf, page):
    sign_in(page, leaf["url"])
    expect(page.locator("#yaml")).to_have_value(re.compile(MASKED))
    expect(page.locator("#yaml")).not_to_have_value(re.compile(NUMBER))
    expect(section(page, "Rules in order")).to_contain_text(MASKED)
    expect(page.locator("#calls")).to_contain_text(MASKED)
    page.locator("#calls button", has_text="sample-call").click()
    expect(page.locator("#ladder table")).to_contain_text("INVITE")
    expect(page.locator("body")).not_to_contain_text(NUMBER)


def test_editor_sees_full_numbers(leaf, page):
    sign_in(page, leaf["url"], editor=True)
    expect(page.locator("#yaml")).to_have_value(leaf["yaml"])
    expect(section(page, "Rules in order")).to_contain_text(NUMBER)
    expect(page.locator("#calls")).to_contain_text(NUMBER)


def test_editor_token_entered_after_loading_brings_the_full_source(leaf, page):
    sign_in(page, leaf["url"])
    expect(page.locator("#yaml")).to_have_value(re.compile(MASKED))
    page.fill("#editor-token", EDITOR)
    page.locator("#editor-token").blur()
    expect(page.locator("#yaml")).to_have_value(leaf["yaml"])


def test_masked_draft_is_not_applied(leaf, page):
    page.expected_errors = ["400"]
    sign_in(page, leaf["url"])
    expect(page.locator("#yaml")).to_have_value(re.compile(MASKED))
    page.fill("#yaml", page.input_value("#yaml") + "# edited\n")
    page.fill("#editor-token", EDITOR)
    page.click("#apply")
    expect(page.locator("#diags")).to_contain_text("masked numbers")
    assert leaf["path"].read_text() == leaf["yaml"]
