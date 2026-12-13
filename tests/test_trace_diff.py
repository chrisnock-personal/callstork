"""Unit tests for tests/tools/trace_diff.py (#35)."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from tools.trace_diff import (
    caller_port,
    compare_traces,
    fingerprint,
    main,
    normalise_route,
    parse_trace,
)

INVITE = """INVITE sip:447700900999@127.0.0.1:6060 SIP/2.0
Via: SIP/2.0/UDP 127.0.0.1:34230;branch=z9hG4bK3fabfa82776e;rport
Max-Forwards: 70
From: <sip:1000@127.0.0.1>;tag=d5b9e9aa1de8
To: <sip:447700900999@127.0.0.1>
Call-ID: 2ccb8b15acd0@127.0.0.1
CSeq: 1 INVITE
Contact: <sip:1000@127.0.0.1:34230>
Content-Type: application/sdp
Content-Length: 0"""

ANSWER = """SIP/2.0 200 OK
Via: SIP/2.0/UDP 127.0.0.1:34230;branch=z9hG4bK3fabfa82776e;rport
From: <sip:1000@127.0.0.1>;tag=d5b9e9aa1de8
To: <sip:447700900999@127.0.0.1>;tag=ec9f566cdb8a
Call-ID: 2ccb8b15acd0@127.0.0.1
CSeq: 1 INVITE
Record-Route: <sip:127.0.0.1:6060;lr=on>
Contact: <sip:pbx_a@127.0.0.1:5071>
Content-Length: 0"""


def block(direction, src, dst, endpoint, sip, unix=1795624229000):
    return (f"=== +00021 ms (unix {unix}) {direction} udp {src} -> {dst} "
            f"len=321 redacted=no endpoint={endpoint}\n{sip}\n")


def trace(*blocks):
    return "".join(blocks)


class ParseTests(unittest.TestCase):
    def write(self, text):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "case.sip.txt"
        path.write_text(text)
        return path

    def test_parse_splits_messages_and_drops_headers(self):
        path = self.write(trace(
            block("SEND", "127.0.0.1:34230", "127.0.0.1:6060", "uac", INVITE),
            block("RECV", "127.0.0.1:6060", "127.0.0.1:34230", "uac", ANSWER),
        ))
        messages = parse_trace(path)
        self.assertEqual(len(messages), 2)
        self.assertEqual(messages[0].direction, "SEND")
        self.assertEqual(messages[0].endpoint, "uac")
        self.assertEqual(messages[0].start_line,
                         "INVITE sip:447700900999@127.0.0.1:6060 SIP/2.0")
        self.assertNotIn("=== +00021", messages[0].text)
        self.assertEqual(messages[1].start_line, "SIP/2.0 200 OK")

    def test_empty_file(self):
        self.assertEqual(parse_trace(self.write("")), [])

    def test_caller_port_from_first_uac_message(self):
        path = self.write(trace(
            block("RECV", "127.0.0.1:6060", "127.0.0.1:34230", "uac", ANSWER),
        ))
        self.assertEqual(caller_port(parse_trace(path)), "34230")
        path = self.write(trace(
            block("SEND", "127.0.0.1:34231", "127.0.0.1:6060", "uac", INVITE),
        ))
        self.assertEqual(caller_port(parse_trace(path)), "34231")

    def test_no_caller_port_without_uac(self):
        path = self.write(trace(
            block("SEND", "127.0.0.1:5071", "127.0.0.1:6060", "pbx_a", ANSWER),
        ))
        self.assertEqual(caller_port(parse_trace(path)), None)


class NormaliseTests(unittest.TestCase):
    def view(self, sip, port="34230"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "m.sip.txt"
        path.write_text(block("SEND", "127.0.0.1:34230",
                              "127.0.0.1:6060", "uac", sip))
        return fingerprint(parse_trace(path)[0], port)

    def test_run_specific_values_are_ignored(self):
        changed = (INVITE
                   .replace("z9hG4bK3fabfa82776e", "z9hG4bKdeadbeef")
                   .replace("tag=d5b9e9aa1de8", "tag=000000000000")
                   .replace("2ccb8b15acd0", "ffffffffffff")
                   .replace("CSeq: 1 INVITE", "CSeq: 7 INVITE")
                   .replace("Content-Length: 0", "Content-Length: 123")
                   .replace(":34230", ":40000"))
        # The changed caller port is the one normalised for this view.
        self.assertEqual(self.view(INVITE), self.view(changed, port="40000"))

    def test_reason_phrase_is_ignored(self):
        self.assertEqual(
            self.view("SIP/2.0 100 trying -- your call is important to us"),
            self.view("SIP/2.0 100 Trying"),
        )

    def test_lr_on_and_lr_are_the_same(self):
        self.assertEqual(normalise_route("<sip:127.0.0.1:6060;lr=on>", None),
                         normalise_route("<sip:127.0.0.1:6060;lr>", None))

    def test_rrsig_is_left_out_of_the_comparison(self):
        # #47: the leaf's signed Record-Route matches the reference's unsigned one.
        self.assertEqual(
            normalise_route("<sip:127.0.0.1:6060;lr=on;rrsig=9f3ab0c1d2e3f405>", None),
            normalise_route("<sip:127.0.0.1:6060;lr=on>", None))

    def test_via_count_is_compared(self):
        two_vias = INVITE.replace(
            "Via: SIP/2.0/UDP 127.0.0.1:34230;branch=z9hG4bK3fabfa82776e;rport",
            "Via: SIP/2.0/UDP 127.0.0.1:6060;branch=z9hG4bKaaaa\n"
            "Via: SIP/2.0/UDP 127.0.0.1:34230;branch=z9hG4bKbbbb;rport")
        self.assertNotEqual(self.view(INVITE), self.view(two_vias))

    def test_method_and_uri_are_compared(self):
        self.assertNotEqual(
            self.view(INVITE),
            self.view(INVITE.replace("INVITE sip:", "OPTIONS sip:")),
        )
        self.assertNotEqual(
            self.view(INVITE),
            self.view(INVITE.replace("447700900999@127.0.0.1:6060",
                                     "447700900123@127.0.0.1:6060")),
        )

    def test_record_route_contact_and_retry_after_are_compared(self):
        base = self.view(ANSWER)
        self.assertNotEqual(base, self.view(
            ANSWER.replace("Record-Route: <sip:127.0.0.1:6060;lr=on>",
                           "Record-Route: <sip:127.0.0.1:6060;r2=on>")))
        self.assertNotEqual(base, self.view(
            ANSWER.replace("pbx_a@127.0.0.1:5071", "pbx_a@127.0.0.1:5072")))
        busy = ("SIP/2.0 503 Service Unavailable\n"
                "Max-Forwards: 70\n"
                "Retry-After: 30")
        self.assertNotEqual(self.view(busy), self.view(
            busy.replace("Retry-After: 30", "Retry-After: 60")))


class CompareTests(unittest.TestCase):
    def messages(self, text):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "m.sip.txt"
        path.write_text(text)
        return parse_trace(path)

    def test_identical_sequences_match(self):
        reference = self.messages(trace(
            block("SEND", "127.0.0.1:34230", "127.0.0.1:6060", "uac", INVITE),
            block("RECV", "127.0.0.1:6060", "127.0.0.1:34230", "uac", ANSWER),
        ))
        leaf = self.messages(trace(
            block("SEND", "127.0.0.1:41000", "127.0.0.1:6060", "uac",
                  INVITE.replace(":34230", ":41000")),
            block("RECV", "127.0.0.1:6060", "127.0.0.1:41000", "uac", ANSWER),
        ))
        self.assertEqual(compare_traces(reference, leaf), [])

    def test_extra_leaf_message_is_a_difference(self):
        reference = self.messages(trace(
            block("SEND", "127.0.0.1:34230", "127.0.0.1:6060", "uac", INVITE),
        ))
        leaf = self.messages(trace(
            block("SEND", "127.0.0.1:34230", "127.0.0.1:6060", "uac", INVITE),
            block("RECV", "127.0.0.1:6060", "127.0.0.1:34230", "uac", ANSWER),
        ))
        diff = compare_traces(reference, leaf)
        self.assertTrue(diff)
        self.assertTrue(any(line.startswith("+") for line in diff))
        self.assertFalse(any(line.startswith("-") and "INVITE" in line
                             for line in diff))

    def test_endpoint_difference_is_a_difference(self):
        reference = self.messages(trace(
            block("RECV", "127.0.0.1:6060", "127.0.0.1:5071", "pbx_a", INVITE),
        ))
        leaf = self.messages(trace(
            block("RECV", "127.0.0.1:6060", "127.0.0.1:5071", "pbx_b", INVITE),
        ))
        self.assertTrue(compare_traces(reference, leaf))


class CommandLineTests(unittest.TestCase):
    def run_main(self, reference, leaf, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(io.StringIO()):
            code = main(["--reference", str(reference),
                         "--leaf", str(leaf), *extra])
        return code, out.getvalue()

    def directory(self, **files):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name)
        for name, text in files.items():
            (path / f"{name}.sip.txt").write_text(text)
        return path

    def test_match_exits_zero(self):
        reference = self.directory(
            happy_path=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                             "uac", INVITE))
        leaf = self.directory(
            happy_path=block("SEND", "127.0.0.1:41000", "127.0.0.1:6060",
                             "uac", INVITE.replace(":34230", ":41000")))
        code, out = self.run_main(reference, leaf)
        self.assertEqual(code, 0, out)
        self.assertIn("MATCH happy_path", out)

    def test_difference_exits_one(self):
        reference = self.directory(
            happy_path=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                             "uac", INVITE))
        leaf = self.directory(
            happy_path=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                             "uac", INVITE.replace("INVITE sip:", "OPTIONS sip:")))
        code, out = self.run_main(reference, leaf)
        self.assertEqual(code, 1, out)
        self.assertIn("DIFF happy_path", out)

    def test_missing_reference_is_skipped_not_failed(self):
        reference = self.directory()
        leaf = self.directory(
            product_only=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                               "uac", INVITE))
        # No scenario is comparable at all, so this is a usage error.
        code, _ = self.run_main(reference, leaf)
        self.assertEqual(code, 2)
        code, out = self.run_main(reference, leaf, "--misses-fail")
        self.assertEqual(code, 2)

    def test_one_match_one_skip(self):
        reference = self.directory(
            happy_path=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                             "uac", INVITE))
        leaf = self.directory(
            happy_path=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                             "uac", INVITE),
            extra=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE))
        code, out = self.run_main(reference, leaf)
        self.assertEqual(code, 0, out)
        self.assertIn("SKIP extra (no reference trace)", out)

    def test_scenario_filter(self):
        reference = self.directory(
            one=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                      "uac", INVITE),
            two=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                      "uac", INVITE))
        leaf = self.directory(
            one=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                      "uac", INVITE.replace("INVITE sip:", "OPTIONS sip:")),
            two=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                      "uac", INVITE))
        code, out = self.run_main(reference, leaf, "--scenario", "two")
        self.assertEqual(code, 0, out)
        self.assertIn("MATCH two", out)
        self.assertNotIn("ONE", out.upper())
        code, out = self.run_main(reference, leaf, "--scenario", "one")
        self.assertEqual(code, 1, out)
        self.assertIn("DIFF one", out)

    def test_both_directories_are_required(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--reference", "/nope", "--leaf", "/nope"]), 2)

    def baseline(self, content):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "baseline.json"
        path.write_text(content)
        return path

    def test_baseline_accepts_a_known_difference(self):
        reference = self.directory(
            known=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE))
        leaf = self.directory(
            known=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE.replace("INVITE sip:", "OPTIONS sip:")))
        file = self.baseline('{"known": "the reason"}')
        code, out = self.run_main(reference, leaf, "--baseline", str(file))
        self.assertEqual(code, 0, out)
        self.assertIn("KNOWN known: the reason", out)

    def test_baseline_that_no_longer_differs_fails(self):
        reference = self.directory(
            known=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE))
        leaf = self.directory(
            known=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE))
        file = self.baseline('{"known": "the reason"}')
        code, out = self.run_main(reference, leaf, "--baseline", str(file))
        self.assertEqual(code, 1, out)
        self.assertIn("FIXED known", out)

    def test_baseline_that_may_match_does_not_fail(self):
        reference = self.directory(
            known=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE))
        leaf = self.directory(
            known=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                        "uac", INVITE))
        file = self.baseline(
            '{"known": {"reason": "the reason", "may_match": true}}')
        code, out = self.run_main(reference, leaf, "--baseline", str(file))
        self.assertEqual(code, 0, out)
        self.assertIn("MATCH known (accepted: may match on some runs)", out)

    def test_bad_baseline_is_a_usage_error(self):
        reference = self.directory(
            one=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                      "uac", INVITE))
        leaf = self.directory(
            one=block("SEND", "127.0.0.1:34230", "127.0.0.1:6060",
                      "uac", INVITE))
        for content in ("not json", '["a list"]',
                        '{"one": {"may_match": true}}',
                        '{"one": {"reason": "x", "may_match": "yes"}}',
                        '{"one": {"reason": "x", "extra": 1}}'):
            file = self.baseline(content)
            code, _ = self.run_main(reference, leaf, "--baseline", str(file))
            self.assertEqual(code, 2, content)


if __name__ == "__main__":
    unittest.main()
