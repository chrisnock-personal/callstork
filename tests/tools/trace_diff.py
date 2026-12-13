#!/usr/bin/env python3
"""Compare CallStork's SIP traces with the Kamailio reference traces (#35).

Both suites use the same harness, so the same scenario should produce the same
SIP message sequence. This tool normalises the run-specific values (branches,
tags, Call-ID, CSeq numbers, Content-Length, timestamps and the caller's
ephemeral port) and compares, message by message:

  * direction and recording endpoint (``SEND uac``, ``RECV pbx_a`` ...),
  * method and Request-URI, or the status code (reason phrases differ),
  * the number of Via headers and every Record-Route and Route header,
  * Contact, Max-Forwards and Retry-After.

Headers the reference and the product are allowed to differ in (Server,
User-Agent, Allow, ...) are not compared. ``lr=on`` and ``lr`` are treated as
the same loose-route parameter, as RFC 3261 defines them.

Usage:

    # after REF_MODE=single tests/run_ref_suite.sh out/kamailio
    python3 tests/tools/trace_diff.py --reference out/kamailio --leaf out/leaf

    # the committed reference captures, after run_leaf_suite.sh
    python3 tests/tools/trace_diff.py \\
        --reference traces/kamailio --leaf out/leaf-single

Exit status: 0 when every scenario with a reference trace matches, 1 when a
scenario differs, 2 on a usage or input error. A scenario the reference suite
never captured (product-only scenarios, or a capture missing for one mode) is
reported as SKIP, not as a failure.

A baseline of accepted differences can be given with ``--baseline FILE``: a
JSON object mapping scenario names to the reason their trace is allowed to
differ (for example a known bug, or a behaviour the reference does not model).
Scenarios in the baseline are reported as KNOWN instead of failing, so the
comparison still fails when a *new* scenario differs. A baseline entry whose
scenario now matches is reported as FIXED and fails: remove it from the file so
the improvement is locked in. An entry whose difference depends on scheduling
(one that some runs get in the reference's order) can be written as an object
instead of a string: ``{"reason": "...", "may_match": true}``. Such an entry
does not fail when the scenario starts matching.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

HEADER = re.compile(
    r"^=== \+\d+ ms \(unix \d+\) (SEND|RECV) \S+ (\S+) -> (\S+) "
    r"len=\d+ redacted=\S+ endpoint=(\S+)\s*$"
)

# Headers whose value is compared after normalisation. Via is compared by
# count only; its branch, rport and received values are run-specific.
COMPARED_HEADERS = (
    "record-route",
    "route",
    "contact",
    "max-forwards",
    "retry-after",
)


class Message:
    """One SEND/RECV block from a trace: its metadata line and SIP text."""

    def __init__(self, direction: str, src: str, dst: str, endpoint: str,
                 lines: list[str]) -> None:
        self.direction = direction
        self.src = src
        self.dst = dst
        self.endpoint = endpoint
        self.lines = lines

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @property
    def start_line(self) -> str:
        for line in self.lines:
            if line.strip():
                return line.strip()
        return ""


def parse_trace(path: Path) -> list[Message]:
    """Split a trace file into messages, dropping the timing header lines."""
    messages: list[Message] = []
    current: Message | None = None
    for line in path.read_text(errors="replace").splitlines():
        match = HEADER.match(line)
        if match:
            if current is not None:
                messages.append(current)
            direction, src, dst, endpoint = match.groups()
            current = Message(direction, src, dst, endpoint, [])
        elif current is not None:
            current.lines.append(line)
    if current is not None:
        messages.append(current)
    for message in messages:
        while message.lines and not message.lines[-1].strip():
            message.lines.pop()
    return messages


def caller_port(messages: list[Message]) -> str | None:
    """The caller's ephemeral port, taken from the first message it records."""
    for message in messages:
        if message.endpoint != "uac":
            continue
        address = message.src if message.direction == "SEND" else message.dst
        _, _, port = address.rpartition(":")
        if port:
            return port
    return None


def split_headers(lines: list[str]) -> tuple[str, list[tuple[str, str]]]:
    """Return the start line and lower-cased (name, value) headers."""
    start = ""
    headers: list[tuple[str, str]] = []
    started = False
    for line in lines:
        if not started:
            if line.strip():
                start = line.strip()
                started = True
            continue
        if not line.strip():
            break
        if line[:1] in " \t" and headers:
            name, value = headers[-1]
            headers[-1] = (name, value + " " + line.strip())
        elif ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip().lower(), value.strip()))
    return start, headers


def normalise_uri(uri: str, port: str | None) -> str:
    if port is None:
        return uri
    # The caller's port appears as :PORT in a URI and as =PORT in rport.
    return re.sub(rf"(?<=[:=]){re.escape(port)}\b", "PORT", uri)


def normalise_start_line(start: str, port: str | None) -> str:
    """Keep a request's method and URI, or a response's status code."""
    if start.startswith("SIP/2.0 "):
        code = start[len("SIP/2.0 "):].split(" ", 1)[0]
        return f"SIP/2.0 {code}"
    parts = start.split(" ", 2)
    if len(parts) == 3 and parts[2].startswith("SIP/2.0"):
        return f"{parts[0]} {normalise_uri(parts[1], port)} {parts[2]}"
    return start


def normalise_route(value: str, port: str | None) -> str:
    value = normalise_uri(value, port)
    # RFC 3261 defines ;lr and ;lr=on as the same loose-route marker.
    value = re.sub(r";lr=on\b", ";lr", value, flags=re.IGNORECASE)
    # A sip: URI without transport means UDP (RFC 3261 §19.1.1), so
    # ;transport=udp adds nothing. Keep transport=tcp and friends, which do
    # change the meaning.
    value = re.sub(r"(?i)(sips?:[^;>\s]*);transport=udp\b", r"\1", value)
    # #47: CallStork signs each Record-Route with a ;rrsig=<hex> parameter that
    # the Kamailio reference never sends. Leave it out of the comparison; the
    # signature itself is checked by the unit tests and the leaf-only
    # forged_in_dialog_reinvite scenario.
    value = re.sub(r";rrsig=[0-9A-Fa-f]+", "", value)
    return " ".join(value.split())


def fingerprint(message: Message, port: str | None) -> dict[str, str | int]:
    """The comparable, normalised view of one message."""
    start, headers = split_headers(message.lines)
    grouped: dict[str, list[str]] = {}
    for name, value in headers:
        grouped.setdefault(name, []).append(value)

    view: dict[str, str | int] = {
        "direction": message.direction,
        "endpoint": message.endpoint,
        "start": normalise_start_line(start, port),
        "vias": len(grouped.get("via", [])),
    }
    for name in COMPARED_HEADERS:
        values = grouped.get(name, [])
        if name in ("record-route", "route", "contact"):
            view[name] = " | ".join(normalise_route(v, port) for v in values)
        else:
            view[name] = " | ".join(values)
    return view


def render(view: dict[str, str | int]) -> str:
    """One readable line per message, used for the unified diff."""
    line = f"{view['direction']} {view['endpoint']}: {view['start']}"
    line += f"  vias={view['vias']}"
    for name in COMPARED_HEADERS:
        value = view[name]
        if value:
            line += f"  {name}={value}"
    return line


def compare_traces(reference: list[Message], leaf: list[Message]) -> list[str]:
    """Return a unified diff of the two normalised message sequences.

    Each side is normalised with its own caller port: the reference and leaf
    runs pick different ephemeral ports for the caller.
    """
    left = [render(fingerprint(m, caller_port(reference))) for m in reference]
    right = [render(fingerprint(m, caller_port(leaf))) for m in leaf]
    return list(difflib.unified_diff(
        left, right, fromfile="reference", tofile="leaf", lineterm="", n=2
    ))


def scenario_names(reference: Path, leaf: Path,
                   only: list[str] | None) -> list[str]:
    def names(directory: Path) -> set[str]:
        return {p.name[:-len(".sip.txt")] for p in directory.glob("*.sip.txt")}

    leaf_names = names(leaf)
    reference_names = names(reference)
    if only:
        wanted = set(only)
        missing = wanted - leaf_names
        if missing:
            raise SystemExit(
                f"no leaf trace for: {', '.join(sorted(missing))} in {leaf}")
        return sorted(wanted & reference_names)
    return sorted(leaf_names & reference_names)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reference", type=Path, required=True,
                        help="directory of reference <scenario>.sip.txt traces")
    parser.add_argument("--leaf", type=Path, required=True,
                        help="directory of CallStork <scenario>.sip.txt traces")
    parser.add_argument("--scenario", action="append", default=None,
                        metavar="NAME", help="compare only this scenario "
                        "(repeatable)")
    parser.add_argument("--misses-fail", action="store_true",
                        help="also fail when a leaf scenario has no reference "
                        "trace (product-only scenarios would then need to be "
                        "excluded)")
    parser.add_argument("--baseline", type=Path, default=None, metavar="FILE",
                        help="JSON object of scenario -> reason for accepted "
                        "differences")
    parser.add_argument("--show-known", action="store_true",
                        help="print the diff for a scenario in the baseline too")
    args = parser.parse_args(argv)

    for directory, label in ((args.reference, "--reference"),
                             (args.leaf, "--leaf")):
        if not directory.is_dir():
            print(f"{label}: not a directory: {directory}", file=sys.stderr)
            return 2

    baseline: dict[str, tuple[str, bool]] = {}
    if args.baseline is not None:
        try:
            loaded = json.loads(args.baseline.read_text())
        except (OSError, json.JSONDecodeError) as error:
            print(f"--baseline: {error}", file=sys.stderr)
            return 2
        bad = "--baseline: expected a JSON object of scenario -> reason, " \
              "or -> {reason, may_match}"
        if not isinstance(loaded, dict):
            print(bad, file=sys.stderr)
            return 2
        for name, value in loaded.items():
            if isinstance(value, str):
                baseline[name] = (value, False)
                continue
            if (isinstance(value, dict)
                    and set(value) <= {"reason", "may_match"}
                    and isinstance(value.get("reason"), str)
                    and isinstance(value.get("may_match", False), bool)):
                baseline[name] = (value["reason"], value.get("may_match", False))
                continue
            print(bad, file=sys.stderr)
            return 2

    names = scenario_names(args.reference, args.leaf, args.scenario)
    if not names:
        print("no scenario has traces in both directories", file=sys.stderr)
        return 2

    leaf_names = {p.name[:-len(".sip.txt")]
                  for p in args.leaf.glob("*.sip.txt")}
    if args.scenario:
        leaf_names &= set(args.scenario)
    reference_names = {p.name[:-len(".sip.txt")]
                       for p in args.reference.glob("*.sip.txt")}
    skipped = sorted(leaf_names - reference_names)
    stale = sorted(set(baseline) - set(names))

    matched, differed, known, fixed = 0, 0, 0, 0
    for name in names:
        reference_messages = parse_trace(args.reference / f"{name}.sip.txt")
        leaf_messages = parse_trace(args.leaf / f"{name}.sip.txt")
        diff = compare_traces(reference_messages, leaf_messages)
        if not diff:
            matched += 1
            if name in baseline:
                if baseline[name][1]:
                    print(f"MATCH {name} (accepted: may match on some runs)")
                else:
                    fixed += 1
                    print(f"FIXED {name} (now matches; remove it from the "
                          f"baseline)")
            else:
                print(f"MATCH {name} ({len(reference_messages)} messages)")
        elif name in baseline:
            known += 1
            print(f"KNOWN {name}: {baseline[name][0]}")
            if args.show_known:
                for line in diff:
                    print(f"  {line}")
        else:
            differed += 1
            print(f"DIFF {name} "
                  f"(reference {len(reference_messages)} messages, "
                  f"leaf {len(leaf_messages)})")
            for line in diff:
                print(f"  {line}")

    for name in skipped:
        print(f"SKIP {name} (no reference trace)")
    for name in stale:
        print(f"STALE {name} (in the baseline, but not compared)")
    if skipped and args.misses_fail:
        differed += len(skipped)

    print()
    print(f"{matched} matched, {differed} differed, {known} known, "
          f"{len(skipped)} skipped")
    if fixed or stale:
        print("the baseline is out of date: update it", file=sys.stderr)
    return 0 if not (differed or fixed or stale) else 1


if __name__ == "__main__":
    sys.exit(main())
