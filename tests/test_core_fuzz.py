"""Mutation fuzzing: malformed data only ever raises ParseError, and rendered output stays safe and bounded."""

from __future__ import annotations

import os
import random
import time

import pytest

from minifilter_forced_access.core.errors import ParseError
from minifilter_forced_access.core.report import Report, analyze, markdown_report, plaintext_report
from minifilter_forced_access.core.sites import MAX_SITES, normalize_sites

ITERATIONS = 2500
#: Opt-in clock bound; the work and functional assertions run either way.
PERF = os.environ.get("MINIFILTER_FORCED_ACCESS_PERF") == "1"

_ATOMS = (
    0, 1, -1, 0x1, 0x400, 0x401, 0x100, 2 ** 31, 2 ** 64 - 1, -(2 ** 63),
    "0x1", "0x400", "1024", "not-a-number", "", "\n\t weird \x00",
    "C1\x85and\x9fseps\u2028and\u2029here",  # C1 controls + line/paragraph separators
    True, False, None, 1.5, 3.14, "irp_create", "fsctl", "internal", "unknown", "FltCreateFileEx",
    "x" * 500, [], {}, [0, 1], {"nested": 1},
)
_KEYS = ("addr", "api", "function", "function_name", "operation_flags", "attributes", "flag_args",
         "flags_resolved", "attributes_resolved", "name_origin_reach", "name_origin", "junk")


def _atom(rng):
    return rng.choice(_ATOMS)


def _value(rng, depth=0):
    choice = rng.random()
    if depth > 3 or choice < 0.55:
        return _atom(rng)
    if choice < 0.8:
        return [_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {str(rng.choice(_KEYS)): _value(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def _entry(rng):
    if rng.random() < 0.15:
        return _atom(rng)  # a non-mapping entry
    entry = {}
    for key in _KEYS:
        if rng.random() < 0.5:
            entry[key] = _value(rng)
    return entry


def _payload(rng):
    roll = rng.random()
    if roll < 0.1:
        return _atom(rng)  # not a mapping at all
    count = rng.randint(0, 6)
    payload = {"create_sites": [_entry(rng) for _ in range(count)]}
    if rng.random() < 0.3:
        payload["create_sites"] = _value(rng)  # sometimes not a list
    if rng.random() < 0.3:
        payload["registered_minifilter"] = _atom(rng)
    if rng.random() < 0.3:
        payload["filter_name"] = _atom(rng)
    return payload


def _check_rendering(text):
    assert len(text) < 8 * 1024 * 1024
    for line in text.split("\n"):
        for c in line:
            if c == "\t":
                continue
            point = ord(c)
            # No C0 control, DEL, C1 control, or line/paragraph separator survives
            # raw into a rendered line (they would break the Qt-rendered table).
            assert point >= 0x20 and point != 0x7F, repr(line)
            assert not (0x80 <= point <= 0x9F), repr(line)
            assert point not in (0x2028, 0x2029), repr(line)


def test_random_payloads_raise_only_parse_errors_and_render_safely():
    rng = random.Random(1234)
    produced = 0
    longest = 0.0
    for _ in range(ITERATIONS):
        payload = _payload(rng)
        started = time.process_time()
        try:
            report = analyze(payload)
        except ParseError:
            continue
        assert isinstance(report, Report)
        produced += 1
        markdown = markdown_report(report, "Title | with specials <>")
        plain = plaintext_report(report, "Title")
        longest = max(longest, time.process_time() - started)
        _check_rendering(markdown)
        _check_rendering(plain)
        assert report.to_dict()["site_count"] == len(report.findings)
        assert len(report.omissions) <= len(report.findings)
    assert produced > 100
    if PERF:
        assert longest < 2.0


def test_normalize_sites_is_robust_to_random_structures():
    rng = random.Random(99)
    succeeded = 0
    for _ in range(ITERATIONS):
        payload = _payload(rng)
        try:
            sites = normalize_sites(payload if isinstance(payload, dict) else {"create_sites": payload})
        except ParseError:
            continue
        succeeded += 1
        assert len(sites) <= MAX_SITES
        for site in sites:
            assert 0 <= site.addr < (1 << 64)
            assert site.name_origin in ("irp_create", "fsctl", "internal", "unknown")
    assert succeeded > 100
