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


_INT_TEXT_ATOMS = ("0x1", "  0x400  ", "1" * 127, "1" * 128, "1" * 129, "9" * 5000, "0x" + "f" * 200,
                   "-" + "1" * 300, "0b" + "1" * 64, "0o777", "1_000", "x" * 50, "")


def test_integer_text_mutations_raise_only_parse_errors():
    # Seeded mutations of integer text (inflated lengths, truncation, bit flips) over the integer fields
    # and the name_origin_guessed flag: only ParseError escapes and every accepted value fits 64 bits.
    rng = random.Random(4321)
    accepted = 0
    for _ in range(ITERATIONS):
        text = rng.choice(_INT_TEXT_ATOMS)
        roll = rng.random()
        if roll < 0.3:
            text = text * rng.randint(1, 40)
        elif roll < 0.5 and text:
            text = text[:rng.randint(0, len(text))]
        elif roll < 0.7 and text:
            index = rng.randrange(len(text))
            text = text[:index] + chr(ord(text[index]) ^ (1 << rng.randrange(7))) + text[index + 1:]
        entry = {rng.choice(("addr", "operation_flags", "attributes", "flag_args")): text,
                 "name_origin_guessed": rng.choice((True, False, "yes", "no", text, 0, 1))}
        try:
            sites = normalize_sites({"create_sites": [entry]})
        except ParseError:
            continue
        accepted += 1
        for site in sites:
            assert 0 <= site.addr < (1 << 64)
            assert all(0 <= value < (1 << 64) for value in site.operation_flags + site.attributes)
            assert isinstance(site.name_origin_guessed, bool)
    assert accepted > 100
