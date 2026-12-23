from __future__ import annotations

import pytest

from minifilter_forced_access.core.errors import LimitError, ParseError
from minifilter_forced_access.core.sites import (
    IO_FORCE_ACCESS_CHECK,
    MAX_FLAG_VALUES,
    MAX_SITES,
    MAX_TEXT,
    MAX_TOTAL_FLAG_VALUES,
    OBJ_FORCE_ACCESS_CHECK,
    canonical_api,
    canonical_origin,
    clip_text,
    coerce_str,
    first_present,
    is_control,
    normalize_sites,
)


def test_control_constants():
    assert IO_FORCE_ACCESS_CHECK == 0x001
    assert OBJ_FORCE_ACCESS_CHECK == 0x400


def test_canonical_api():
    assert canonical_api("FltCreateFileEx") == "FltCreateFileEx"
    assert canonical_api("fltcreatefileex2") == "FltCreateFileEx2"
    assert canonical_api("  IoCreateFileEx  ") == "IoCreateFileEx"
    assert canonical_api("NtCreateFile") == "unknown"
    assert canonical_api(None) == "unknown"
    assert canonical_api(123) == "unknown"


def test_canonical_origin():
    assert canonical_origin("irp_create") == "irp_create"
    assert canonical_origin("FSCTL") == "fsctl"
    assert canonical_origin("internal") == "internal"
    assert canonical_origin("mystery") == "unknown"
    assert canonical_origin(None) == "unknown"


def test_empty_and_missing_create_sites():
    assert normalize_sites({}) == []
    assert normalize_sites({"create_sites": None}) == []
    assert normalize_sites({"create_sites": []}) == []


def test_pooled_flag_args():
    [site] = normalize_sites({"create_sites": [{"addr": "0x1000", "api": "IoCreateFileEx",
                                                "flag_args": [0, 0x1], "name_origin_reach": "irp_create"}]})
    assert site.addr == 0x1000 and site.api == "IoCreateFileEx"
    assert site.operation_flags == (0, 1) and site.attributes == (0, 1) and site.pooled is True
    assert site.name_origin == "irp_create"


def test_separate_flag_and_attribute_pools():
    [site] = normalize_sites({"create_sites": [{"operation_flags": 0x1, "attributes": [0x400],
                                                "flags_resolved": True, "attributes_resolved": False}]})
    assert site.operation_flags == (1,) and site.attributes == (0x400,) and site.pooled is False
    assert site.flags_resolved is True and site.attributes_resolved is False


def test_function_name_sources_and_defaults():
    [a] = normalize_sites({"create_sites": [{"function": "MyPreCreate"}]})
    assert a.function == "MyPreCreate"
    [b] = normalize_sites({"create_sites": [{"function_name": "AltName"}]})
    assert b.function == "AltName"
    [c] = normalize_sites({"create_sites": [{}]})
    assert c.function == "" and c.api == "unknown" and c.name_origin == "unknown"
    # No supplied constant means the argument is not a resolved constant (A-A3).
    assert c.operation_flags == () and c.attributes == () and not c.flags_resolved and not c.attributes_resolved


def test_addr_masking_and_hex_strings():
    [site] = normalize_sites({"create_sites": [{"addr": -1}]})
    assert site.addr == (1 << 64) - 1
    [site2] = normalize_sites({"create_sites": [{"addr": "4096"}]})
    assert site2.addr == 4096


def test_text_control_chars_escaped_and_cut():
    [site] = normalize_sites({"create_sites": [{"function": "a\nb\x7fc"}]})
    assert site.function == "a\\x0ab\\x7fc"
    long = normalize_sites({"create_sites": [{"function": "x" * (MAX_TEXT + 50)}]})[0]
    assert long.function.endswith("...") and len(long.function) == MAX_TEXT + 3


def test_bool_coercion_variants():
    [site] = normalize_sites({"create_sites": [{"flags_resolved": 0, "attributes_resolved": "yes"}]})
    assert site.flags_resolved is False and site.attributes_resolved is True
    [site2] = normalize_sites({"create_sites": [{"flags_resolved": "off"}]})
    assert site2.flags_resolved is False


def test_non_integer_function_value_is_stringified():
    [site] = normalize_sites({"create_sites": [{"function": 12345}]})
    assert site.function == "12345"


def test_malformed_inputs_raise_parse_error():
    with pytest.raises(ParseError):
        normalize_sites(["not", "a", "mapping"])
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": "oops"})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [42]})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"addr": "not-a-number"}]})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"addr": 1.5}]})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"addr": True}]})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"flag_args": ["bad"]}]})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"flags_resolved": "maybe"}]})
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"flags_resolved": 1.0}]})


def test_hard_caps_raise_limit_error():
    with pytest.raises(LimitError):
        normalize_sites({"create_sites": [{}] * (MAX_SITES + 1)})
    with pytest.raises(LimitError):
        normalize_sites({"create_sites": [{"flag_args": [0] * (MAX_FLAG_VALUES + 1)}]})


def test_pooled_only_when_both_separate_pools_absent():
    # flag_args is ignored when operation_flags is given explicitly
    [site] = normalize_sites({"create_sites": [{"operation_flags": [0x1], "flag_args": [0x400]}]})
    assert site.operation_flags == (1,) and site.attributes == () and site.pooled is False


def test_aggregate_flag_value_cap_raises_limit_error():
    # Each per-field cap is satisfied, but the aggregate across sites is bounded too.
    per_site = MAX_FLAG_VALUES  # within the per-field cap
    site_count = MAX_TOTAL_FLAG_VALUES // per_site + 2
    payload = {"create_sites": [{"operation_flags": list(range(per_site))} for _ in range(site_count)]}
    with pytest.raises(LimitError):
        normalize_sites(payload)


def test_coerce_str_wraps_a_raising_dunder_str():
    class Boom:
        def __str__(self):
            raise RuntimeError("boom")

    assert coerce_str("already") == "already"
    assert coerce_str(123) == "123"
    with pytest.raises(ParseError):
        coerce_str(Boom())
    with pytest.raises(ParseError):
        normalize_sites({"create_sites": [{"function": Boom()}]})


def test_coerce_str_passes_a_parse_error_through_unwrapped():
    class Raises:
        def __str__(self):
            raise ParseError("inner")

    with pytest.raises(ParseError) as exc:
        coerce_str(Raises())
    assert "inner" in str(exc.value)


def test_is_control_covers_c1_and_separators():
    for point in (0x00, 0x1F, 0x7F, 0x80, 0x85, 0x9F, 0x2028, 0x2029):
        assert is_control(point), hex(point)
    for point in (0x20, 0x41, 0x7E, 0xA0, 0x2027, 0x202A):
        assert not is_control(point), hex(point)


def test_clip_text_escapes_c1_separators_and_reports_dropped():
    text, dropped = clip_text("Pre\u2028Create\x85End")
    assert dropped == 0 and "\u2028" not in text and "\x85" not in text
    assert "\\x2028" in text and "\\x85" in text
    clipped, dropped = clip_text("x" * (MAX_TEXT + 50))
    assert clipped.endswith("...") and len(clipped) == MAX_TEXT + 3 and dropped == 50
    # The clip never cuts inside an escape it produced.
    whole, dropped = clip_text("A" * 254 + "\x01" * 10)
    assert whole[:-3] == "A" * 254 and dropped == 10


def test_resolved_defaults_follow_the_supplied_values():
    # Regression (A-A3): a missing *_resolved key defaults to whether a value was given.
    [only_flags] = normalize_sites({"create_sites": [{"operation_flags": [0]}]})
    assert only_flags.flags_resolved and not only_flags.attributes_resolved
    [only_attrs] = normalize_sites({"create_sites": [{"attributes": [0]}]})
    assert not only_attrs.flags_resolved and only_attrs.attributes_resolved
    [empty_lists] = normalize_sites({"create_sites": [{"operation_flags": [], "attributes": []}]})
    assert not empty_lists.flags_resolved and not empty_lists.attributes_resolved
    [pooled] = normalize_sites({"create_sites": [{"flag_args": [0]}]})
    assert pooled.pooled and pooled.flags_resolved and pooled.attributes_resolved
    # An explicit caller value still wins.
    [explicit] = normalize_sites({"create_sites": [{"flags_resolved": True, "attributes_resolved": "yes"}]})
    assert explicit.flags_resolved and explicit.attributes_resolved


def test_mixed_flag_args_are_counted_not_silently_dropped():
    # Regression (A-A4): flag_args beside operation_flags/attributes is recorded as ignored.
    [a] = normalize_sites({"create_sites": [{"operation_flags": [0x1], "flag_args": [0x400, 0x2]}]})
    assert a.ignored_flag_args == 2 and not a.pooled
    [b] = normalize_sites({"create_sites": [{"attributes": [0x400], "flag_args": 7}]})
    assert b.ignored_flag_args == 1
    [c] = normalize_sites({"create_sites": [{"operation_flags": [0x1]}]})
    assert c.ignored_flag_args == 0


class _RaisingTruth:
    """An object whose truth test raises (e.g. an array-like or an orchestrator proxy)."""

    def __bool__(self):
        raise RuntimeError("ambiguous truth value")

    def __len__(self):
        raise RuntimeError("no length")

    def __str__(self):
        return "Proxy"


def test_field_fallbacks_never_test_truthiness():
    # Regression (A-A5): a raising __bool__/__len__ must not escape the core.
    [a] = normalize_sites({"create_sites": [{"function": _RaisingTruth(), "name_origin_reach": _RaisingTruth()}]})
    assert a.function == "Proxy" and a.name_origin == "unknown"
    # Empty strings and None still fall through to the alternate key.
    [b] = normalize_sites({"create_sites": [{"function": "", "function_name": "Alt", "name_origin_reach": None,
                                             "name_origin": "fsctl"}]})
    assert b.function == "Alt" and b.name_origin == "fsctl"
    assert first_present({"x": "", "y": None}, "x", "y") is None
    assert first_present({"x": 0}, "x") == 0


def test_sites_annotations_resolve():
    # Regression (A-A6): Optional is imported, so the annotations evaluate.
    import typing

    from minifilter_forced_access.core import sites as sites_module

    assert typing.get_type_hints(sites_module.coerce_str)["where"] == typing.Optional[str]
    assert typing.get_type_hints(sites_module.clip_text)["where"] == typing.Optional[str]


def test_integer_text_length_is_capped():
    # Regression (audit A8): int(text, 0) is quadratic on CPython 3.10.0 to 3.10.6 (no digit limit),
    # so overlong integer text is rejected before it is parsed.
    from minifilter_forced_access.core.sites import MAX_INT_TEXT

    assert MAX_INT_TEXT >= 20
    longest = "1" * MAX_INT_TEXT
    [site] = normalize_sites({"create_sites": [{"addr": longest}]})
    assert site.addr == int(longest) & ((1 << 64) - 1)
    padded = "  0x10  " + " " * MAX_INT_TEXT
    assert normalize_sites({"create_sites": [{"addr": padded}]})[0].addr == 0x10
    for text in ("1" * (MAX_INT_TEXT + 1), "9" * 100_000, "0x" + "f" * MAX_INT_TEXT):
        with pytest.raises(ParseError, match="exceeds the limit"):
            normalize_sites({"create_sites": [{"addr": text}]})
        with pytest.raises(ParseError, match="exceeds the limit"):
            normalize_sites({"create_sites": [{"operation_flags": [text]}]})


def test_name_origin_guessed_is_parsed_and_defaults_false():
    plain, guessed, worded = normalize_sites({"create_sites": [
        {"name_origin_reach": "irp_create"},
        {"name_origin_reach": "irp_create", "name_origin_guessed": True},
        {"name_origin_reach": "fsctl", "name_origin_guessed": "yes"},
    ]})
    assert plain.name_origin_guessed is False
    assert guessed.name_origin_guessed is True and worded.name_origin_guessed is True
    with pytest.raises(ParseError, match="name_origin_guessed"):
        normalize_sites({"create_sites": [{"name_origin_guessed": "maybe"}]})


def test_integer_cap_counts_only_significant_characters():
    # Regression: legal separated or zero-padded literals longer than MAX_INT_TEXT were rejected.
    from minifilter_forced_access.core.sites import MAX_INT_TEXT

    separated = "0b" + "_".join("1" * 64)
    assert len(separated) > MAX_INT_TEXT
    assert normalize_sites({"create_sites": [{"addr": separated}]})[0].addr == (1 << 64) - 1
    padded = "0x" + "0" * 500 + "1"
    assert normalize_sites({"create_sites": [{"operation_flags": [padded]}]})[0].operation_flags == (1,)
    assert normalize_sites({"create_sites": [{"addr": "-0x" + "0_" * 200 + "2"}]})[0].addr == (1 << 64) - 2
    assert normalize_sites({"create_sites": [{"addr": "0" * 300}]})[0].addr == 0
    assert normalize_sites({"create_sites": [{"addr": "0x" + "0" * 300}]})[0].addr == 0
    for text in ("1_" * 200 + "1", "0x" + "0" * 50 + "f" * (MAX_INT_TEXT - 1), "+" + "9" * MAX_INT_TEXT):
        with pytest.raises(ParseError, match="exceeds the limit"):
            normalize_sites({"create_sites": [{"addr": text}]})
