from __future__ import annotations

import pytest

from minifilter_forced_access.core import report as report_module
from minifilter_forced_access.core.errors import ParseError
from minifilter_forced_access.core.report import (
    TOOL,
    analyze,
    json_report,
    markdown_report,
    md_escape,
    plaintext_report,
)


def data(*sites, **top):
    payload = {"create_sites": list(sites)}
    payload.update(top)
    return payload


def omission_site(addr=0x1000, origin="irp_create"):
    # A fully resolved omission: both arguments were read as constants and neither
    # carries a forced-access-check bit. Modelled with the two arguments supplied
    # separately (not a pooled flag_args list, which is treated as unresolved).
    return {"addr": addr, "api": "IoCreateFileEx", "function": "PreCreate",
            "operation_flags": [0], "attributes": [0], "flags_resolved": True,
            "attributes_resolved": True, "name_origin_reach": origin}


def enforced_site(addr=0x2000):
    return {"addr": addr, "api": "FltCreateFileEx", "operation_flags": [0x1], "attributes": [0],
            "flags_resolved": True, "attributes_resolved": True, "name_origin_reach": "internal"}


def test_analyze_requires_a_mapping():
    with pytest.raises(ParseError):
        analyze(["nope"])


def test_empty_report():
    report = analyze(data())
    assert report.empty and report.findings == [] and report.omissions == []
    assert "No mini-filter re-open call sites" in markdown_report(report, "t")
    assert "No mini-filter re-open call sites" in plaintext_report(report, "t")


def test_omission_and_enforced_mix():
    report = analyze(data(omission_site(), enforced_site(), filter_name="cldflt.sys"))
    assert len(report.findings) == 2 and len(report.omissions) == 1
    assert not report.empty and report.filter_name == "cldflt.sys"
    counts = report.severity_counts()
    assert counts == {"high": 1}
    ranked = report.ranked_omissions()
    assert [f.addr for f in ranked] == [0x1000]


def test_ranked_omissions_sort_by_severity_then_address():
    report = analyze(data(
        omission_site(addr=0x30, origin="internal"),   # low
        omission_site(addr=0x20, origin="irp_create"),  # high
        omission_site(addr=0x10, origin="unknown"),     # medium
    ))
    order = [(f.severity, f.addr) for f in report.ranked_omissions()]
    assert order == [("high", 0x20), ("medium", 0x10), ("low", 0x30)]


def test_to_dict_shape():
    report = analyze(data(omission_site(), enforced_site()))
    out = report.to_dict()
    assert out["tool"] == TOOL and out["format"] == 1
    assert out["site_count"] == 2 and out["omission_count"] == 1
    assert out["severity_counts"] == {"high": 1}
    assert len(out["sites"]) == 2 and len(out["omissions"]) == 1
    row = out["omissions"][0]
    assert row["address"] == 0x1000 and row["api"] == "IoCreateFileEx"
    assert row["io_force_access_check"] is False and row["obj_force_access_check"] is False
    assert row["omits_both"] is True and row["attacker_influenced"] is True
    assert json_report(report) == out


def test_registered_minifilter_false_adds_a_warning():
    report = analyze(data(omission_site(), registered_minifilter=False))
    assert report.registered_minifilter is False
    assert any("not a registered mini-filter" in w for w in report.warnings)
    assert "not a registered mini-filter" in markdown_report(report, "t")
    assert "Warnings:" in plaintext_report(report, "t")


def test_registered_minifilter_truthy_is_coerced():
    assert analyze(data(omission_site(), registered_minifilter=1)).registered_minifilter is True
    assert analyze(data(omission_site(), registered_minifilter=True)).registered_minifilter is True
    assert analyze(data(omission_site())).registered_minifilter is None


def test_filter_name_falls_back_to_filter_key():
    assert analyze(data(filter="fltname")).filter_name == "fltname"
    assert analyze(data()).filter_name == ""


def test_markdown_lists_both_tables_and_severity_counts():
    report = analyze(data(omission_site(), enforced_site(), filter_name="d.sys"))
    text = markdown_report(report, "Title")
    assert "# Title" in text
    assert "## Forced-access-check omissions" in text and "## All analysed re-opens" in text
    assert "Omissions by severity: high: 1" in text
    # the control summary is Markdown-escaped in the table (underscores are escaped)
    assert "IO\\_FORCE\\_ACCESS\\_CHECK set in the operation flags" in text  # enforced site
    assert "neither control set" in text  # the omission site control summary


def test_plaintext_lists_omissions_with_rationale():
    report = analyze(data(omission_site()))
    text = plaintext_report(report, "Title")
    assert "Forced-access-check omissions:" in text
    assert "0x1000" in text and "[high]" in text and "CVE-2020-17136" in text


def test_all_enforced_summary_line():
    report = analyze(data(enforced_site()))
    assert "all set a forced-access-check control" in markdown_report(report, "t")
    assert report.severity_counts() == {}


def test_rendered_rows_are_capped_with_an_at_least_note(monkeypatch):
    monkeypatch.setattr(report_module, "MAX_RENDERED_ROWS", 2)
    sites = [omission_site(addr=0x100 + i) for i in range(5)]
    report = analyze(data(*sites))
    text = markdown_report(report, "t")
    assert "and at least 3 more omission sites" in text
    assert "and at least 3 more re-open sites" in text
    plain = plaintext_report(report, "t")
    assert "and at least 3 more omission sites" in plain


def test_md_escape_handles_special_and_control_characters():
    assert md_escape("a|b`c") == "a\\|b\\`c"
    assert md_escape("x\ny") == "x\\x0ay"
    assert md_escape("plain") == "plain"


def test_pooled_flag_args_are_not_cleared_as_a_false_negative():
    # Regression: a genuine re-open that sets neither forced-access-check control
    # but whose pooled constants happen to contain 0x1 (FILE_OPEN disposition)
    # and 0x400 (a CreateOptions / attributes bit) must not be classified as
    # having both controls set and silently dropped from the omission report.
    report = analyze(data({
        "addr": "0x1400", "api": "IoCreateFileEx", "function": "ReopenCallerPath",
        "flag_args": [0x80000000, 0x1, 0x3, 0x420], "flags_resolved": True,
        "attributes_resolved": False, "name_origin_reach": "irp_create",
    }))
    assert report.to_dict()["omission_count"] == 1
    finding = report.omissions[0]
    assert finding.omitted and finding.io_force is False and finding.obj_force is False
    assert finding.attacker_influenced and finding.severity == "medium"


def test_c1_controls_and_line_separators_are_escaped():
    # Regression: the C1 block (NEL 0x85, 0x9F) and the Unicode line/paragraph
    # separators (U+2028/U+2029) must not survive raw into the rendered reports,
    # where Qt rich text would treat them as line breaks and split a table row.
    report = analyze(data({
        "addr": 16, "api": "IoCreateFileEx", "operation_flags": [0], "attributes": [0],
        "name_origin_reach": "irp_create", "function": "Pre\u2028Create\u2029End\x85\x9f",
    }))
    for rendered in (markdown_report(report, "T"), plaintext_report(report, "T")):
        for point in (0x2028, 0x2029, 0x85, 0x9F):
            assert chr(point) not in rendered
    assert md_escape("a\u2028b\x85") == "a\\x2028b\\x85"


def test_reports_accept_a_non_string_title():
    # Regression: plaintext_report must coerce a non-string title like markdown_report,
    # not raise a bare TypeError from len(title).
    report = analyze(data())
    assert plaintext_report(report, None).startswith("None")
    assert plaintext_report(report, 123).startswith("123")
    assert markdown_report(report, None).startswith("# None")


def test_raising_str_and_bool_surface_as_parse_error():
    # Regression: the error contract promises only ParseError escapes the core.
    class BoomStr:
        def __str__(self):
            raise RuntimeError("boom-str")

    class BoomBool:
        def __bool__(self):
            raise RuntimeError("boom-bool")

    with pytest.raises(ParseError):
        analyze(data({"function": BoomStr()}))
    with pytest.raises(ParseError):
        analyze(data(registered_minifilter=BoomBool()))


def test_registered_minifilter_passes_a_parse_error_through_unwrapped():
    class RaisesBool:
        def __bool__(self):
            raise ParseError("inner-bool")

    with pytest.raises(ParseError) as exc:
        analyze(data(registered_minifilter=RaisesBool()))
    assert "inner-bool" in str(exc.value)


def test_filter_name_truncation_is_reported_not_silent():
    # Regression: HARD RULE 4, no silent truncation.
    report = analyze(data(filter_name="N" * 1000))
    assert report.filter_name.endswith("...") and len(report.filter_name) == 256 + 3
    assert any("filter name was truncated" in w and "at least" in w for w in report.warnings)


def test_function_label_truncation_is_reported_and_whole_escape():
    # Regression: truncation is surfaced, and the clip never cuts inside an escape.
    report = analyze(data({"addr": 1, "api": "IoCreateFileEx", "function": "A" * 254 + "\x01" * 10}))
    label = report.findings[0].function
    # Naive output slicing would stop at 256 chars, mid-way through the first
    # "\x01" escape, leaving a dangling "\x"; the whole-character clip does not.
    assert label.endswith("...") and label[:-3] == "A" * 254
    assert any("function label(s) were truncated" in w and "at least" in w for w in report.warnings)
