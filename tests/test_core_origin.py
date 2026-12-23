from __future__ import annotations

from minifilter_forced_access.core.omission import ForcedAccessCheck, evaluate
from minifilter_forced_access.core.origin import SEVERITY_ORDER, annotate, origin_label, severity_rank
from minifilter_forced_access.core.sites import CreateSite


def site(name_origin="unknown", operation_flags=(), attributes=(), flags_resolved=True, attributes_resolved=True):
    return CreateSite(addr=0x2000, api="IoCreateFileEx", function="ReOpen", name_origin=name_origin,
                      operation_flags=tuple(operation_flags), attributes=tuple(attributes),
                      flags_resolved=flags_resolved, attributes_resolved=attributes_resolved)


def test_origin_label():
    assert origin_label("irp_create") == "an IRP_MJ_CREATE request"
    assert origin_label("fsctl") == "an FSCTL request"
    assert origin_label("internal") == "an internal constant path"
    assert origin_label("unknown") == "an undetermined source"
    assert origin_label("bogus") == "an undetermined source"


def test_severity_rank():
    assert severity_rank("high") == len(SEVERITY_ORDER) - 1
    assert severity_rank("info") == 0
    assert severity_rank("nonsense") == -1


def annotate_site(**kwargs):
    s = site(**kwargs)
    return annotate(s, evaluate(s))


def test_enforced_sites_are_info():
    finding = annotate_site(operation_flags=(0x1,))
    assert finding.severity == "info" and not finding.omitted
    assert "forced access check is enforced" in finding.rationale
    assert "IO_FORCE_ACCESS_CHECK" in finding.rationale
    both = annotate_site(operation_flags=(0x1,), attributes=(0x400,))
    assert "IO_FORCE_ACCESS_CHECK and OBJ_FORCE_ACCESS_CHECK" in both.rationale


def test_attacker_influenced_resolved_is_high():
    finding = annotate_site(name_origin="irp_create")
    assert finding.severity == "high" and finding.omitted and finding.attacker_influenced
    assert "CVE-2020-17136" in finding.rationale
    assert annotate_site(name_origin="fsctl").severity == "high"


def test_attacker_influenced_unresolved_is_medium():
    finding = annotate_site(name_origin="irp_create", flags_resolved=False)
    assert finding.severity == "medium" and "not fully resolved" in finding.rationale


def test_internal_origin_is_low():
    finding = annotate_site(name_origin="internal")
    assert finding.severity == "low" and finding.omitted and not finding.attacker_influenced
    assert "lower risk" in finding.rationale


def test_unknown_origin_resolved_is_medium_unresolved_is_low():
    resolved = annotate_site(name_origin="unknown")
    assert resolved.severity == "medium" and "review whether" in resolved.rationale
    unresolved = annotate_site(name_origin="unknown", flags_resolved=False, attributes_resolved=False)
    assert unresolved.severity == "low" and "review this re-open manually" in unresolved.rationale


def test_finding_carries_the_site_fields():
    finding = annotate_site(name_origin="irp_create")
    assert finding.addr == 0x2000 and finding.api == "IoCreateFileEx" and finding.function == "ReOpen"
    assert finding.io_force is False and finding.obj_force is False


def test_present_both_controls_shown_only_when_set():
    # a site with obj control present but not io renders only OBJ in the enforced rationale
    finding = annotate(site(attributes=(0x400,)), evaluate(site(attributes=(0x400,))))
    assert finding.severity == "info" and "OBJ_FORCE_ACCESS_CHECK" in finding.rationale
    assert "IO_FORCE_ACCESS_CHECK" not in finding.rationale


def guessed_site(**kwargs):
    base = site(**kwargs)
    return CreateSite(addr=base.addr, api=base.api, function=base.function, name_origin=base.name_origin,
                      operation_flags=base.operation_flags, attributes=base.attributes,
                      flags_resolved=base.flags_resolved, attributes_resolved=base.attributes_resolved,
                      name_origin_guessed=True)


def test_guessed_origin_is_said_in_the_rationale():
    from minifilter_forced_access.core.origin import GUESSED_NOTE

    for kwargs, severity in (({"name_origin": "irp_create"}, "high"),
                             ({"name_origin": "fsctl", "attributes_resolved": False}, "medium"),
                             ({"name_origin": "internal"}, "low")):
        s = guessed_site(**kwargs)
        finding = annotate(s, evaluate(s))
        assert finding.severity == severity and finding.name_origin_guessed is True
        assert GUESSED_NOTE in finding.rationale and "may " in finding.rationale
        assert "derives from" not in finding.rationale


def test_unguessed_rationale_is_unchanged():
    finding = annotate_site(name_origin="irp_create")
    assert finding.name_origin_guessed is False
    assert "the opened name derives from an IRP_MJ_CREATE request, so" in finding.rationale
    assert "guessed" not in finding.rationale
    internal = annotate_site(name_origin="internal")
    assert "the opened name is an internal constant path, so" in internal.rationale


def test_guessed_note_does_not_touch_enforced_or_unknown_rationales():
    enforced = guessed_site(operation_flags=(0x1,))
    assert "guessed" not in annotate(enforced, evaluate(enforced)).rationale
    unknown = guessed_site(name_origin="unknown", flags_resolved=False, attributes_resolved=False)
    assert "guessed" not in annotate(unknown, evaluate(unknown)).rationale


def test_partly_unresolved_rationale_names_the_unresolved_argument():
    # Regression: the adapter resolves the flags but not OBJECT_ATTRIBUTES, yet the rationale said the flags
    # were unresolved.
    unknown = annotate_site(name_origin="unknown", flags_resolved=True, attributes_resolved=False)
    assert unknown.severity == "low" and "review this re-open manually" in unknown.rationale
    assert "neither the flags" not in unknown.rationale
    assert ("the object attributes (OBJECT_ATTRIBUTES.Attributes) and the name origin could not be resolved"
            in unknown.rationale)
    flags_only = annotate_site(name_origin="unknown", flags_resolved=False, attributes_resolved=True)
    assert "the operation flags (Options/Flags) and the name origin could not be resolved" in flags_only.rationale
    attacker = annotate_site(name_origin="irp_create", flags_resolved=True, attributes_resolved=False)
    assert attacker.severity == "medium" and "not fully resolved" in attacker.rationale
    assert "confirm the object attributes (OBJECT_ATTRIBUTES.Attributes) before" in attacker.rationale
    assert "confirm the flags" not in attacker.rationale and "Options/Flags" not in attacker.rationale
    flags = annotate_site(name_origin="fsctl", flags_resolved=False, attributes_resolved=True)
    assert "confirm the operation flags (Options/Flags) before" in flags.rationale
    assert "OBJECT_ATTRIBUTES.Attributes" not in flags.rationale


def test_fully_unresolved_unknown_rationale_is_unchanged():
    finding = annotate_site(name_origin="unknown", flags_resolved=False, attributes_resolved=False)
    assert finding.rationale == ("Neither forced-access-check control is set and neither the flags nor the name "
                                 "origin could be resolved; review this re-open manually.")
