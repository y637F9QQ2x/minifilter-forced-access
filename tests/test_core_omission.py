from __future__ import annotations

from minifilter_forced_access.core.omission import ForcedAccessCheck, control_summary, evaluate, omits_both
from minifilter_forced_access.core.sites import CreateSite


def site(operation_flags=(), attributes=(), flags_resolved=True, attributes_resolved=True, pooled=False):
    return CreateSite(operation_flags=tuple(operation_flags), attributes=tuple(attributes),
                      flags_resolved=flags_resolved, attributes_resolved=attributes_resolved, pooled=pooled)


def test_evaluate_detects_each_control():
    assert evaluate(site(operation_flags=(0x1,))).io_force is True
    assert evaluate(site(operation_flags=(0x100,))).io_force is False
    assert evaluate(site(attributes=(0x400,))).obj_force is True
    assert evaluate(site(attributes=(0x40,))).obj_force is False


def test_pooled_values_cannot_prove_a_control():
    # A pooled site loses which constant came from which argument, so a bit found
    # in the pool cannot prove a forced-access-check control is set. Even when the
    # pool carries both bits (0x401), the site is reported unresolved and omitted,
    # never cleared: clearing it would be a false negative for the exact bug class.
    check = evaluate(site(operation_flags=(0x401,), attributes=(0x401,), pooled=True))
    assert not check.io_force and not check.obj_force
    assert check.omitted and not check.present and not check.fully_resolved


def test_separate_arguments_still_prove_a_control():
    # The sound path (two arguments supplied separately) is unchanged.
    check = evaluate(site(operation_flags=(0x1,), attributes=(0x400,)))
    assert check.io_force and check.obj_force and check.present and not check.omitted


def test_omitted_and_resolution_properties():
    check = evaluate(site())
    assert check.omitted and omits_both(check) and not check.present
    assert check.fully_resolved
    partial = evaluate(site(flags_resolved=False))
    assert not partial.fully_resolved and partial.omitted


def test_control_summary_text():
    assert control_summary(ForcedAccessCheck(True, False, True, True)) == "IO_FORCE_ACCESS_CHECK set in the operation flags"
    assert control_summary(ForcedAccessCheck(False, True, True, True)) == "OBJ_FORCE_ACCESS_CHECK set in OBJECT_ATTRIBUTES"
    both = control_summary(ForcedAccessCheck(True, True, True, True))
    assert "IO_FORCE_ACCESS_CHECK" in both and "OBJ_FORCE_ACCESS_CHECK" in both
    assert control_summary(ForcedAccessCheck(False, False, True, True)) == "neither control set"
    assert control_summary(ForcedAccessCheck(False, False, False, True)) == "neither control set (operation flags not resolved)"
    assert control_summary(ForcedAccessCheck(False, False, True, False)) == "neither control set (object attributes not resolved)"
    both_unresolved = control_summary(ForcedAccessCheck(False, False, False, False))
    assert both_unresolved == "neither control set (operation flags and object attributes not resolved)"


def test_control_summary_marks_a_pooled_site_as_not_determined():
    # Regression (A-A1): a pooled site was not evaluated, so it is never described as
    # "neither control set" (which reads as a proven omission).
    check = evaluate(site(operation_flags=(0x0,), attributes=(0x0,), pooled=True))
    assert control_summary(check, pooled=True) == "not determined (argument positions lost)"
    assert control_summary(check) == "neither control set (operation flags and object attributes not resolved)"
