"""Annotate an omission with the opened-name origin and a severity verdict.

A missing forced-access-check control only matters when the opened name is
influenced by an untrusted caller.  The caller's bounded backward reach reports
where the ``FileName`` / ``OBJECT_ATTRIBUTES`` of the re-open comes from; this
module turns the pair (forced-access-check verdict, name origin) into a single
:class:`Finding` with an ordered severity and a plain-English rationale.
"""

from __future__ import annotations

from dataclasses import dataclass

from .omission import ForcedAccessCheck
from .sites import ATTACKER_ORIGINS, CreateSite

__all__ = ["Finding", "SEVERITY_ORDER", "annotate", "origin_label", "severity_rank"]

#: Severities from least to most serious; the report sorts by this order.
SEVERITY_ORDER = ("info", "low", "medium", "high")

_ORIGIN_LABELS = (
    ("irp_create", "an IRP_MJ_CREATE request"),
    ("fsctl", "an FSCTL request"),
    ("internal", "an internal constant path"),
    ("unknown", "an undetermined source"),
)


@dataclass(frozen=True, slots=True)
class Finding:
    """One analysed call site: its forced-access-check state plus the verdict."""

    addr: int
    api: str
    function: str
    io_force: bool
    obj_force: bool
    flags_resolved: bool
    attributes_resolved: bool
    name_origin: str
    attacker_influenced: bool
    omitted: bool
    severity: str
    rationale: str
    #: Whether the site supplied a pooled ``flag_args`` list and so was not evaluated.
    pooled: bool = False
    #: Whether the name origin was guessed rather than traced (the rationale says so).
    name_origin_guessed: bool = False


def origin_label(origin: str) -> str:
    """A readable phrase for a name-origin class."""
    for key, label in _ORIGIN_LABELS:
        if key == origin:
            return label
    return "an undetermined source"


def severity_rank(severity: str) -> int:
    """Position of ``severity`` in :data:`SEVERITY_ORDER` (``-1`` when unknown)."""
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return -1


#: Appended to an origin phrase when the caller guessed the origin instead of tracing it.
GUESSED_NOTE = " (origin guessed from the containing function's signature, not traced)"


def _verdict(check: ForcedAccessCheck, attacker: bool, origin: str, guessed: bool = False) -> tuple:
    if not check.omitted:
        return "info", "A forced access check is enforced (" + _present(check) + ")."
    opened = origin_label(origin)
    derives = ("may derive from " + opened + GUESSED_NOTE) if guessed else ("derives from " + opened)
    if attacker and check.fully_resolved:
        return "high", (
            "Neither IO_FORCE_ACCESS_CHECK nor OBJ_FORCE_ACCESS_CHECK is set and the opened name " + derives
            + ", so the kernel-mode re-open skips the access check against a caller-influenced path "
            "(CVE-2020-17136 cldflt producer-side class)."
        )
    if attacker and not check.fully_resolved:
        return "medium", (
            "Neither forced-access-check control is set and the opened name " + derives + ", but the "
            "arguments were not fully resolved; confirm " + _unresolved(check) + " before treating this as "
            "exploitable."
        )
    if origin == "internal":
        is_phrase = ("may be " + opened + GUESSED_NOTE) if guessed else ("is " + opened)
        return "low", (
            "Neither forced-access-check control is set, but the opened name " + is_phrase + ", so the missing "
            "check is lower risk unless that path can be redirected."
        )
    if check.fully_resolved:
        return "medium", (
            "Neither forced-access-check control is set; the name origin is " + opened + ", so review whether "
            "the opened path can be influenced by an untrusted caller."
        )
    if not check.flags_resolved and not check.attributes_resolved:
        return "low", (
            "Neither forced-access-check control is set and neither the flags nor the name origin could be "
            "resolved; review this re-open manually."
        )
    return "low", (
        "Neither forced-access-check control is set and " + _unresolved(check) + " and the name origin could "
        "not be resolved; review this re-open manually."
    )


def _unresolved(check: ForcedAccessCheck) -> str:
    """The argument(s) of ``check`` that were not resolved, naming the field to confirm."""
    parts = []
    if not check.flags_resolved:
        parts.append("the operation flags (Options/Flags)")
    if not check.attributes_resolved:
        parts.append("the object attributes (OBJECT_ATTRIBUTES.Attributes)")
    return " and ".join(parts)


def _present(check: ForcedAccessCheck) -> str:
    parts = []
    if check.io_force:
        parts.append("IO_FORCE_ACCESS_CHECK")
    if check.obj_force:
        parts.append("OBJ_FORCE_ACCESS_CHECK")
    return " and ".join(parts)


def annotate(site: CreateSite, check: ForcedAccessCheck) -> Finding:
    """Build the :class:`Finding` for ``site`` given its forced-access-check ``check``."""
    attacker = site.name_origin in ATTACKER_ORIGINS
    severity, rationale = _verdict(check, attacker, site.name_origin, site.name_origin_guessed)
    return Finding(
        addr=site.addr,
        api=site.api,
        function=site.function,
        io_force=check.io_force,
        obj_force=check.obj_force,
        flags_resolved=check.flags_resolved,
        attributes_resolved=check.attributes_resolved,
        name_origin=site.name_origin,
        attacker_influenced=attacker,
        omitted=check.omitted,
        severity=severity,
        rationale=rationale,
        pooled=site.pooled,
        name_origin_guessed=site.name_origin_guessed,
    )
