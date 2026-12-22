"""Decide, per call site, whether both forced-access-check controls are omitted."""

from __future__ import annotations

from dataclasses import dataclass

from .sites import IO_FORCE_ACCESS_CHECK, OBJ_FORCE_ACCESS_CHECK, CreateSite

__all__ = ["ForcedAccessCheck", "control_summary", "evaluate", "omits_both"]


@dataclass(frozen=True, slots=True)
class ForcedAccessCheck:
    """Whether each forced-access-check control is set at a site, and how sure.

    ``io_force`` is set when ``IO_FORCE_ACCESS_CHECK`` appears in the
    OperationFlags/Flags constants; ``obj_force`` when ``OBJ_FORCE_ACCESS_CHECK``
    appears in the ``OBJECT_ATTRIBUTES.Attributes`` constants.  ``*_resolved``
    carry the caller's confidence that the respective argument was a constant it
    could read.
    """

    io_force: bool
    obj_force: bool
    flags_resolved: bool
    attributes_resolved: bool

    @property
    def present(self) -> bool:
        """Whether at least one forced-access-check control is set."""
        return self.io_force or self.obj_force

    @property
    def omitted(self) -> bool:
        """Whether neither forced-access-check control is set."""
        return not self.io_force and not self.obj_force

    @property
    def fully_resolved(self) -> bool:
        """Whether both arguments were resolved constants."""
        return self.flags_resolved and self.attributes_resolved


def evaluate(site: CreateSite) -> ForcedAccessCheck:
    """The forced-access-check verdict for ``site`` from its resolved constants.

    A pooled site (one ``flag_args`` list feeding both arguments) is the integer
    constants seen at the call with their positions lost, so a set
    ``IO_FORCE_ACCESS_CHECK`` (``0x1``) or ``OBJ_FORCE_ACCESS_CHECK`` (``0x400``)
    bit cannot be attributed to the OperationFlags or ``OBJECT_ATTRIBUTES``
    argument it must occupy: those bit values collide with unrelated arguments
    (``FILE_OPEN`` disposition sets ``0x1``, a ``CreateOptions`` /
    ``ObjectAttributes`` word can carry ``0x400``).  Treating such a collision as
    proof the control is present would silently drop the exact omission this
    analysis exists to find, so a pooled site is reported as unresolved (neither
    control proven set) and left for manual confirmation rather than cleared.
    """
    if site.pooled:
        return ForcedAccessCheck(False, False, False, False)
    io_force = any((value & IO_FORCE_ACCESS_CHECK) != 0 for value in site.operation_flags)
    obj_force = any((value & OBJ_FORCE_ACCESS_CHECK) != 0 for value in site.attributes)
    return ForcedAccessCheck(io_force, obj_force, site.flags_resolved, site.attributes_resolved)


def omits_both(check: ForcedAccessCheck) -> bool:
    """Whether ``check`` reports neither control set (the omission condition)."""
    return check.omitted


def control_summary(check: ForcedAccessCheck, pooled: bool = False) -> str:
    """A short English description of which controls are set (or that none are).

    A ``pooled`` site was never evaluated (see :func:`evaluate`), so it is
    described as not determined rather than as setting neither control.
    """
    if pooled:
        return "not determined (argument positions lost)"
    parts = []
    if check.io_force:
        parts.append("IO_FORCE_ACCESS_CHECK set in the operation flags")
    if check.obj_force:
        parts.append("OBJ_FORCE_ACCESS_CHECK set in OBJECT_ATTRIBUTES")
    if not parts:
        unresolved = []
        if not check.flags_resolved:
            unresolved.append("operation flags")
        if not check.attributes_resolved:
            unresolved.append("object attributes")
        if unresolved:
            return "neither control set (" + " and ".join(unresolved) + " not resolved)"
        return "neither control set"
    return ", ".join(parts)
