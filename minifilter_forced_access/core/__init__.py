"""Pure-Python analysis core (standard library only; no Binary Ninja, no I/O).

The core turns the Binary Ninja call-site data supplied by the caller into
forced-access-check omission findings.  :func:`~.report.analyze` is the single
entry point.
"""

from __future__ import annotations

__all__ = ["analyze"]

from .report import analyze
