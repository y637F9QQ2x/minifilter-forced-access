"""Exception types raised by the core.

The core analyses structured Binary Ninja data supplied by the caller (it never
parses raw bytes).  Malformed or implausible input surfaces only as
:class:`ParseError` (or its :class:`LimitError` subclass), never as
``KeyError``, ``IndexError``, ``TypeError`` from deep inside, ``RecursionError``
or ``MemoryError``.
"""

from __future__ import annotations

from typing import Optional

__all__ = ["LimitError", "ParseError"]


class ParseError(Exception):
    """Malformed, missing or implausible analysis data.

    ``where`` names the offending field (for example ``create_sites[3].addr``)
    when it is known, so a caller can point at the exact input that was wrong.
    """

    def __init__(self, message: str, where: Optional[str] = None) -> None:
        self.message = message
        self.where = where
        super().__init__(message if where is None else f"{message} (at {where})")


class LimitError(ParseError):
    """A hard cap on a count was exceeded.

    The cap keeps the analysis bounded on hostile input; it is raised rather
    than silently dropping data, so the caller always learns that the input was
    too large to process in full.
    """
