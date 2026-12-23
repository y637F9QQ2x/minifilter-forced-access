"""Normalise the supplied call-site data into validated, bounded records.

The caller (the Binary Ninja adapter, or an orchestrator that feeds it Binary
Ninja analysis data) describes each mini-filter re-open call site as a mapping.
This module turns that loosely typed data into :class:`CreateSite` records,
coercing and bounds-checking every field so the rest of the core can trust it.

Two forced-access-check controls decide whether a kernel-mode re-open performs
an access check against the caller's token:

* ``IO_FORCE_ACCESS_CHECK`` (``0x001``) in the ``OperationFlags`` / ``Flags``
  scalar argument of ``IoCreateFileEx`` / ``FltCreateFileEx`` /
  ``FltCreateFileEx2`` (ntddk.h, ntifs.h), and
* ``OBJ_FORCE_ACCESS_CHECK`` (``0x400``) in the ``Attributes`` field of the
  ``OBJECT_ATTRIBUTES`` the call is given (ntdef.h).

If a site sets neither, the re-open runs with kernel authority and skips the
access check, which is the producer side of the CVE-2020-17136 (cldflt) bug
class when the opened name is caller-influenced.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from .errors import LimitError, ParseError

__all__ = [
    "ATTACKER_ORIGINS",
    "CreateSite",
    "IO_FORCE_ACCESS_CHECK",
    "KNOWN_APIS",
    "MAX_FLAG_VALUES",
    "MAX_INT_TEXT",
    "MAX_SITES",
    "MAX_TEXT",
    "MAX_TOTAL_FLAG_VALUES",
    "NAME_ORIGINS",
    "OBJ_FORCE_ACCESS_CHECK",
    "canonical_api",
    "canonical_origin",
    "clip_text",
    "coerce_str",
    "first_present",
    "is_control",
    "normalize_sites",
]

#: ``IO_FORCE_ACCESS_CHECK`` in the OperationFlags/Flags scalar argument.
IO_FORCE_ACCESS_CHECK = 0x001
#: ``OBJ_FORCE_ACCESS_CHECK`` in ``OBJECT_ATTRIBUTES.Attributes``.
OBJ_FORCE_ACCESS_CHECK = 0x400

#: The kernel re-open APIs whose forced-access-check use this plugin classifies.
KNOWN_APIS = ("FltCreateFileEx", "FltCreateFileEx2", "IoCreateFileEx")
#: Name-origin classes the caller's backward reach may report.
NAME_ORIGINS = ("irp_create", "fsctl", "internal", "unknown")
#: Origins that mean the opened name is influenced by an untrusted caller.
ATTACKER_ORIGINS = ("irp_create", "fsctl")

#: Hard caps that keep the analysis bounded on hostile input.
MAX_SITES = 100_000
MAX_FLAG_VALUES = 1024
MAX_TEXT = 256
#: Longest significant integer text accepted: the sign, the ``0x``/``0o``/``0b``
#: prefix and the digits after leading zeros, with ``_`` separators removed.  A
#: legal 64-bit literal needs at most 66 such characters (``0b`` and 64 binary
#: digits), so separated or zero-padded forms still parse.  The cap bounds the
#: magnitude ``int(text, 0)`` converts, which keeps it linear on CPython 3.10.0 to
#: 3.10.6 (no integer-string digit limit); separators and leading zeros are linear.
MAX_INT_TEXT = 128
#: Aggregate cap on the total resolved flag values across every site.  The
#: per-site :data:`MAX_FLAG_VALUES` and :data:`MAX_SITES` caps bound each field
#: and the site count, but their product would still permit hundreds of millions
#: of integers from one well-formed input; this cap bounds the whole analysis so
#: the total work stays proportional and well under the suite's 256 MB norm.
MAX_TOTAL_FLAG_VALUES = 2_000_000

_UINT64_MASK = (1 << 64) - 1
_TRUE_WORDS = ("1", "true", "yes", "y", "on")
_FALSE_WORDS = ("0", "false", "no", "n", "off", "")


@dataclass(frozen=True, slots=True)
class CreateSite:
    """One normalised mini-filter re-open call site.

    ``operation_flags`` are the resolved integer constants of the
    OperationFlags/Flags argument and ``attributes`` those of
    ``OBJECT_ATTRIBUTES.Attributes``.  When the caller supplies a single pooled
    ``flag_args`` list instead of the two separately, both tuples hold the same
    pool and ``pooled`` is ``True``.  A pooled list is the integer constants seen
    at the call with their argument positions lost, so a forced-access-check bit
    found in the pool cannot be attributed to the specific argument it must
    occupy; a pooled site is therefore treated as unresolved (see
    :func:`~minifilter_forced_access.core.omission.evaluate`) rather than used to
    prove a control is set.  ``flags_resolved`` / ``attributes_resolved`` say
    whether the argument was a constant the caller could read (an unresolved
    argument cannot prove the control is set); when the caller does not say, an
    argument counts as resolved only if at least one constant was supplied for it.
    ``function_dropped`` is how many source characters the function label lost to
    the :data:`MAX_TEXT` clip (``0`` when nothing was dropped).
    ``ignored_flag_args`` is how many pooled ``flag_args`` values were supplied
    alongside ``operation_flags`` / ``attributes`` and therefore not used (``0``
    when none were).
    ``name_origin_guessed`` says the caller guessed ``name_origin`` (for example
    from the containing function's signature) instead of tracing the opened name;
    the rationale then says so (default ``False``).
    """

    addr: int = 0
    api: str = "unknown"
    function: str = ""
    operation_flags: Tuple[int, ...] = ()
    attributes: Tuple[int, ...] = ()
    flags_resolved: bool = True
    attributes_resolved: bool = True
    name_origin: str = "unknown"
    pooled: bool = False
    function_dropped: int = 0
    ignored_flag_args: int = 0
    name_origin_guessed: bool = False


def canonical_api(value: Any) -> str:
    """The matching entry of :data:`KNOWN_APIS` (case-insensitive), else ``"unknown"``."""
    if not isinstance(value, str):
        return "unknown"
    lowered = value.strip().lower()
    for name in KNOWN_APIS:
        if name.lower() == lowered:
            return name
    return "unknown"


def canonical_origin(value: Any) -> str:
    """``value`` as one of :data:`NAME_ORIGINS` (case-insensitive), else ``"unknown"``."""
    if not isinstance(value, str):
        return "unknown"
    lowered = value.strip().lower()
    return lowered if lowered in NAME_ORIGINS else "unknown"


def _significant_int_text(text: str) -> int:
    """Length of ``text`` without ``_`` separators and without leading zeros after the sign and prefix."""
    body = text.replace("_", "")
    head = ""
    if body.startswith(("+", "-")):
        head, body = body[0], body[1:]
    if body[:2].lower() in ("0x", "0o", "0b"):
        head, body = head + body[:2], body[2:]
    digits = body.lstrip("0") or body[:1]
    return len(head) + len(digits)


def _as_int(value: Any, where: str) -> int:
    if isinstance(value, bool):
        raise ParseError("value must be an integer, not a boolean", where)
    if isinstance(value, int):
        return value & _UINT64_MASK
    if isinstance(value, str):
        text = value.strip()
        significant = _significant_int_text(text)
        if significant > MAX_INT_TEXT:
            raise ParseError(f"integer text of {significant} significant characters exceeds the limit of "
                             f"{MAX_INT_TEXT}", where)
        try:
            return int(text, 0) & _UINT64_MASK
        except ValueError:
            raise ParseError(f"value is not an integer: {text[:64]!r}", where) from None
    raise ParseError(f"value must be an integer, got {type(value).__name__}", where)


def _as_bool(value: Any, where: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUE_WORDS:
            return True
        if lowered in _FALSE_WORDS:
            return False
        raise ParseError(f"value is not a boolean: {value[:64]!r}", where)
    raise ParseError(f"value must be a boolean, got {type(value).__name__}", where)


def coerce_str(value: Any, where: Optional[str] = None) -> str:
    """``value`` as ``str``; a ``__str__`` that raises becomes a :class:`ParseError`.

    The core promises that malformed or implausible input only ever surfaces as
    :class:`ParseError`, so a caller-supplied object whose ``__str__`` raises must
    not leak an arbitrary exception out of a public core function.
    """
    if isinstance(value, str):
        return value
    try:
        return str(value)
    except ParseError:
        raise
    except Exception:
        raise ParseError(f"value could not be converted to text: {type(value).__name__}", where) from None


def is_control(point: int) -> bool:
    """Whether a code point must be escaped to keep rendered text single-line and inert.

    Covers the C0 controls (below ``0x20``), DEL (``0x7F``), the C1 control block
    (``0x80`` to ``0x9F``, which includes NEL ``0x85``) and the Unicode line and
    paragraph separators (``0x2028`` / ``0x2029``).  Qt rich text treats several of
    these as line breaks, so leaving them raw would split a rendered table row.
    """
    return point < 0x20 or point == 0x7F or 0x80 <= point <= 0x9F or point in (0x2028, 0x2029)


def escape_char(char: str) -> str:
    """``char`` itself, or a ``\\xNN`` escape when it is a control or separator."""
    point = ord(char)
    return f"\\x{point:02x}" if is_control(point) else char


def clip_text(value: Any, where: Optional[str] = None) -> Tuple[str, int]:
    """Escape ``value`` to single-line inert text clipped to :data:`MAX_TEXT`.

    Returns ``(text, dropped)`` where ``dropped`` is the number of source
    characters the clip removed (``0`` when nothing was dropped).  The clip is
    applied on the escaped output but only ever on whole-character boundaries, so
    it never cuts inside a ``\\xNN`` escape it just produced.
    """
    text = coerce_str(value, where)
    out: List[str] = []
    length = 0
    for index, char in enumerate(text):
        piece = escape_char(char)
        if length + len(piece) > MAX_TEXT:
            return "".join(out) + "...", len(text) - index
        out.append(piece)
        length += len(piece)
    return "".join(out), 0


def first_present(mapping: dict, *keys: str) -> Any:
    """The value of the first of ``keys`` in ``mapping`` that is neither ``None`` nor ``""``.

    Returns ``None`` when every key is absent or empty.  The test is explicit (no
    truthiness), so a caller-supplied object whose ``__bool__`` or ``__len__``
    raises cannot leak a non-:class:`ParseError` exception out of the core.
    """
    for key in keys:
        value = mapping.get(key)
        if value is None or (isinstance(value, str) and value == ""):
            continue
        return value
    return None


def _int_pool(value: Any, where: str) -> Tuple[int, ...]:
    if value is None:
        return ()
    items = list(value) if isinstance(value, (list, tuple)) else [value]
    if len(items) > MAX_FLAG_VALUES:
        raise LimitError(f"{len(items)} values exceed the limit of {MAX_FLAG_VALUES}", where)
    return tuple(_as_int(item, where) for item in items)


def _site(entry: Any, index: int) -> CreateSite:
    if not isinstance(entry, dict):
        raise ParseError(f"entry must be a mapping, got {type(entry).__name__}", f"create_sites[{index}]")
    prefix = f"create_sites[{index}]"
    addr = _as_int(entry.get("addr", 0), f"{prefix}.addr")
    api = canonical_api(entry.get("api"))
    function_value = first_present(entry, "function", "function_name")
    function, function_dropped = clip_text("" if function_value is None else function_value,
                                           f"{prefix}.function")
    operation = entry.get("operation_flags")
    attributes = entry.get("attributes")
    pooled_flags = entry.get("flag_args")
    pooled = False
    ignored_flag_args = 0
    if operation is None and attributes is None and pooled_flags is not None:
        shared = _int_pool(pooled_flags, f"{prefix}.flag_args")
        operation_flags = shared
        attribute_values = shared
        pooled = True
    else:
        operation_flags = _int_pool(operation, f"{prefix}.operation_flags")
        attribute_values = _int_pool(attributes, f"{prefix}.attributes")
        if pooled_flags is not None:
            # flag_args mixed with the separate lists is not used; record it so the
            # report can say so instead of dropping the supplied values silently.
            ignored_flag_args = len(pooled_flags) if isinstance(pooled_flags, (list, tuple)) else 1
    # An argument with no supplied constant is not a resolved constant, so the
    # default follows whether any value was given rather than assuming True.
    flags_resolved = _as_bool(entry.get("flags_resolved", bool(operation_flags)), f"{prefix}.flags_resolved")
    attributes_resolved = _as_bool(entry.get("attributes_resolved", bool(attribute_values)),
                                   f"{prefix}.attributes_resolved")
    origin = canonical_origin(first_present(entry, "name_origin_reach", "name_origin"))
    guessed = _as_bool(entry.get("name_origin_guessed", False), f"{prefix}.name_origin_guessed")
    return CreateSite(
        addr=addr,
        api=api,
        function=function,
        operation_flags=operation_flags,
        attributes=attribute_values,
        flags_resolved=flags_resolved,
        attributes_resolved=attributes_resolved,
        name_origin=origin,
        pooled=pooled,
        function_dropped=function_dropped,
        ignored_flag_args=ignored_flag_args,
        name_origin_guessed=guessed,
    )


def normalize_sites(data: Any) -> List[CreateSite]:
    """Validate ``data`` and return its call sites as :class:`CreateSite` records.

    ``data`` is a mapping with a ``create_sites`` list (absent or ``None`` means
    no sites).  Every malformed field raises :class:`ParseError`; a
    ``create_sites`` list, a per-site flag list or the aggregate flag-value total
    past the hard caps raises :class:`LimitError` rather than dropping data
    silently.
    """
    if not isinstance(data, dict):
        raise ParseError(f"analysis data must be a mapping, got {type(data).__name__}")
    raw = data.get("create_sites")
    if raw is None:
        raw = ()
    if not isinstance(raw, (list, tuple)):
        raise ParseError(f"create_sites must be a list, got {type(raw).__name__}", "create_sites")
    if len(raw) > MAX_SITES:
        raise LimitError(f"{len(raw)} call sites exceed the limit of {MAX_SITES}", "create_sites")
    sites: List[CreateSite] = []
    total_values = 0
    for index, entry in enumerate(raw):
        site = _site(entry, index)
        # A pooled site stores the one shared tuple under both names; count it once.
        total_values += len(site.operation_flags)
        if not site.pooled:
            total_values += len(site.attributes)
        if total_values > MAX_TOTAL_FLAG_VALUES:
            raise LimitError(
                f"the supplied flag values exceed the aggregate limit of {MAX_TOTAL_FLAG_VALUES}",
                "create_sites")
        sites.append(site)
    return sites
