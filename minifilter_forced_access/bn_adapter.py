"""Binary Ninja glue: collect re-open call sites from a view and feed the core.

The core needs structured data, not raw bytes.  This adapter builds that data
from a view's analysis (its functions and their High Level IL), runs the core
and writes the omission findings back as comments.  Every Binary Ninja access
is guarded: a view whose analysis is missing or whose API differs yields an
empty result rather than an error, so the command never crashes the UI thread.

The precise, deep extraction (the ``OBJECT_ATTRIBUTES.Attributes`` constant and
the FileName backward reach) is expected to be supplied by the research
workflow through :func:`~minifilter_forced_access.core.report.analyze`; the
in-product collector here is a best-effort scan over the constants it can read
from each call.
"""

from __future__ import annotations

import contextlib
from typing import Any, Callable, Dict, Iterator, List, Optional

import binaryninja as bn

from .core.origin import origin_label
from .core.report import Report, analyze, markdown_report, plaintext_report
from .core.sites import canonical_api

__all__ = [
    "COMMENT_PREFIX",
    "LOGGER_NAME",
    "METADATA_KEY",
    "MAX_FUNCTIONS",
    "build_report",
    "collect_data",
    "log",
    "merge_comment",
    "remove_comments",
    "show_message",
    "show_report",
    "store_report",
    "stored_report",
    "strip_comment",
    "ui_enabled",
    "write_comments",
]

LOGGER_NAME = "Mini-Filter Forced-Access-Check Omission"
METADATA_KEY = "minifilter_forced_access.state"
COMMENT_PREFIX = "[minifilter-fac]"
#: Format marker of the stored report (a reader treats another or older value as absent).
METADATA_FORMAT = "minifilter-forced-access-state"
METADATA_VERSION = 1
#: Upper bound on functions scanned by the in-product collector.
MAX_FUNCTIONS = 200_000
#: How often (in functions) the progress text is refreshed; cancellation is polled every function.
PROGRESS_EVERY = 16
#: Key of the collect_data entry describing a scan that stopped early (absent when the scan is complete).
INCOMPLETE_KEY = "scan_incomplete"
#: RegisterValue types whose ``.value`` is a real integer constant.
_CONSTANT_VALUE_TYPES = ("ConstantValue", "ConstantPointerValue")
#: Markers in a function's name or signature that suggest a caller-influenced name origin.
_IRP_MARKERS = ("FLT_CALLBACK_DATA", "IRP_MJ_CREATE", "PFLT_CALLBACK_DATA")
_FSCTL_MARKERS = ("FSCTL", "FS_CONTROL", "FsControl")

Progress = Optional[Callable[[str], None]]
Cancelled = Optional[Callable[[], bool]]


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = bn.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = bn.MessageBoxIcon.WarningIcon
    else:
        icon = bn.MessageBoxIcon.InformationIcon
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- view -> core data


def _const_of(operand: Any) -> Optional[int]:
    """The integer constant an HLIL operand holds, or ``None`` when it is not a plain constant."""
    value = getattr(operand, "constant", None)
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    boxed = getattr(operand, "value", None)
    # A RegisterValue's .value is an int for every value type (0 when undetermined,
    # a register index for an entry value, an offset for a stack-frame value), so it
    # is a constant only when its type says so.
    kind = getattr(boxed, "type", None)
    kind_name = getattr(kind, "name", None) or str(kind)
    if kind_name.rsplit(".", 1)[-1] not in _CONSTANT_VALUE_TYPES:
        return None
    inner = getattr(boxed, "value", None)
    if isinstance(inner, int) and not isinstance(inner, bool):
        return inner
    return None


def _call_target_name(bv, call: Any) -> Optional[str]:
    dest = getattr(call, "dest", None)
    address = _const_of(dest)
    if address is None:
        return None
    getter = getattr(bv, "get_symbol_at", None)
    if not callable(getter):
        return None
    try:
        symbol = getter(address)
    except Exception:
        return None
    if symbol is None:
        return None
    return str(getattr(symbol, "raw_name", None) or getattr(symbol, "name", "") or "")


def _const_params(call: Any) -> List[int]:
    params = getattr(call, "params", None) or ()
    found: List[int] = []
    for operand in params:
        value = _const_of(operand)
        if value is not None:
            found.append(value)
    return found


#: Recursion bound for the HLIL expression-tree walk (suite rule: depth <= 64).
_MAX_IL_DEPTH = 64


def _is_call(node: Any) -> bool:
    operation = getattr(node, "operation", None)
    text = getattr(operation, "name", None) or str(operation)
    return "CALL" in str(text).upper()


def _is_il_node(value: Any) -> bool:
    """Whether ``value`` looks like an HLIL instruction/expression (has an ``operation``)."""
    return hasattr(value, "operation")


def _call_exprs(node: Any, depth: int = 0) -> List[Any]:
    """Every call expression in ``node``'s tree, including calls nested in a statement.

    ``func.hlil.instructions`` yields statement-level nodes, so a re-open whose
    NTSTATUS result is assigned (``status = FltCreateFileEx(...)``) appears as a
    HLIL_VAR_INIT / HLIL_ASSIGN whose root operation is not a call; the call is a
    nested ``.src`` expression.  This walks each statement's operands (bounded by
    :data:`_MAX_IL_DEPTH`) so assigned-return re-opens are not missed.
    """
    found: List[Any] = []
    if node is None or depth > _MAX_IL_DEPTH or not _is_il_node(node):
        return found
    if _is_call(node):
        found.append(node)
    operands = getattr(node, "operands", None)
    if operands is None:
        return found
    try:
        children = list(operands)
    except Exception:
        return found
    for child in children:
        if _is_il_node(child):
            found.extend(_call_exprs(child, depth + 1))
        elif isinstance(child, (list, tuple)):
            for sub in child:
                if _is_il_node(sub):
                    found.extend(_call_exprs(sub, depth + 1))
    return found


def _function_name(func: Any) -> str:
    symbol = getattr(func, "symbol", None)
    name = getattr(symbol, "name", None)
    if name:
        return str(name)
    try:
        return str(getattr(func, "name", "") or "")
    except Exception:
        return ""


def _name_origin(func: Any) -> str:
    """A best-effort name-origin guess from the containing function's signature text."""
    text = _function_name(func)
    try:
        text += " " + str(getattr(func, "type", "") or "")
    except Exception:
        pass
    upper = text.upper()
    if any(marker.upper() in upper for marker in _IRP_MARKERS):
        return "irp_create"
    if any(marker.upper() in upper for marker in _FSCTL_MARKERS):
        return "fsctl"
    return "unknown"


def _hlil_instructions(func: Any) -> List[Any]:
    try:
        hlil = getattr(func, "hlil", None)
    except Exception:
        return []
    if hlil is None:
        return []
    try:
        return list(getattr(hlil, "instructions", None) or [])
    except Exception:
        return []


def collect_data(bv, *, progress: Progress = None, cancelled: Cancelled = None) -> Dict[str, Any]:
    """Build the core's input mapping by scanning ``bv`` for the three re-open APIs.

    The scan is best-effort and fully guarded; a view without analysis yields an
    empty ``create_sites`` list.  Each site's pooled ``flag_args`` are the
    integer constants passed at the call, and ``name_origin_reach`` is guessed
    from the containing function's signature.
    """
    sites: List[Dict[str, Any]] = []
    registered = _calls_fltregisterfilter(bv)
    functions = _functions(bv)
    stopped: Optional[str] = None
    scanned = 0
    for index, func in enumerate(functions):
        if index >= MAX_FUNCTIONS:
            stopped = "function_cap"
            break
        if cancelled is not None and cancelled():
            stopped = "cancelled"
            break
        if progress is not None and index % PROGRESS_EVERY == 0:
            progress(f"Scanning functions ({index}/{len(functions)})")
        scanned = index + 1
        for instruction in _hlil_instructions(func):
            statement_addr = int(getattr(instruction, "address", 0) or 0)
            for call in _call_exprs(instruction):
                api = canonical_api(_call_target_name(bv, call))
                if api == "unknown":
                    continue
                constants = _const_params(call)
                sites.append({
                    "addr": int(getattr(call, "address", 0) or statement_addr),
                    "api": api,
                    "function": _function_name(func),
                    "flag_args": constants,
                    "flags_resolved": bool(constants),
                    "attributes_resolved": False,
                    "name_origin_reach": _name_origin(func),
                })
    data: Dict[str, Any] = {"create_sites": sites}
    if stopped is not None:
        data[INCOMPLETE_KEY] = {"reason": stopped, "scanned": scanned, "total": len(functions)}
    if registered is not None:
        data["registered_minifilter"] = registered
    name = _view_name(bv)
    if name:
        data["filter_name"] = name
    return data


def _functions(bv) -> List[Any]:
    try:
        return list(getattr(bv, "functions", None) or [])
    except Exception:
        return []


def _calls_fltregisterfilter(bv) -> Optional[bool]:
    """Whether the view defines or imports ``FltRegisterFilter`` (``None`` when it cannot tell)."""
    getter = getattr(bv, "get_symbols", None)
    if not callable(getter):
        return None
    try:
        symbols = getter() or ()
    except Exception:
        return None
    for symbol in symbols:
        name = str(getattr(symbol, "raw_name", None) or getattr(symbol, "name", "") or "")
        if "FltRegisterFilter" in name:
            return True
    return False


def _view_name(bv) -> str:
    metadata = getattr(bv, "file", None)
    try:
        shown = str(getattr(metadata, "display_name", "") or "")
    except Exception:
        shown = ""
    raw = shown or str(getattr(metadata, "filename", "") or "")
    return raw.replace("\\", "/").rsplit("/", 1)[-1]


def build_report(bv, *, progress: Progress = None, cancelled: Cancelled = None) -> Report:
    """Collect the view's data and analyse it into a :class:`Report`.

    A scan that stopped early (cancelled, or capped at :data:`MAX_FUNCTIONS`) is
    logged at warn level and noted in the report's warnings with "at least" counts.
    """
    data = collect_data(bv, progress=progress, cancelled=cancelled)
    report = analyze(data)
    incomplete = data.get(INCOMPLETE_KEY)
    if incomplete:
        skipped = incomplete["total"] - incomplete["scanned"]
        why = ("the scan was cancelled" if incomplete["reason"] == "cancelled"
               else f"the scan stopped at the {MAX_FUNCTIONS} function limit")
        warning = (f"The report is partial: {why}; at least {len(report.findings)} re-open sites were found, and "
                   f"{skipped} of {incomplete['total']} functions were not scanned.")
        log("warn", warning)
        report.warnings.append(warning)
    return report


# --------------------------------------------------------------------------- results -> view


def strip_comment(text: Optional[str]) -> str:
    """``text`` without its ``[minifilter-fac]`` lines."""
    if not text:
        return ""
    return "\n".join(line for line in text.split("\n") if not line.startswith(COMMENT_PREFIX))


def merge_comment(existing: Optional[str], line: str) -> str:
    """Replace earlier ``[minifilter-fac]`` lines of ``existing`` with ``line``; keep the rest."""
    kept = strip_comment(existing)
    return f"{kept}\n{line}" if kept else line


@contextlib.contextmanager
def _undo_group(bv) -> Iterator[None]:
    """Group the edits made inside the block into ONE undo action when the view supports it."""
    transaction = getattr(bv, "undoable_transaction", None)
    if callable(transaction):
        with transaction():
            yield
        return
    begin = getattr(bv, "begin_undo_actions", None)
    commit = getattr(bv, "commit_undo_actions", None)
    if callable(begin) and callable(commit):
        state = begin()
        try:
            yield
        finally:
            commit(state)
        return
    yield


def _comment_for(finding) -> str:
    return (f"{COMMENT_PREFIX} forced-access-check omission ({finding.severity}); "
            f"{finding.api} re-open, name origin {origin_label(finding.name_origin)}")


def write_comments(bv, report: Report, *, cancelled: Cancelled = None) -> int:
    """Comment each omission site; returns how many comments were written or updated."""
    get_comment = getattr(bv, "get_comment_at", None)
    set_comment = getattr(bv, "set_comment_at", None)
    if not callable(get_comment) or not callable(set_comment):
        return 0
    written = 0
    with _undo_group(bv):
        for index, finding in enumerate(report.ranked_omissions()):
            if cancelled is not None and index % 256 == 0 and cancelled():
                break
            try:
                existing = get_comment(finding.addr) or ""
                merged = merge_comment(existing, _comment_for(finding))
                if merged != existing:
                    set_comment(finding.addr, merged)
                    written += 1
            except Exception as exc:
                log("warn", f"could not comment {finding.addr:#x}: {exc}")
    return written


def remove_comments(bv, *, cancelled: Cancelled = None) -> int:
    """Remove every ``[minifilter-fac]`` comment line from the view's address comments."""
    comments = getattr(bv, "address_comments", None)
    set_comment = getattr(bv, "set_comment_at", None)
    if not comments or not callable(set_comment):
        return 0
    removed = 0
    with _undo_group(bv):
        for index, (addr, text) in enumerate(dict(comments).items()):
            if cancelled is not None and index % 256 == 0 and cancelled():
                break
            if COMMENT_PREFIX in (text or ""):
                stripped = strip_comment(text)
                if stripped != text:
                    try:
                        set_comment(addr, stripped)
                        removed += 1
                    except Exception as exc:
                        log("warn", f"could not clear comment {addr:#x}: {exc}")
    return removed


# --------------------------------------------------------------------------- stored report (view metadata)


def store_report(bv, title: str, report: Report) -> None:
    """Keep the rendered report in the view's metadata for 'Show Last Report'."""
    store = getattr(bv, "store_metadata", None)
    if not callable(store):
        return
    payload = {
        "format": METADATA_FORMAT,
        "version": METADATA_VERSION,
        "title": title,
        "markdown": markdown_report(report, title),
        "plaintext": plaintext_report(report, title),
    }
    try:
        store(METADATA_KEY, payload)
    except Exception as exc:
        log("debug", f"could not store the report: {exc}")


def stored_report(bv) -> Optional[Dict[str, Any]]:
    """The stored ``(title, markdown, plaintext)`` payload, or ``None`` when absent or unreadable."""
    getter = getattr(bv, "query_metadata", None)
    if not callable(getter):
        return None
    try:
        value = getter(METADATA_KEY)
    except Exception:
        return None
    if not isinstance(value, dict) or value.get("format") != METADATA_FORMAT:
        return None
    if value.get("version") != METADATA_VERSION:
        return None
    return value
