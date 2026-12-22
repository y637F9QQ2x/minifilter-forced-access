"""Plugin registration (commands, settings) and the background command implementations."""

from __future__ import annotations

import functools
import json
import threading
import traceback
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Set, Tuple

import binaryninja as bn

from . import bn_adapter as adapter

__all__ = ["MENU", "SETTINGS_GROUP", "Options", "RemoveTask", "ScanTask", "ShowReportTask", "register"]

MENU = "Mini-Filter Forced-Access-Check Omission"
SETTINGS_GROUP = "minifilter_forced_access"

_REGISTERED = False
_RUNNING: Set[object] = set()
_RUNNING_LOCK = threading.Lock()

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("annotate", {
        "title": "Comment omission sites",
        "type": "boolean",
        "default": True,
        "description": ("Write a comment at each forced-access-check omission site so the findings are visible in "
                        "the disassembly and HLIL views."),
    }),
    ("showReport", {
        "title": "Show report",
        "type": "boolean",
        "default": True,
        "description": "Open a Markdown report when a scan finishes.",
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


@dataclass(frozen=True)
class Options:
    annotate: bool = True
    show_report: bool = True

    @classmethod
    def from_settings(cls, bv=None) -> "Options":
        settings = bn.Settings()

        def read(name: str) -> bool:
            try:
                if not settings.contains(_key(name)):
                    return bool(_DEFAULTS[name])
                return bool(settings.get_bool(_key(name), bv))
            except Exception:  # API differences: fall back to the default
                return bool(_DEFAULTS[name])

        return cls(annotate=read("annotate"), show_report=read("showReport"))


def _view_name(bv) -> str:
    metadata = getattr(bv, "file", None)
    try:
        shown = str(getattr(metadata, "display_name", "") or "")
    except Exception:
        shown = ""
    raw = shown or str(getattr(metadata, "filename", "") or "")
    return raw.replace("\\", "/").rsplit("/", 1)[-1] or "view"


def _title(bv) -> str:
    return f"{MENU}: {_view_name(bv)}"


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if adapter.ui_enabled():
        adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


def _view_key(bv) -> object:
    session = getattr(getattr(bv, "file", None), "session_id", None)
    return ("session", session) if isinstance(session, int) else ("object", id(bv))


def _launch(bv, task: "_Task") -> Optional["_Task"]:
    key = _view_key(bv)
    with _RUNNING_LOCK:
        busy = key in _RUNNING
        if not busy:
            _RUNNING.add(key)
    if busy:
        _notify(f"{MENU} is already running on {_view_name(bv)}; wait for it to finish or cancel it in the status "
                "bar.", level="warn")
        return None
    task.guard = key
    try:
        task.start()
    except Exception:
        with _RUNNING_LOCK:
            _RUNNING.discard(key)
        raise
    return task


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task that reports failures and releases the per-view guard."""

    def __init__(self, bv, label: str, options: Optional[Options] = None) -> None:
        super().__init__(f"{MENU}: {label}", True)
        self.bv = bv
        self.options = options or Options.from_settings(bv)
        self.guard: Optional[object] = None
        self.completed = False

    def _progress(self, text: str) -> None:
        self.progress = f"{MENU}: {text}"

    def _cancelled(self) -> bool:
        return bool(self.cancelled)

    def run(self) -> None:
        try:
            self._run()
        except Exception:
            adapter.log("error", f"{type(self).__name__} failed:\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, "The command failed; the details are in the log.", error=True)
        finally:
            if self.guard is not None:
                with _RUNNING_LOCK:
                    _RUNNING.discard(self.guard)

    def _run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


class ScanTask(_Task):
    """Scan the view for re-open call sites and report forced-access-check omissions."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "scanning for omissions", options)
        self.report = None
        self.commented = 0

    def _run(self) -> None:
        self._progress("Collecting re-open call sites")
        report = adapter.build_report(self.bv, progress=self._progress, cancelled=self._cancelled)
        self.report = report
        if self._cancelled():
            # A cancelled scan is partial: keep the last complete stored report and
            # leave the view untouched instead of presenting partial data as complete.
            adapter.log("warn", f"{_view_name(self.bv)}: the scan was cancelled; no comments were written and "
                        "the previously stored report is kept.")
            return
        for warning in report.warnings:
            adapter.log("warn", warning)
        if self.options.annotate and report.omissions:
            self._progress("Commenting omission sites")
            self.commented = adapter.write_comments(self.bv, report, cancelled=self._cancelled)
        title = _title(self.bv)
        adapter.store_report(self.bv, title, report)
        name = _view_name(self.bv)
        if report.empty:
            _notify(f"No mini-filter re-open call sites were found in {name}.", level="warn")
        else:
            adapter.log("info", f"{name}: {len(report.findings)} re-open sites, {len(report.omissions)} "
                        f"forced-access-check omissions, {self.commented} commented")
        if self.options.show_report:
            adapter.show_report(self.bv, title, adapter.markdown_report(report, title),
                                adapter.plaintext_report(report, title))
        self.completed = True


class ShowReportTask(_Task):
    """Show the report stored by the last scan."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "loading the report", options)

    def _run(self) -> None:
        stored = adapter.stored_report(self.bv)
        if stored is None:
            _notify(f"No stored report for {_view_name(self.bv)}; run '{MENU} > Scan for Omissions' first.",
                    level="warn")
            return
        adapter.show_report(self.bv, str(stored.get("title") or _title(self.bv)),
                            str(stored.get("markdown") or ""), str(stored.get("plaintext") or ""))
        self.completed = True


class RemoveTask(_Task):
    """Remove the [minifilter-fac] comment lines the plugin added."""

    def __init__(self, bv, options: Optional[Options] = None) -> None:
        super().__init__(bv, "removing comments", options)
        self.count = 0

    def _run(self) -> None:
        self.count = adapter.remove_comments(self.bv, cancelled=self._cancelled)
        name = _view_name(self.bv)
        if self.count:
            _notify(f"Removed the {adapter.COMMENT_PREFIX} lines of {self.count} comments in {name}.")
        else:
            _notify(f"No {adapter.COMMENT_PREFIX} comment lines were found in {name}.")
        self.completed = True


# --------------------------------------------------------------------------- commands


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            if adapter.ui_enabled():
                adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def scan_view(bv) -> Optional[ScanTask]:
    """Command: scan the view and report forced-access-check omissions."""
    return _launch(bv, ScanTask(bv))  # type: ignore[return-value]


def show_last_report(bv) -> Optional[ShowReportTask]:
    """Command: show the report stored by the last scan."""
    return _launch(bv, ShowReportTask(bv))  # type: ignore[return-value]


def remove_comments_command(bv) -> Optional[RemoveTask]:
    """Command: remove the plugin's comment lines (asks first in the UI)."""
    if adapter.ui_enabled():
        answer = bn.show_message_box(MENU, f"Remove every {adapter.COMMENT_PREFIX} comment line from this view? "
                                     "Other comment text is kept.",
                                     bn.MessageBoxButtonSet.YesNoButtonSet, bn.MessageBoxIcon.QuestionIcon)
        if answer != bn.MessageBoxButtonResult.YesButton:
            return None
    return _launch(bv, RemoveTask(bv))  # type: ignore[return-value]


def _has_view(bv) -> bool:
    return bv is not None


COMMANDS = (
    ("register", "Scan for Omissions", "Find mini-filter re-open sites that omit both forced-access-check controls",
     scan_view, _has_view),
    ("register", "Show Last Report", "Show the report stored by the last scan", show_last_report, _has_view),
    ("register", "Remove [minifilter-fac] Comments", "Remove the comment lines this plugin added",
     remove_comments_command, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
