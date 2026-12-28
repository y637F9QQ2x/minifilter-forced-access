"""Compose the per-site findings into a report (Markdown, plain text and JSON).

:func:`analyze` is the single entry point: it normalises the supplied data,
evaluates each site and returns a :class:`Report`.  The report lists every
analysed re-open call site once and, separately, the forced-access-check omission rows that are
the research artifact this plugin produces.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .errors import ParseError
from .omission import ForcedAccessCheck, control_summary, evaluate
from .origin import Finding, SEVERITY_ORDER, annotate, origin_label, severity_rank
from .sites import (
    MAX_TEXT,
    CreateSite,
    _as_bool,
    clip_text,
    coerce_str,
    first_present,
    is_control,
    normalize_sites,
)

__all__ = ["Report", "TOOL", "analyze", "json_report", "markdown_report", "plaintext_report"]

TOOL = "minifilter-forced-access"
#: Most omission rows written into one rendered report; the rest are summarised.
MAX_RENDERED_ROWS = 2000
_MD_SPECIAL = "\\`*_[]<>|"


@dataclass
class Report:
    """The result of analysing one mini-filter's re-open call sites."""

    findings: List[Finding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    filter_name: str = ""
    registered_minifilter: Optional[bool] = None

    @property
    def omissions(self) -> List[Finding]:
        """The findings where both forced-access-check controls are omitted."""
        return [finding for finding in self.findings if finding.omitted]

    @property
    def empty(self) -> bool:
        """Whether no call site was supplied at all."""
        return not self.findings

    def severity_counts(self) -> Dict[str, int]:
        """Count of omission findings per severity (highest-first keys present only)."""
        counts: Dict[str, int] = {}
        for finding in self.omissions:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def ranked_omissions(self) -> List[Finding]:
        """Omission findings, most severe first, then by address."""
        return sorted(self.omissions, key=lambda f: (-severity_rank(f.severity), f.addr))

    def to_dict(self) -> Dict[str, Any]:
        """A JSON-compatible view of the whole report."""
        return {
            "tool": TOOL,
            "format": 1,
            "filter_name": self.filter_name,
            "registered_minifilter": self.registered_minifilter,
            "site_count": len(self.findings),
            "omission_count": len(self.omissions),
            "severity_counts": self.severity_counts(),
            "sites": [_finding_dict(finding) for finding in self.findings],
            "omissions": [_finding_dict(finding) for finding in self.ranked_omissions()],
            "warnings": list(self.warnings),
        }


def _finding_dict(finding: Finding) -> Dict[str, Any]:
    return {
        "address": finding.addr,
        "api": finding.api,
        "function": finding.function,
        "io_force_access_check": finding.io_force,
        "obj_force_access_check": finding.obj_force,
        "flags_resolved": finding.flags_resolved,
        "attributes_resolved": finding.attributes_resolved,
        "name_origin": finding.name_origin,
        "attacker_influenced": finding.attacker_influenced,
        "omits_both": finding.omitted,
        "severity": finding.severity,
        "rationale": finding.rationale,
        "pooled": finding.pooled,
    }


def _distinct_sites(sites: List[CreateSite]) -> Tuple[List[CreateSite], int]:
    """``sites`` with each call site once, and how many repeats carried different facts.

    A call site is its address, API and function.  A collector that walks nested
    statements can supply one call once per enclosing statement; an identical
    repeat carries nothing new and is dropped silently, a repeat with different
    facts is dropped and counted so the report can say so.  Sites without an
    address (``addr`` 0) are never merged: nothing proves two of them are one call.
    """
    kept: Dict[Tuple[int, str, str], CreateSite] = {}
    out: List[CreateSite] = []
    conflicting = 0
    for site in sites:
        if site.addr:
            key = (site.addr, site.api, site.function)
            first = kept.get(key)
            if first is not None:
                if first != site:
                    conflicting += 1
                continue
            kept[key] = site
        out.append(site)
    return out, conflicting


def analyze(data: Any) -> Report:
    """Analyse ``data`` and return the forced-access-check omission :class:`Report`.

    ``data`` is the mapping described in the README: a ``create_sites`` list and
    optional ``filter_name`` / ``registered_minifilter`` metadata.  Malformed
    input raises :class:`ParseError`.  Each call site (address, API and
    function) yields one finding: a repeated entry is dropped, with a warning
    when its facts differ from the first one.
    """
    if not isinstance(data, dict):
        raise ParseError(f"analysis data must be a mapping, got {type(data).__name__}")
    sites, conflicting = _distinct_sites(normalize_sites(data))
    findings = [annotate(site, evaluate(site)) for site in sites]
    warnings: List[str] = []
    if conflicting:
        warnings.append(
            f"{conflicting} repeated call site(s) carried facts that differ from the first entry for the same "
            "address, API and function; the first entry was kept and at least that many entries were dropped."
        )
    registered = data.get("registered_minifilter")
    if isinstance(registered, (int, str)) and not isinstance(registered, bool):
        # Parse words such as "false" / "0" the same way as the per-site flags;
        # bool() would turn every non-empty string into True.
        registered = _as_bool(registered, "registered_minifilter")
    elif registered is not None and not isinstance(registered, bool):
        try:
            registered = bool(registered)
        except ParseError:
            raise
        except Exception:
            raise ParseError("registered_minifilter is not a valid boolean", "registered_minifilter") from None
    if registered is False:
        warnings.append(
            "The supplied data marks this binary as not a registered mini-filter (no FltRegisterFilter found); "
            "the re-open omissions below may not apply."
        )
    pooled = [site for site in sites if site.pooled]
    if pooled:
        warnings.append(
            f"{len(pooled)} site(s) supplied pooled flag constants and were not evaluated; at least {len(pooled)} "
            "require manual confirmation."
        )
    ignored = [site for site in sites if site.ignored_flag_args]
    if ignored:
        shown = ", ".join(f"{site.addr:#x}" for site in ignored[:10])
        more = f" and {len(ignored) - 10} more" if len(ignored) > 10 else ""
        values = sum(site.ignored_flag_args for site in ignored)
        warnings.append(
            f"{len(ignored)} site(s) supplied flag_args together with operation_flags or attributes; at least "
            f"{values} flag_args value(s) were ignored (sites {shown}{more})."
        )
    truncated = [site for site in sites if site.function_dropped]
    if truncated:
        dropped = sum(site.function_dropped for site in truncated)
        warnings.append(
            f"{len(truncated)} function label(s) were truncated to {MAX_TEXT} characters; at least {dropped} "
            "characters were dropped in total (the report shows the clipped labels)."
        )
    filter_value = first_present(data, "filter_name", "filter")
    filter_name, filter_dropped = clip_text("" if filter_value is None else filter_value, "filter_name")
    if filter_dropped:
        warnings.append(
            f"The filter name was truncated to {MAX_TEXT} characters; at least {filter_dropped} characters were "
            "dropped."
        )
    return Report(findings=findings, warnings=warnings, filter_name=filter_name, registered_minifilter=registered)


def md_escape(text: Any) -> str:
    """``text`` rendered as inert single-line Markdown."""
    out: List[str] = []
    for char in coerce_str(text):
        if char in _MD_SPECIAL:
            out.append("\\" + char)
        elif is_control(ord(char)):
            out.append(f"\\x{ord(char):02x}")
        else:
            out.append(char)
    return "".join(out)


def _plain(text: Any) -> str:
    return "".join(f"\\x{ord(c):02x}" if is_control(ord(c)) else c for c in coerce_str(text))


def _summary_line(report: Report) -> str:
    name = report.filter_name or "the view"
    if report.empty:
        return f"No mini-filter re-open call sites were supplied for {name}."
    omissions = len(report.omissions)
    if not omissions:
        return (f"{len(report.findings)} re-open call sites in {name}; all set a forced-access-check control.")
    return (f"{len(report.findings)} re-open call sites in {name}; {omissions} omit both forced-access-check "
            "controls.")


def _control(finding: Finding) -> str:
    check = ForcedAccessCheck(finding.io_force, finding.obj_force, finding.flags_resolved,
                              finding.attributes_resolved)
    return control_summary(check, finding.pooled)


def _origin(finding: Finding) -> str:
    """The finding's name-origin phrase, marked when the origin was guessed rather than traced."""
    return origin_label(finding.name_origin) + (" (guessed)" if finding.name_origin_guessed else "")


def _rows(report: Report) -> List[Finding]:
    ranked = report.ranked_omissions()
    return ranked[:MAX_RENDERED_ROWS]


def markdown_report(report: Report, title: str) -> str:
    """The full report as Markdown."""
    lines = [f"# {md_escape(title)}", "", md_escape(_summary_line(report)), ""]
    if report.registered_minifilter is False:
        lines += ["> Note: the supplied data says this binary is not a registered mini-filter.", ""]
    counts = report.severity_counts()
    if counts:
        ordered = [s for s in reversed(SEVERITY_ORDER) if s in counts]
        lines += ["Omissions by severity: " + ", ".join(f"{s}: {counts[s]}" for s in ordered), ""]
    rendered = _rows(report)
    if rendered:
        lines += ["## Forced-access-check omissions", "",
                  "| Address | API | Function | Name origin | Severity | Rationale |",
                  "|---|---|---|---|---|---|"]
        for finding in rendered:
            lines.append(
                f"| {finding.addr:#x} | {md_escape(finding.api)} | {md_escape(finding.function) or '-'} | "
                f"{md_escape(_origin(finding))} | {md_escape(finding.severity)} | "
                f"{md_escape(finding.rationale)} |")
        lines.append("")
        extra = len(report.omissions) - len(rendered)
        if extra > 0:
            lines += [f"...and at least {extra} more omission sites are not shown in this report.", ""]
    if report.findings:
        lines += ["## All analysed re-opens", "",
                  "| Address | API | Function | Forced access check | Name origin |",
                  "|---|---|---|---|---|"]
        for finding in report.findings[:MAX_RENDERED_ROWS]:
            lines.append(
                f"| {finding.addr:#x} | {md_escape(finding.api)} | {md_escape(finding.function) or '-'} | "
                f"{md_escape(_control(finding))} | {md_escape(_origin(finding))} |")
        lines.append("")
        extra = len(report.findings) - min(len(report.findings), MAX_RENDERED_ROWS)
        if extra > 0:
            lines += [f"...and at least {extra} more re-open sites are not shown in this report.", ""]
    if report.warnings:
        lines += ["## Warnings", ""] + [f"- {md_escape(w)}" for w in report.warnings] + [""]
    return "\n".join(lines)


def plaintext_report(report: Report, title: str) -> str:
    """The full report as plain text."""
    heading = _plain(title)
    lines = [heading, "=" * min(len(heading), 80), "", _plain(_summary_line(report)), ""]
    counts = report.severity_counts()
    if counts:
        ordered = [s for s in reversed(SEVERITY_ORDER) if s in counts]
        lines.append("Omissions by severity: " + ", ".join(f"{s}: {counts[s]}" for s in ordered))
    rendered = _rows(report)
    if rendered:
        lines += ["", "Forced-access-check omissions:"]
        for finding in rendered:
            lines.append(
                f"  {finding.addr:#x}  {_plain(finding.api)}  [{finding.severity}]  "
                f"{_plain(_origin(finding))}  {_plain(finding.function) or '-'}")
            lines.append(f"      {_plain(finding.rationale)}")
        extra = len(report.omissions) - len(rendered)
        if extra > 0:
            lines.append(f"  ...and at least {extra} more omission sites are not shown in this report.")
    if report.warnings:
        lines += ["", "Warnings:"] + [f"  {_plain(w)}" for w in report.warnings]
    return "\n".join(lines) + "\n"


def json_report(report: Report) -> Dict[str, Any]:
    """The report as a JSON-compatible dictionary (same as :meth:`Report.to_dict`)."""
    return report.to_dict()
