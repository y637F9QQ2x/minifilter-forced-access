from __future__ import annotations

import binaryninja as bn
import pytest

from minifilter_forced_access import bn_adapter as adapter


# --------------------------------------------------------------------------- HLIL stand-ins


class Op:
    def __init__(self, name):
        self.name = name


class Operand:
    def __init__(self, constant=None, boxed=None):
        if constant is not None:
            self.constant = constant
        if boxed is not None:
            self.value = boxed


class ValueType:
    """Stand-in for a RegisterValueType member (only ``name`` is read)."""

    def __init__(self, name):
        self.name = name


class Boxed:
    """Stand-in for a RegisterValue: an integer ``value`` plus its ``type``."""

    def __init__(self, value, type_name="ConstantValue"):
        self.value = value
        self.type = ValueType(type_name)


class Call:
    def __init__(self, address, dest_const, params, name="HLIL_CALL"):
        self.operation = Op(name)
        self.address = address
        self.dest = Operand(constant=dest_const)
        self.params = [p if isinstance(p, Operand) else Operand(constant=p) for p in params]


class Other:
    operation = Op("HLIL_VAR")


class VarInit:
    """A statement node that assigns a call's return value (status = Call(...))."""

    def __init__(self, address, call, dest_var=None):
        self.operation = Op("HLIL_VAR_INIT")
        self.address = address
        # operands model: [destination variable, source expression]; only the
        # source is an IL node, mirroring how the real API nests the call.
        self.operands = [dest_var if dest_var is not None else object(), call]


class Hlil:
    def __init__(self, instructions):
        self.instructions = instructions


class Func:
    def __init__(self, name, instructions, type_text=""):
        self.symbol = type("Sym", (), {"name": name})()
        self.hlil = Hlil(instructions)
        self.type = type_text


class StandinView:
    def __init__(self, functions, symbols, filename="cldflt.sys"):
        self._functions = functions
        self._symbols = symbols  # address -> name
        self.file = bn.FileMetadata(filename)
        self.comments = {}
        self.metadata = {}

    @property
    def functions(self):
        return list(self._functions)

    def get_symbols(self):
        return [type("Sym", (), {"name": name, "raw_name": name})() for name in self._symbols.values()]

    def get_symbol_at(self, addr):
        name = self._symbols.get(addr)
        return type("Sym", (), {"name": name, "raw_name": name})() if name is not None else None

    def get_comment_at(self, addr):
        return self.comments.get(addr, "")

    def set_comment_at(self, addr, text):
        self.comments[addr] = text

    @property
    def address_comments(self):
        return dict(self.comments)

    def store_metadata(self, key, value):
        self.metadata[key] = value

    def query_metadata(self, key):
        return self.metadata[key]


# --------------------------------------------------------------------------- logging / UI


def test_logging_and_ui_helpers(monkeypatch):
    adapter.log("info", "hello")
    assert bn.LOG[-1] == ("info", "hello", adapter.LOGGER_NAME)
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False
    monkeypatch.delattr(bn, "core_ui_enabled")
    assert adapter.ui_enabled() is False
    adapter.show_message("T", "x", error=True)
    adapter.show_message("T", "y", warning=True)
    adapter.show_message("T", "z")
    assert [m[3] for m in bn.MESSAGES] == [bn.MessageBoxIcon.ErrorIcon, bn.MessageBoxIcon.WarningIcon,
                                           bn.MessageBoxIcon.InformationIcon]
    view = bn.BinaryView(b"\x00" * 4)
    adapter.show_report(view, "T", "md", "plain")
    adapter.show_report(None, "T2", "md", "plain")
    assert bn.REPORTS[0][0] is view and bn.REPORTS[1][0] is None


# --------------------------------------------------------------------------- collect_data


def _view_with_one_site(origin_type="FLT_CALLBACK_DATA", api_addr=0x5000, api="IoCreateFileEx"):
    call = Call(0x1100, api_addr, [0, 0x200])
    noise = Other()
    func = Func("FsPreCreate", [noise, call], type_text=origin_type)
    symbols = {api_addr: api, 0x9000: "FltRegisterFilter"}
    return StandinView([func], symbols)


def test_collect_data_finds_a_reopen_site():
    view = _view_with_one_site()
    data = adapter.collect_data(view)
    assert data["registered_minifilter"] is True and data["filter_name"] == "cldflt.sys"
    [site] = data["create_sites"]
    assert site["addr"] == 0x1100 and site["api"] == "IoCreateFileEx"
    assert site["function"] == "FsPreCreate" and site["flag_args"] == [0, 0x200]
    assert site["flags_resolved"] is True and site["attributes_resolved"] is False
    assert site["name_origin_reach"] == "irp_create"


def test_collect_data_classifies_fsctl_and_unknown_origins():
    assert adapter.collect_data(_view_with_one_site("FSCTL handler"))["create_sites"][0]["name_origin_reach"] == "fsctl"
    assert adapter.collect_data(_view_with_one_site("void *"))["create_sites"][0]["name_origin_reach"] == "unknown"


def test_collect_data_finds_an_assigned_return_call():
    # A kernel re-open returns NTSTATUS, so on real drivers the call is almost
    # always captured as `status = FltCreateFileEx(...)`, a HLIL_VAR_INIT whose
    # root operation is not a call. The nested call must still be collected.
    nested = Call(0x1200, 0x5000, [0, 0x200])
    stmt = VarInit(0x1200, nested)
    func = Func("FsPreCreate", [Other(), stmt], type_text="FLT_CALLBACK_DATA")
    view = StandinView([func], {0x5000: "FltCreateFileEx", 0x9000: "FltRegisterFilter"})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["addr"] == 0x1200 and site["api"] == "FltCreateFileEx"
    assert site["flag_args"] == [0, 0x200] and site["function"] == "FsPreCreate"


def test_collect_data_ignores_non_target_calls():
    call = Call(0x10, 0x7000, [1, 2])  # points at a non-target symbol
    view = StandinView([Func("f", [call])], {0x7000: "memcpy"})
    assert adapter.collect_data(view)["create_sites"] == []


def test_collect_data_reads_boxed_constants():
    call = Call(0x20, 0x5000, [Operand(boxed=Boxed(0x1)), Operand(constant=True)])
    view = StandinView([Func("g", [call])], {0x5000: "FltCreateFileEx"})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["flag_args"] == [1]  # the boolean operand is not treated as a constant


def test_collect_data_on_a_bare_object_is_empty():
    data = adapter.collect_data(object())
    assert data["create_sites"] == [] and "registered_minifilter" not in data


def test_collect_data_on_a_plain_view_has_no_sites():
    view = bn.BinaryView(b"\x00" * 16, start=0x1000)
    data = adapter.collect_data(view)
    assert data["create_sites"] == [] and data["registered_minifilter"] is False


def test_build_report_composes_collect_and_analyze():
    # the in-product collector cannot resolve OBJECT_ATTRIBUTES, so an IRP-origin omission is medium
    report = adapter.build_report(_view_with_one_site())
    assert len(report.findings) == 1 and report.omissions[0].severity == "medium"


# --------------------------------------------------------------------------- comments and metadata


def test_strip_and_merge_comments():
    assert adapter.strip_comment(None) == ""
    assert adapter.strip_comment("keep\n[minifilter-fac] old") == "keep"
    assert adapter.merge_comment("user\n[minifilter-fac] old", "[minifilter-fac] new") == "user\n[minifilter-fac] new"
    assert adapter.merge_comment(None, "[minifilter-fac] x") == "[minifilter-fac] x"


def test_write_and_remove_comments():
    view = _view_with_one_site()
    report = adapter.build_report(view)
    written = adapter.write_comments(view, report)
    assert written == 1
    assert view.comments[0x1100].startswith("[minifilter-fac] forced-access-check omission (medium)")
    # a second write changes nothing
    assert adapter.write_comments(view, report) == 0
    removed = adapter.remove_comments(view)
    assert removed == 1 and "[minifilter-fac]" not in view.comments[0x1100]
    assert adapter.remove_comments(view) == 0


def test_write_comments_without_comment_methods_returns_zero():
    report = adapter.build_report(_view_with_one_site())
    assert adapter.write_comments(object(), report) == 0
    assert adapter.remove_comments(object()) == 0


def test_write_comments_reports_per_site_failures(monkeypatch):
    view = _view_with_one_site()
    report = adapter.build_report(view)

    def boom(addr, text):
        raise RuntimeError("locked")

    monkeypatch.setattr(view, "set_comment_at", boom)
    assert adapter.write_comments(view, report) == 0
    assert any("could not comment" in t for _l, t, _g in bn.LOG)


def test_store_and_load_report():
    view = _view_with_one_site()
    report = adapter.build_report(view)
    adapter.store_report(view, "Title", report)
    stored = adapter.stored_report(view)
    assert stored is not None and stored["title"] == "Title"
    assert "## Forced-access-check omissions" in stored["markdown"]
    assert adapter.stored_report(object()) is None


def test_stored_report_rejects_foreign_or_old_payloads():
    view = _view_with_one_site()
    view.store_metadata(adapter.METADATA_KEY, {"format": "other", "version": 1})
    assert adapter.stored_report(view) is None
    view.store_metadata(adapter.METADATA_KEY, {"format": adapter.METADATA_FORMAT, "version": 99})
    assert adapter.stored_report(view) is None
    view.store_metadata(adapter.METADATA_KEY, "not a dict")
    assert adapter.stored_report(view) is None


def test_store_report_tolerates_a_failing_store(monkeypatch):
    view = _view_with_one_site()

    def boom(key, value):
        raise RuntimeError("read only")

    monkeypatch.setattr(view, "store_metadata", boom)
    adapter.store_report(view, "Title", adapter.build_report(view))  # must not raise
    assert any("could not store the report" in t for _l, t, _g in bn.LOG)


def test_collect_data_stops_at_the_function_budget(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_FUNCTIONS", 1)
    call = Call(0x30, 0x5000, [0])
    views = StandinView([Func("a", [call]), Func("b", [Call(0x40, 0x5000, [0])])], {0x5000: "IoCreateFileEx"})
    data = adapter.collect_data(views)
    assert len(data["create_sites"]) == 1  # only the first function was scanned


def test_collect_data_honours_cancellation():
    call = Call(0x30, 0x5000, [0])
    view = StandinView([Func("a", [call])], {0x5000: "IoCreateFileEx"})
    data = adapter.collect_data(view, cancelled=lambda: True, progress=lambda text: None)
    assert data["create_sites"] == []


# --------------------------------------------------------------------------- regressions


def test_register_value_fallback_needs_a_constant_type():
    # Regression: RegisterValue.value is an int for every value type, so an
    # undetermined, entry or stack-offset value must not be collected as a constant.
    params = [Operand(boxed=Boxed(0, "UndeterminedValue")), Operand(boxed=Boxed(3, "EntryValue")),
              Operand(boxed=Boxed(0x20, "StackFrameOffset")), Operand(boxed=Boxed(0x7, "ConstantValue")),
              Operand(boxed=Boxed(0x1000, "ConstantPointerValue")), Operand(boxed=Boxed(9, None)),
              Operand(boxed=Boxed(5, "RegisterValueType.ConstantValue"))]
    call = Call(0x20, 0x5000, params)
    [site] = adapter.collect_data(StandinView([Func("g", [call])], {0x5000: "FltCreateFileEx"}))["create_sites"]
    assert site["flag_args"] == [0x7, 0x1000, 5]
    undetermined = Call(0x30, 0x5000, [Operand(boxed=Boxed(0, "UndeterminedValue"))])
    [site] = adapter.collect_data(StandinView([Func("h", [undetermined])], {0x5000: "IoCreateFileEx"}))["create_sites"]
    assert site["flag_args"] == [] and site["flags_resolved"] is False


def _fake_view_with_sites(count=2):
    view = bn.BinaryView(b"\x00" * 64, start=0x1000)
    from minifilter_forced_access.core.report import analyze

    report = analyze({"create_sites": [{"addr": 0x1000 + i, "api": "IoCreateFileEx", "operation_flags": [0],
                                        "attributes": [0], "name_origin_reach": "irp_create"}
                                       for i in range(count)]})
    return view, report


def test_write_and_remove_comments_are_one_undo_group_each():
    # Regression: a batch of comment edits is one undo action.
    view, report = _fake_view_with_sites(3)
    assert adapter.write_comments(view, report) == 3
    assert view.undo_groups == 1 and view.open_undo is None
    assert adapter.remove_comments(view) == 3
    assert view.undo_groups == 2 and view.open_undo is None


def test_undo_group_falls_back_to_begin_and_commit():
    events = []

    class LegacyView(StandinView):
        def begin_undo_actions(self, anonymous_allowed=True):
            events.append("begin")
            return "state-1"

        def commit_undo_actions(self, id=None):
            events.append(("commit", id))

        def set_comment_at(self, addr, text):
            events.append("set")
            super().set_comment_at(addr, text)

    view = LegacyView([], {})
    _fake, report = _fake_view_with_sites(2)
    assert adapter.write_comments(view, report) == 2
    assert events == ["begin", "set", "set", ("commit", "state-1")]
    events.clear()
    assert adapter.remove_comments(view) == 2
    assert events == ["begin", "set", "set", ("commit", "state-1")]


def test_function_cap_is_warned_and_noted_in_the_report(monkeypatch):
    # Regression: a capped scan is logged at warn level and the report says it is partial.
    monkeypatch.setattr(adapter, "MAX_FUNCTIONS", 1)
    view = StandinView([Func("a", [Call(0x30, 0x5000, [0])]), Func("b", [Call(0x40, 0x5000, [0])]),
                        Func("c", [])], {0x5000: "IoCreateFileEx"})
    data = adapter.collect_data(view)
    assert data[adapter.INCOMPLETE_KEY] == {"reason": "function_cap", "scanned": 1, "total": 3}
    report = adapter.build_report(view)
    [warning] = [w for w in report.warnings if "partial" in w]
    assert "at least 1 re-open sites" in warning and "2 of 3 functions were not scanned" in warning
    assert ("warn", warning, adapter.LOGGER_NAME) in bn.LOG


def test_cancelled_scan_is_marked_partial():
    view = StandinView([Func("a", [Call(0x30, 0x5000, [0])]), Func("b", [Call(0x40, 0x5000, [0])])],
                       {0x5000: "IoCreateFileEx"})
    calls = []

    def cancelled():
        calls.append(1)
        return len(calls) > 1  # cancel before the second function

    report = adapter.build_report(view, cancelled=cancelled)
    assert len(report.findings) == 1
    assert any("cancelled" in w and "1 of 2 functions were not scanned" in w for w in report.warnings)


def test_complete_scan_has_no_partial_marker():
    view = _view_with_one_site()
    assert adapter.INCOMPLETE_KEY not in adapter.collect_data(view)
    assert not any("partial" in w for w in adapter.build_report(view).warnings)


def test_cancellation_is_polled_every_function_and_progress_is_throttled():
    # Regression: cancellation is checked before each function, progress every PROGRESS_EVERY.
    count = adapter.PROGRESS_EVERY * 2 + 3
    view = StandinView([Func(f"f{i}", []) for i in range(count)], {})
    polls, texts = [], []
    adapter.collect_data(view, cancelled=lambda: polls.append(1) or False, progress=texts.append)
    assert len(polls) == count
    assert len(texts) == 3 and texts[0] == f"Scanning functions (0/{count})"
    stop_at = 5
    seen = []
    data = adapter.collect_data(view, cancelled=lambda: seen.append(1) or len(seen) > stop_at)
    assert data[adapter.INCOMPLETE_KEY]["scanned"] == stop_at


# --------------------------------------------------------------------------- realistic call shapes


class ImportDest:
    """Stand-in for HLIL_IMPORT: the call destination is an import (IAT) address held in ``constant``."""

    def __init__(self, address):
        self.operation = Op("HLIL_IMPORT")
        self.constant = address


class Var:
    """Stand-in for a non-constant HLIL operand (HLIL_VAR): it has no ``constant``."""

    operation = Op("HLIL_VAR")


class RealCall:
    def __init__(self, address, dest, params, name="HLIL_CALL"):
        self.operation = Op(name)
        self.address = address
        self.dest = dest
        self.params = list(params)
        self.operands = [dest, self.params]


class Assign:
    def __init__(self, address, src, name="HLIL_ASSIGN"):
        self.operation = Op(name)
        self.address = address
        self.operands = [Var(), src]


def symbol_view(functions, symbols, listed=True):
    """A view whose ``get_symbol_at`` returns real-shaped symbol objects (address -> symbol)."""

    class SymbolView(StandinView):
        def get_symbol_at(self, addr):
            return symbols.get(addr)

        def get_symbols(self):
            return list(symbols.values()) if listed else []

    return SymbolView(functions, {})


def iat_symbol(address, raw_name, short_name=None):
    return bn.CoreSymbol(bn.SymbolType.ImportAddressSymbol, address, short_name or raw_name, raw_name=raw_name)


def typed_params(api, flags):
    """A call's parameter list with the API's documented count and ``flags`` at the Options/Flags index."""
    count, index = adapter.FLAGS_PARAM[api]
    params = [Var() for _ in range(count)]
    params[2] = Operand(constant=0x1F01FF)  # a constant elsewhere must not be read as the flags
    params[index] = Operand(constant=flags) if isinstance(flags, int) else flags
    return params


def test_flags_param_positions_match_the_documented_prototypes():
    assert adapter.FLAGS_PARAM == {"IoCreateFileEx": (15, 13), "FltCreateFileEx": (15, 14),
                                   "FltCreateFileEx2": (16, 14)}


@pytest.mark.parametrize("api", ["IoCreateFileEx", "FltCreateFileEx", "FltCreateFileEx2"])
def test_typed_call_reads_the_flags_argument_by_position(api):
    iat = 0x9000
    forced = RealCall(0x1100, ImportDest(iat), typed_params(api, 0x101))  # IO_FORCE_ACCESS_CHECK | 0x100
    missing = RealCall(0x1200, ImportDest(iat), typed_params(api, 0x100))
    unknown = RealCall(0x1300, ImportDest(iat), typed_params(api, Var()))
    func = Func("Helper", [Assign(0x1100, forced), Assign(0x1200, missing, "HLIL_VAR_INIT"),
                           Assign(0x1300, unknown, "HLIL_RET")])
    view = symbol_view([func], {iat: iat_symbol(iat, f"__imp_{api}")})
    sites = adapter.collect_data(view)["create_sites"]
    assert [site["addr"] for site in sites] == [0x1100, 0x1200, 0x1300]
    assert all(site["api"] == api and "flag_args" not in site for site in sites)
    assert sites[0]["operation_flags"] == [0x101] and sites[0]["flags_resolved"] is True
    assert sites[1]["operation_flags"] == [0x100]
    assert sites[2]["operation_flags"] == [] and sites[2]["flags_resolved"] is False
    assert all(site["attributes_resolved"] is False for site in sites)
    report = adapter.build_report(view)
    assert [f.addr for f in report.omissions] == [0x1200, 0x1300]
    cleared = report.findings[0]
    assert cleared.severity == "info" and cleared.io_force and not cleared.omitted
    assert not any("pooled" in w for w in report.warnings)
    md = adapter.markdown_report(report, "T")
    assert "neither control set (object attributes not resolved)" in md
    assert "neither control set (operation flags and object attributes not resolved)" in md


def test_obj_force_constant_in_another_argument_never_clears_a_typed_site():
    # 0x400 (OBJ_FORCE_ACCESS_CHECK) or 0x1 elsewhere in the call is not the flags argument.
    params = typed_params("FltCreateFileEx", 0)
    params[11] = Operand(constant=0x401)  # CreateOptions
    params[10] = Operand(constant=0x1)  # CreateDisposition FILE_OPEN
    call = RealCall(0x40, ImportDest(0x9000), params)
    view = symbol_view([Func("f", [call])], {0x9000: iat_symbol(0x9000, "FltCreateFileEx")})
    [finding] = adapter.build_report(view).findings
    assert finding.omitted and not finding.io_force and not finding.obj_force


def test_untyped_call_keeps_the_pooled_fallback():
    count, _index = adapter.FLAGS_PARAM["IoCreateFileEx"]
    params = [Operand(constant=0x1)] + [Var() for _ in range(count - 2)]  # one parameter short
    call = RealCall(0x50, ImportDest(0x9000), params, "HLIL_TAILCALL")
    view = symbol_view([Func("f", [call])], {0x9000: iat_symbol(0x9000, "IoCreateFileEx")})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["flag_args"] == [0x1] and "operation_flags" not in site
    [finding] = adapter.build_report(view).findings
    assert finding.pooled and finding.omitted


@pytest.mark.parametrize("raw_name", [
    "FltCreateFileEx", "__imp_FltCreateFileEx", "__imp__FltCreateFileEx@60", "_FltCreateFileEx@60",
    "FltCreateFileEx@IAT", " fltcreatefileex ",
])
def test_import_decorations_are_ignored(raw_name):
    assert adapter.api_of_name(raw_name) == "FltCreateFileEx"
    call = RealCall(0x60, ImportDest(0x9000), typed_params("FltCreateFileEx", 0))
    view = symbol_view([Func("f", [call])], {0x9000: iat_symbol(0x9000, raw_name)})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["api"] == "FltCreateFileEx"


@pytest.mark.parametrize("name", [
    "FltCreateFileExW", "__imp_FltCreateFile", "MyFltCreateFileEx", "FltCreateFileEx@abc", "@60", "__imp_",
    "__FltCreateFileEx", None, 7,
])
def test_import_normalisation_never_matches_another_name(name):
    assert adapter.api_of_name(name) == "unknown"


def test_the_shown_name_is_tried_when_the_raw_name_does_not_match():
    symbol = iat_symbol(0x9000, "?decorated@@YAXXZ", short_name="IoCreateFileEx")

    class Shown:
        raw_name = symbol.raw_name
        name = "IoCreateFileEx"

    call = RealCall(0x70, ImportDest(0x9000), typed_params("IoCreateFileEx", 0))
    view = symbol_view([Func("f", [call])], {0x9000: Shown()})
    assert adapter.collect_data(view)["create_sites"][0]["api"] == "IoCreateFileEx"

    class Raising:
        @property
        def raw_name(self):
            raise RuntimeError("stale handle")

        name = "IoCreateFileEx"

    view = symbol_view([Func("f", [call])], {0x9000: Raising()}, listed=False)
    assert adapter.collect_data(view)["create_sites"][0]["api"] == "IoCreateFileEx"


def test_call_target_lookup_failures_are_not_sites():
    call = RealCall(0x80, ImportDest(0x9000), typed_params("IoCreateFileEx", 0))

    class Failing(StandinView):
        def get_symbol_at(self, addr):
            raise RuntimeError("no symbol")

    assert adapter.collect_data(Failing([Func("f", [call])], {}))["create_sites"] == []

    class NoLookup:
        functions = [Func("f", [call])]

    assert adapter.collect_data(NoLookup())["create_sites"] == []
    dynamic = RealCall(0x90, Var(), typed_params("IoCreateFileEx", 0))  # call through a register
    view = symbol_view([Func("f", [dynamic])], {})
    assert adapter.collect_data(view)["create_sites"] == []


def test_unreadable_params_fall_back_to_an_empty_pool():
    class BadParams:
        operation = Op("HLIL_CALL")
        address = 0xA0
        dest = ImportDest(0x9000)

        @property
        def params(self):
            raise RuntimeError("no IL")

    view = symbol_view([Func("f", [BadParams()])], {0x9000: iat_symbol(0x9000, "IoCreateFileEx")})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["flag_args"] == [] and site["flags_resolved"] is False


# --------------------------------------------------------------------------- guessed origin and cancelled comments


def test_guessed_origins_are_marked_in_data_report_and_comment():
    view = _view_with_one_site()
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["name_origin_guessed"] is True
    report = adapter.build_report(view)
    [warning] = [w for w in report.warnings if "guessed" in w]
    assert warning.startswith("1 site(s) have a name origin guessed")
    assert "guessed from the containing function's signature" in report.omissions[0].rationale
    adapter.write_comments(view, report)
    assert view.comments[0x1100].endswith("name origin an IRP_MJ_CREATE request (guessed)")
    assert adapter.remove_comments(view) == 1 and "[minifilter-fac]" not in view.comments[0x1100]


def test_unknown_origin_is_not_marked_guessed():
    view = _view_with_one_site("void *")
    [site] = adapter.collect_data(view)["create_sites"]
    assert "name_origin_guessed" not in site
    report = adapter.build_report(view)
    assert not any("guessed" in w for w in report.warnings)
    adapter.write_comments(view, report)
    assert not view.comments[0x1100].endswith("(guessed)")


def test_cancelled_comment_pass_is_warned_and_noted_in_the_report():
    view, report = _fake_view_with_sites(3)
    before = list(report.warnings)
    assert adapter.write_comments(view, report, cancelled=lambda: True) == 0
    [warning] = [w for w in report.warnings if w not in before]
    assert warning == ("Commenting was cancelled: 3 of 3 omission sites were not visited, so at least 3 were "
                       "not commented by this scan.")
    assert ("warn", warning, adapter.LOGGER_NAME) in bn.LOG
    assert not view.comments


def test_comment_pass_cancelled_after_the_first_batch():
    view, report = _fake_view_with_sites(300)
    polls = []
    written = adapter.write_comments(view, report, cancelled=lambda: polls.append(1) or len(polls) > 1)
    assert written == 256 and len(view.comments) == 256
    assert any("44 of 300 omission sites were not visited, so at least 44" in w for w in report.warnings)
    view2, report2 = _fake_view_with_sites(3)
    assert adapter.write_comments(view2, report2, cancelled=lambda: False) == 3
    assert not any("cancelled" in w for w in report2.warnings)


# --------------------------------------------------------------------------- fix regressions


@pytest.mark.parametrize("raw_name", ["_FltCreateFileEx", "FltCreateFileEx@60", "_FltCreateFileEx@60",
                                      "__imp_FltCreateFileEx", "FltCreateFileEx@IAT"])
def test_a_driver_local_function_is_not_taken_for_the_import(raw_name):
    # Regression: decorations were stripped for every symbol, so a local function named like the API matched.
    local = bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x9000, raw_name, raw_name=raw_name)
    call = RealCall(0x60, ImportDest(0x9000), typed_params("FltCreateFileEx", 0))
    view = symbol_view([Func("f", [call])], {0x9000: local})
    assert adapter.collect_data(view)["create_sites"] == []
    assert adapter.api_of_name(raw_name, decorated=False) == "unknown"


def test_an_exactly_named_local_function_and_import_types_still_match():
    call = RealCall(0x60, ImportDest(0x9000), typed_params("FltCreateFileEx", 0))
    local = bn.CoreSymbol(bn.SymbolType.FunctionSymbol, 0x9000, "FltCreateFileEx", raw_name="FltCreateFileEx")
    assert adapter.collect_data(symbol_view([Func("f", [call])], {0x9000: local}))["create_sites"][0]["api"] \
        == "FltCreateFileEx"
    for kind in (bn.SymbolType.ImportedFunctionSymbol, bn.SymbolType.ExternalSymbol):
        symbol = bn.CoreSymbol(kind, 0x9000, "_FltCreateFileEx@60", raw_name="_FltCreateFileEx@60")
        [site] = adapter.collect_data(symbol_view([Func("f", [call])], {0x9000: symbol}))["create_sites"]
        assert site["api"] == "FltCreateFileEx"


def test_a_bare_leading_underscore_is_not_stripped_even_for_an_import():
    assert adapter.api_of_name("_FltCreateFileEx") == "unknown"
    assert adapter.api_of_name("__imp__FltCreateFileEx") == "FltCreateFileEx"
    call = RealCall(0x60, ImportDest(0x9000), typed_params("FltCreateFileEx", 0))
    view = symbol_view([Func("f", [call])], {0x9000: iat_symbol(0x9000, "_FltCreateFileEx")})
    assert adapter.collect_data(view)["create_sites"] == []


def test_a_symbol_whose_type_cannot_be_read_must_match_exactly():
    class NoType:
        raw_name = "_FltCreateFileEx@60"
        name = "_FltCreateFileEx@60"

        @property
        def type(self):
            raise RuntimeError("stale handle")

    call = RealCall(0x60, ImportDest(0x9000), typed_params("FltCreateFileEx", 0))
    assert adapter.collect_data(symbol_view([Func("f", [call])], {0x9000: NoType()}))["create_sites"] == []


def test_cleared_sites_with_a_guessed_origin_do_not_warn():
    # Regression: the guessed-origin warning counted every finding, though only omissions depend on the origin.
    cleared = RealCall(0x1100, ImportDest(0x9000), typed_params("IoCreateFileEx", 0x1))
    func = Func("FsPreCreate", [cleared], type_text="FLT_CALLBACK_DATA")
    view = symbol_view([func], {0x9000: iat_symbol(0x9000, "IoCreateFileEx")})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["name_origin_guessed"] is True
    report = adapter.build_report(view)
    assert not report.omissions
    assert not any("guessed" in w for w in report.warnings)
    missing = RealCall(0x1200, ImportDest(0x9000), typed_params("IoCreateFileEx", 0x100))
    func = Func("FsPreCreate", [cleared, missing], type_text="FLT_CALLBACK_DATA")
    report = adapter.build_report(symbol_view([func], {0x9000: iat_symbol(0x9000, "IoCreateFileEx")}))
    [warning] = [w for w in report.warnings if "guessed" in w]
    assert warning.startswith("1 site(s) have a name origin guessed")



# --------------------------------------------------------------------------- one row per call site


class Block:
    """A compound statement (an if or loop body) holding nested statements as operands."""

    def __init__(self, address, *statements):
        self.operation = Op("HLIL_IF")
        self.address = address
        self.operands = [Other(), list(statements)]


def test_a_call_under_nested_statements_is_collected_once():
    # Like Binary Ninja's hlil.instructions, the stand-in lists the re-open
    # statement on its own and also inside each enclosing statement's body, so a
    # walk that descends into the bodies reaches the call three times.
    call = Call(0x14005F41F, 0x5000, [0, 0x200])
    stmt = VarInit(0x14005F41F, call)
    inner = Block(0x14005F400, stmt)
    outer = Block(0x14005F3F0, inner)
    func = Func("HsmFltPreCreate", [outer, inner, stmt], type_text="void *")
    view = StandinView([func], {0x5000: "FltCreateFileEx2", 0x9000: "FltRegisterFilter"})
    [site] = adapter.collect_data(view)["create_sites"]
    assert site["addr"] == 0x14005F41F and site["api"] == "FltCreateFileEx2"
    report = adapter.build_report(view)
    assert len(report.findings) == 1 and len(report.omissions) == 1
    assert report.to_dict()["site_count"] == 1
