from __future__ import annotations

import binaryninja as bn
import pytest

from minifilter_forced_access import plugin
from minifilter_forced_access.core.report import analyze


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    plugin._RUNNING.clear()
    yield
    plugin._RUNNING.clear()


def set_bool(name, value):
    bn.Settings().set_bool(plugin._key(name), value)


def crafted_report():
    return analyze({"create_sites": [{"addr": 0x1200, "api": "IoCreateFileEx", "function": "PreCreate",
                                      "flag_args": [0], "name_origin_reach": "irp_create"}],
                    "filter_name": "cldflt.sys"})


def test_options_from_settings(monkeypatch):
    assert plugin.Options.from_settings() == plugin.Options()
    set_bool("annotate", False)
    set_bool("showReport", False)
    options = plugin.Options.from_settings()
    assert not options.annotate and not options.show_report
    bn.Settings.reset()
    assert plugin.Options.from_settings() == plugin.Options()
    plugin._register_settings()
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    assert plugin.Options.from_settings() == plugin.Options()


def test_settings_registration_failure_is_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_scan_reports_and_comments(monkeypatch):
    report = crafted_report()
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: report)
    view = bn.BinaryView(b"\x00" * 64, start=0x1000, filename="/x/cldflt.sys")
    task = plugin.scan_view(view)
    assert task.completed and task.report is report and task.commented == 1
    assert view.get_comment_at(0x1200).startswith("[minifilter-fac]")
    _v, title, markdown, _plain = bn.REPORTS[-1]
    assert title == "Mini-Filter Forced-Access-Check Omission: cldflt.sys"
    assert "## Forced-access-check omissions" in markdown
    assert view.query_metadata(plugin.adapter.METADATA_KEY)["title"] == title


def test_scan_without_annotation_or_report(monkeypatch):
    report = crafted_report()
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: report)
    set_bool("annotate", False)
    set_bool("showReport", False)
    view = bn.BinaryView(b"\x00" * 64, start=0x1000)
    task = plugin.scan_view(view)
    assert task.completed and task.commented == 0 and not bn.REPORTS
    assert not view.comments
    assert any("re-open sites" in t for _l, t, _g in bn.LOG if _l == "info")


def test_scan_with_no_sites_is_reported(monkeypatch):
    view = bn.BinaryView(b"\x00" * 64, start=0x1000, filename="/x/empty.sys")
    bn.STATE["ui"] = True
    task = plugin.scan_view(view)
    assert task.completed and task.report.empty
    assert "No mini-filter re-open call sites were found in empty.sys" in bn.MESSAGES[-1][1]


def test_show_last_report(monkeypatch):
    report = crafted_report()
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: report)
    view = bn.BinaryView(b"\x00" * 64, start=0x1000, filename="/x/cldflt.sys")
    plugin.scan_view(view)
    bn.REPORTS.clear()
    task = plugin.show_last_report(view)
    assert task.completed and bn.REPORTS and "## Forced-access-check omissions" in bn.REPORTS[-1][2]


def test_show_last_report_without_a_stored_one():
    view = bn.BinaryView(b"\x00" * 16, filename="/x/none.sys")
    bn.STATE["ui"] = True
    task = plugin.show_last_report(view)
    assert not task.completed and "No stored report for none.sys" in bn.MESSAGES[-1][1]


def test_remove_comments_command(monkeypatch):
    report = crafted_report()
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: report)
    view = bn.BinaryView(b"\x00" * 64, start=0x1000)
    plugin.scan_view(view)
    bn.STATE["ui"] = True
    bn.queue_response("show_message_box", bn.MessageBoxButtonResult.NoButton)
    assert plugin.remove_comments_command(view) is None  # declined
    task = plugin.remove_comments_command(view)
    assert task.count == 1 and "Removed the [minifilter-fac] lines" in bn.MESSAGES[-1][1]
    assert plugin.remove_comments_command(view).count == 0
    assert "No [minifilter-fac] comment lines" in bn.MESSAGES[-1][1]


def test_only_one_task_per_view():
    view = bn.BinaryView(b"\x00" * 16)
    plugin._RUNNING.add(plugin._view_key(view))
    assert plugin.scan_view(view) is None
    assert any("already running" in t for _l, t, _g in bn.LOG)
    plugin._RUNNING.clear()
    assert plugin.scan_view(view).completed and not plugin._RUNNING


def test_task_failures_are_logged(monkeypatch):
    view = bn.BinaryView(b"\x00" * 16)
    bn.STATE["ui"] = True
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: 1 / 0)
    task = plugin.scan_view(view)
    assert not task.completed and not plugin._RUNNING
    assert any("ScanTask failed" in t for _l, t, _g in bn.LOG if _l == "error")
    assert "The command failed" in bn.MESSAGES[-1][1]


def test_launch_failure_releases_the_guard(monkeypatch):
    view = bn.BinaryView(b"\x00" * 16)
    task = plugin.ScanTask(view)
    monkeypatch.setattr(task, "start", lambda: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        plugin._launch(view, task)
    assert not plugin._RUNNING


def test_wrappers_contain_failures():
    bn.STATE["ui"] = True

    def broken(bv):
        raise RuntimeError("bad")

    assert plugin._safe(broken)(None) is None and bn.MESSAGES[-1][1] == "bad"
    assert plugin._safe_check(lambda bv: 1 / 0)(None) is False
    assert plugin._safe_check(lambda bv: 1)(None) is True


def test_view_name_and_title_fallbacks():
    assert plugin._view_name(bn.BinaryView(b"", filename="C:\\a\\b.sys")) == "b.sys"
    assert plugin._view_name(bn.BinaryView(b"", filename="")) == "view"

    class NoFile:
        pass

    assert plugin._view_name(NoFile()) == "view" and plugin._view_key(NoFile())[0] == "object"


def test_register_is_idempotent():
    plugin._REGISTERED = False
    try:
        plugin.register()
        count = len(bn.PluginCommand.registered)
        plugin.register()
        assert len(bn.PluginCommand.registered) == count == len(plugin.COMMANDS)
    finally:
        plugin._REGISTERED = False


def test_commands_are_registered_even_when_settings_fail(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_group", lambda self, group, title: 1 / 0)
    plugin._REGISTERED = False
    try:
        plugin.register()
        assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)
        assert any("settings could not be registered" in t for _l, t, _g in bn.LOG if _l == "warn")
    finally:
        plugin._REGISTERED = False


def test_cancelled_scan_keeps_the_previous_stored_report(monkeypatch):
    # Regression (B-B3): a cancelled scan must not overwrite the last complete report,
    # comment the view or open a partial report that looks complete.
    report = crafted_report()
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: report)
    view = bn.BinaryView(b"\x00" * 64, start=0x1000, filename="/x/cldflt.sys")
    previous = {"format": plugin.adapter.METADATA_FORMAT, "version": plugin.adapter.METADATA_VERSION,
                "title": "previous", "markdown": "old", "plaintext": "old"}
    view.store_metadata(plugin.adapter.METADATA_KEY, previous)
    task = plugin.ScanTask(view)
    task.cancel()
    plugin._launch(view, task)
    assert not task.completed and task.commented == 0 and not view.comments and not bn.REPORTS
    assert view.query_metadata(plugin.adapter.METADATA_KEY)["title"] == "previous"
    assert any("scan was cancelled" in t for level, t, _g in bn.LOG if level == "warn")
    assert not plugin._RUNNING


def test_scan_cancelled_while_commenting_stores_the_warning(monkeypatch):
    # A cancel during the comment pass is logged at warn level and the stored report says how many
    # omission sites were not commented, instead of breaking off silently.
    report = crafted_report()
    monkeypatch.setattr(plugin.adapter, "build_report", lambda bv, **kwargs: report)
    view = bn.BinaryView(b"\x00" * 64, start=0x1000, filename="/x/cldflt.sys")
    task = plugin.ScanTask(view)
    polls = []
    monkeypatch.setattr(task, "_cancelled", lambda: polls.append(1) or len(polls) > 1)
    plugin._launch(view, task)
    assert task.commented == 0 and not view.comments
    stored = view.query_metadata(plugin.adapter.METADATA_KEY)
    assert "1 of 1 omission sites were not visited" in stored["markdown"]
    assert "1 of 1 omission sites were not visited" in stored["plaintext"]
    assert any("Commenting was cancelled" in t for level, t, _g in bn.LOG if level == "warn")
