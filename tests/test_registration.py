"""Load the repository's entry point the way Binary Ninja does: as a package with an arbitrary name."""

from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import binaryninja as bn
import pytest

ROOT = Path(__file__).resolve().parent.parent
MENU = "Mini-Filter Forced-Access-Check Omission"
EXPECTED_COMMANDS = {
    f"{MENU}\\Scan for Omissions": "view",
    f"{MENU}\\Show Last Report": "view",
    f"{MENU}\\Remove [minifilter-fac] Comments": "view",
}


def load_entry_point(name=None):
    name = name or f"installed_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            del sys.modules[key]


def test_commands_registered_under_a_random_package_name(unload):
    name = load_entry_point()
    unload.append(name)
    registered = {c["name"]: c["kind"] for c in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert all(callable(c["action"]) and callable(c["is_valid"]) and c["description"]
               for c in bn.PluginCommand.registered)
    plugin = sys.modules[f"{name}.minifilter_forced_access.plugin"]
    assert sys.modules[f"{name}.minifilter_forced_access.bn_adapter"] is plugin.adapter
    assert f"{name}.minifilter_forced_access.core.report" in sys.modules
    assert bn.Settings().contains("minifilter_forced_access.annotate")


def test_second_register_call_is_a_no_op(unload):
    name = load_entry_point()
    unload.append(name)
    plugin = sys.modules[f"{name}.minifilter_forced_access.plugin"]
    before = list(bn.PluginCommand.registered)
    plugin.register()
    plugin.register()
    assert bn.PluginCommand.registered == before and len(before) == len(EXPECTED_COMMANDS)


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = load_entry_point()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.minifilter_forced_access.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    name = f"installed_{uuid.uuid4().hex}"
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.minifilter_forced_access.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        load_entry_point(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    spec = importlib.util.spec_from_file_location("__init__", ROOT / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []


def test_registered_actions_work_through_the_wrappers(unload):
    name = load_entry_point()
    unload.append(name)
    commands = {c["name"]: c for c in bn.PluginCommand.registered}
    scan = commands[f"{MENU}\\Scan for Omissions"]
    bv = bn.BinaryView(b"\x90" * 64, start=0x1000)
    assert scan["is_valid"](bv) is True and scan["is_valid"](None) is False
    task = scan["action"](bv)
    assert task.completed and bn.REPORTS
    show = commands[f"{MENU}\\Show Last Report"]
    report_task = show["action"](bv)
    assert report_task.completed  # the scan stored a report
    assert show["is_valid"](None) is False and show["is_valid"](bv) is True
