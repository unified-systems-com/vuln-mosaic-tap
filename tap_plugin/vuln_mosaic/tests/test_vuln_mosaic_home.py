"""Where the stores live (req-vuln-mosaic-data-home): core's plugin data directory, asked for and never derived."""

from __future__ import annotations

from pathlib import Path

import pytest

from tap_plugin.vuln_mosaic import lookup
from tap_plugin.vuln_mosaic.home import SLUG, resolve_home
from tap_plugin.vuln_mosaic.settings import load_settings

from tap_plugins import PluginDataDirectoryError

from .conftest import write_run_policy
from tap_plugins.manifest import load_manifest

PACKAGE = Path(__file__).resolve().parents[1]


def test_it_is_the_directory_core_provisioned_under_its_root(data_home, settings) -> None:  # data-home-2
    assert resolve_home() == data_home == (Path(settings.TAP_PLUGIN_DATA_ROOT) / SLUG).resolve()
    first, second = resolve_home(), resolve_home()
    assert first == second  # one canonical spelling, which SQLite needs


def test_an_explicit_home_is_used_as_given_and_core_is_not_asked(tmp_path, settings) -> None:  # data-home-2
    settings.TAP_PLUGIN_DATA_ROOT = str(tmp_path / "no-such-volume")  # the accessor would refuse this root
    assert resolve_home(tmp_path / "given") == tmp_path / "given"
    assert resolve_home(str(tmp_path / "given")) == tmp_path / "given"


def test_the_retired_environment_variable_is_ignored(data_home, monkeypatch, tmp_path) -> None:  # data-home-2
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "settings.json").write_text('{"sources": {"nope": {}}}')  # would fail the load if it were read
    monkeypatch.setenv("VULN_MOSAIC_HOME", str(elsewhere))
    assert resolve_home() == data_home
    assert load_settings().policy_from is None, "loaded from the directory, where nothing is written yet"


def test_the_read_functions_and_the_settings_use_the_directory(data_home) -> None:  # data-home-2
    (data_home / "settings.json").write_text('{"immediate_fetch": false}')
    write_run_policy(data_home, {"kev": {"enabled": False}})
    assert load_settings().sources["kev"].enabled is False and load_settings().sources["cvelist"].enabled is True
    assert lookup.get_cve("CVE-2022-0777").state == lookup.NOT_FETCHED
    assert (data_home / "spool" / "CVE-2022-0777").exists()  # the miss was queued in the directory


def test_a_directory_core_has_not_provisioned_is_refused_and_not_created(data_home) -> None:  # data-home-4
    data_home.rmdir()
    with pytest.raises(PluginDataDirectoryError, match="has not been provisioned"):
        resolve_home()
    with pytest.raises(PluginDataDirectoryError):
        lookup.get_cve("CVE-2022-0777")
    assert not data_home.exists()


def test_state_is_refused_where_no_volume_is_enabled(data_home, settings) -> None:  # data-home-1
    settings.TAP_PLUGIN_DATA_ROOT = ""
    with pytest.raises(PluginDataDirectoryError, match="TAP_PLUGIN_DATA_ROOT is unset"):
        resolve_home()


def test_the_manifest_declares_a_state_directory_and_no_programs() -> None:  # data-home-1
    declared = load_manifest(PACKAGE).data_directory
    assert declared is not None
    assert declared.durability == "state" and declared.executes is False
    assert declared.max_bytes == 12 * 1024**3 and declared.purpose


def test_no_module_reads_an_environment_variable_or_builds_a_default_for_the_directory() -> None:  # data-home-2
    source = (PACKAGE / "home.py").read_text()
    assert "os.environ" not in source and "getenv" not in source
    assert "Path.home" not in source and "TAP_PLUGIN_DATA_ROOT" not in source
    for module in PACKAGE.rglob("*.py"):
        if "tests" not in module.parts:
            assert "VULN_MOSAIC_HOME" not in module.read_text(), module
