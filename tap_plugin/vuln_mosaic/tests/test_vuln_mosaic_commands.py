"""The two management commands (req-vuln-mosaic-commands)."""

from __future__ import annotations

import json

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from tap_plugin.vuln_mosaic import lookup
from tap_plugin.vuln_mosaic.wanted import scan_wanted_files


@pytest.fixture
def home(data_home):
    """The commands take no directory: they ask core for the plugin's data directory (req-vuln-mosaic-data-home)."""
    return data_home


def test_want_writes_a_valid_consumer_file(home, monkeypatch, tmp_path, capsys) -> None:
    listing = tmp_path / "ids.txt"
    listing.write_text("CVE-2021-44228\nCVE-2022-0001\n\nnot-an-id\nCVE-2021-44228\n")
    call_command("vuln_mosaic_want", "rampart_20x_playground", "CVE-2023-4863", "--from-file", str(listing))
    written = json.loads((home / "wanted" / "rampart_20x_playground.json").read_text())
    assert written["ids"] == ["CVE-2023-4863", "CVE-2021-44228", "CVE-2022-0001"]
    scan = scan_wanted_files(home)
    assert scan.ids == set(written["ids"]) and scan.problems == []
    assert "not-an-id" in capsys.readouterr().err
    call_command("vuln_mosaic_want", "rampart_20x_playground", "CVE-2020-1472")  # replaces that consumer's list
    assert json.loads((home / "wanted" / "rampart_20x_playground.json").read_text())["ids"] == ["CVE-2020-1472"]


@pytest.mark.parametrize("consumer", ["../x", "A B", "", "9lives"])
def test_want_refuses_bad_consumer_names(home, monkeypatch, consumer) -> None:
    with pytest.raises(CommandError):
        call_command("vuln_mosaic_want", consumer, "CVE-2021-44228")
    assert not (home / "wanted").exists()


def test_want_refuses_when_no_id_is_valid(home, monkeypatch) -> None:
    with pytest.raises(CommandError):
        call_command("vuln_mosaic_want", "demo", "nope")


def test_refresh_command_prints_outcomes_and_fails_when_not_clean(home, monkeypatch, capsys) -> None:
    from tap_plugin.vuln_mosaic.management.commands import vuln_mosaic_refresh as mod
    from tap_plugin.vuln_mosaic.outcome import RunReport, SourceOutcome

    clean = RunReport(outcomes=[SourceOutcome("kev", stale=False, source_version="1")])
    monkeypatch.setattr(mod, "run_refresh", lambda **_: clean)
    call_command("vuln_mosaic_refresh")
    assert "kev: ok" in capsys.readouterr().out
    bad = RunReport(outcomes=[SourceOutcome("kev", ok=False, error="boom")])
    monkeypatch.setattr(mod, "run_refresh", lambda **_: bad)
    with pytest.raises(CommandError, match="failed: kev"):
        call_command("vuln_mosaic_refresh")


@pytest.mark.spec("req-vuln-mosaic-commands-3")
def test_refresh_command_names_each_source_the_missing_grid_read_cost(home, monkeypatch, capsys) -> None:
    from tap_plugin.vuln_mosaic.management.commands import vuln_mosaic_refresh as mod
    from tap_plugin.vuln_mosaic.outcome import NO_GRID_READER, RunReport, SourceOutcome

    names = ("kev", "csaf_vex", "ubuntu_cve_tracker", "nvd", "debian_security_tracker")
    report = RunReport(outcomes=[SourceOutcome(n, stale=False, source_version="1") for n in names], grid_unread=NO_GRID_READER)
    report.outcomes.append(SourceOutcome("ghsa", skipped=True))
    monkeypatch.setattr(mod, "run_refresh", lambda **_: report)
    with pytest.raises(CommandError, match="no grid read: csaf_vex, ubuntu_cve_tracker not served"):
        call_command("vuln_mosaic_refresh")
    out = capsys.readouterr().out
    assert "all enabled sources refreshed" not in out
    assert "csaf_vex: nothing fetched: this command reads no grid" in out and "ubuntu_cve_tracker: nothing fetched" in out
    assert "nvd: served the wanted list only" in out
    assert "kev: nothing" not in out and "debian_security_tracker: nothing" not in out and "ghsa: served" not in out


@pytest.mark.spec("req-vuln-mosaic-commands-3")
def test_refresh_command_is_unchanged_when_no_enabled_source_needs_the_grid(home, monkeypatch, capsys) -> None:
    from tap_plugin.vuln_mosaic.management.commands import vuln_mosaic_refresh as mod
    from tap_plugin.vuln_mosaic.outcome import NO_GRID_READER, RunReport, SourceOutcome

    report = RunReport(outcomes=[SourceOutcome(n, stale=False, source_version="1") for n in ("kev", "epss", "osv")], grid_unread=NO_GRID_READER)
    monkeypatch.setattr(mod, "run_refresh", lambda **_: report)
    call_command("vuln_mosaic_refresh")
    assert capsys.readouterr().out.strip().endswith("all enabled sources refreshed and fresh")


@pytest.mark.spec("req-vuln-mosaic-commands-3")
def test_the_summary_names_a_statements_write_that_did_not_land() -> None:
    from tap_plugin.vuln_mosaic.outcome import RunReport, SourceOutcome

    report = RunReport(outcomes=[SourceOutcome("kev", stale=False, source_version="1")])
    assert report.clean
    report.statements = "partial: 2 claim(s) were refused and 9 landed"
    assert not report.clean and report.summary() == "statements write partial: 2 claim(s) were refused and 9 landed"
    report.statements = "failed: schema"
    assert report.summary() == "statements write failed: schema"


@pytest.mark.spec("req-vuln-mosaic-commands-3")
def test_a_run_says_why_it_read_no_grid(home, clock) -> None:
    from tap_plugin.vuln_mosaic import outcome
    from tap_plugin.vuln_mosaic.outcome import RunReport
    from tap_plugin.vuln_mosaic.progress import Progress
    from tap_plugin.vuln_mosaic.refresh import _read_grid

    from tap_plugin.vuln_mosaic.settings import parse_settings

    def boom(settings):  # type: ignore[no-untyped-def]
        raise RuntimeError("away")

    for reader, on, why in ((None, True, outcome.NO_GRID_READER), (boom, True, outcome.GRID_READ_FAILED), (boom, False, outcome.GRID_READ_OFF)):
        report = RunReport()
        assert _read_grid(parse_settings({"grid": {"enabled": on}}), reader, report, Progress()) == () and report.grid_unread == why


def test_the_cli_path_feeds_the_read_function(home, monkeypatch) -> None:
    call_command("vuln_mosaic_want", "demo", "CVE-2022-0001")
    assert lookup.get_cve("CVE-2022-0777", home=home).state == lookup.NOT_FETCHED


def test_the_commands_refuse_a_directory_core_has_not_provisioned(home) -> None:  # data-home-4
    home.rmdir()
    with pytest.raises(CommandError, match="has not been provisioned"):
        call_command("vuln_mosaic_want", "demo", "CVE-2022-0001")
    with pytest.raises(CommandError, match="has not been provisioned"):
        call_command("vuln_mosaic_refresh")
    assert not home.exists()  # neither command creates what core provisions
