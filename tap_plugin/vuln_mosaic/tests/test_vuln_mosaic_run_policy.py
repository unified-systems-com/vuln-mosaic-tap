"""A run's policy is the run configuration's; the settings file keeps the locations (req-vuln-mosaic-run-policy)."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from tap_plugin.vuln_mosaic import files, lookup
from tap_plugin.vuln_mosaic.refresh import run_refresh
from tap_plugin.vuln_mosaic.staleness import utcnow
from tap_plugin.vuln_mosaic.settings import (
    NO_POLICY,
    NoRunPolicy,
    SettingsError,
    former_file_policy,
    load_file,
    load_settings,
    parse_file,
    policy_text,
    read_policy,
    run_settings,
)

from tap_cares.tests.fakes import fake_config

from .conftest import GRID_ON, PUBLISHED_SSVC, TEST_RUN_CONFIGURATION, sources_config, write_run_policy
from .test_vuln_mosaic_refresh import collector_run
from .test_vuln_mosaic_wanted_lookup import seed

BASE = {"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1, **GRID_ON}
FEED = {
    "name": "example",
    "provider_metadata_url": "https://csaf.example.org/.well-known/csaf/provider-metadata.json",
    "vex_directory_url": "https://csaf.example.org/vex/",
    "product_mapper": "amazon_linux",
}


@pytest.fixture
def home(data_home):
    """The collector and the command take no directory: they ask core for the plugin's data directory."""
    return data_home


def _declaration():  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector

    from tap_cares.run_configuration import check_declaration

    return check_declaration(VulnMosaicRefreshCollector)


@pytest.mark.spec("req-vuln-mosaic-run-policy-1")
def test_the_run_configuration_states_every_source_and_nothing_defaults_one() -> None:
    from tap_cares.run_configuration import validation_errors

    declaration = _declaration()
    assert declaration.schema_version == 6 and validation_errors(declaration, BASE) == []
    assert validation_errors(declaration, {k: v for k, v in BASE.items() if k != "sources"}), "sources is required"
    whole = sources_config()
    for name, entry in whole.items():
        assert validation_errors(declaration, {**BASE, "sources": {k: v for k, v in whole.items() if k != name}}), name
        for key in entry:
            less = {**whole, name: {k: v for k, v in entry.items() if k != key}}
            assert validation_errors(declaration, {**BASE, "sources": less}), f"{name}.{key} is required"
    for bad in (
        {"kev": {"enabled": "yes"}},
        {"kev": {"max_age_days": 0}},
        {"cvelist": {"mode": "some"}},
        {"osv": {"ecosystems": ["../x"]}},
        {"ubuntu_cve_tracker": {"releases": ["Jammy"]}},
        {"csaf_vex": {"feeds": [FEED]}},
        {"alas": {"enabled": False, "max_age_days": 3}},
    ):
        raw = {**whole, **{name: {**whole.get(name, {}), **given} for name, given in bad.items()}}
        assert validation_errors(declaration, {**BASE, "sources": raw}), bad
    many = {**whole, "kev": {"enabled": True, "max_age_days": 100000}}
    assert validation_errors(declaration, {**BASE, "sources": many}) == [], "no maximum of our own"


@pytest.mark.spec("req-vuln-mosaic-run-policy-1")
def test_the_configuration_form_can_draw_the_sources() -> None:
    from tap_cares import config_form

    assert config_form.plan(_declaration().schema), "an undrawable schema raises"


@pytest.mark.spec("req-vuln-mosaic-run-policy-2")
@pytest.mark.parametrize(
    ("key", "value"),
    [("enabled", True), ("enabled", False), ("max_age_days", 7), ("mode", "full"), ("ecosystems", ["PyPI"]), ("releases", ["jammy"])],
)
def test_a_moved_key_left_in_the_file_is_refused_by_name(key, value) -> None:
    """Explicit over silent: a source an operator believes is on, or off, is never decided somewhere they cannot see."""
    source = {"mode": "cvelist", "ecosystems": "osv", "releases": "ubuntu_cve_tracker"}.get(key, "nvd")
    with pytest.raises(SettingsError) as refused:
        parse_file({"sources": {source: {key: value}}})
    said = str(refused.value)
    assert f"settings invalid at sources.{source}.{key}" in said and f"sources.{source}.{key} = {json.dumps(value)}" in said
    assert "refresh run configuration (version 6)" in said and "remove them from settings.json" in said


@pytest.mark.spec("req-vuln-mosaic-run-policy-2")
def test_what_stays_in_the_file_is_read_from_it() -> None:
    file = parse_file({"sources": {"csaf_vex": {"feeds": [FEED]}}, "mirror": {"kev": "/srv/kev"}, "immediate_fetch": True})
    assert [feed.name for feed in file.feeds] == ["example"] and file.immediate_fetch and str(file.mirror["kev"]) == "/srv/kev"


@pytest.mark.spec("req-vuln-mosaic-run-policy-2")
def test_a_run_refuses_the_leftover_file_and_names_each_value_it_holds(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    home.mkdir(parents=True, exist_ok=True)
    calls: list[int] = []
    left = {"sources": {"nvd": {"enabled": True, "max_age_days": 9}, "kev": {"enabled": False}}}
    ctx, sealed, _ = collector_run(
        mod, monkeypatch, home, settings={}, raw_file=left, raw_sources={"nvd": {"enabled": True, "max_age_days": 9}}, refresh=lambda **_: calls.append(1)
    )
    assert calls == [] and sealed.status == "failed" and sealed.report["scopes_declared"] == "undeclared"
    (error,) = [e for e in ctx.report.entries("error") if e["message_code"] == "SETTINGS_INVALID"]
    assert "sources.nvd.enabled = true (the run configuration holds true)" in error["message"]
    assert "sources.nvd.max_age_days = 9 (the run configuration holds 9)" in error["message"]
    assert "sources.kev.enabled = false (the run configuration holds true)" in error["message"], "a value that differs is plain to see"
    assert read_policy(home) is None, "a refused run writes no policy"


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
def test_a_run_writes_the_policy_it_uses_before_any_source(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
    from tap_plugin.vuln_mosaic.outcome import GridRead

    home.mkdir(parents=True, exist_ok=True)
    seen: list[object] = []

    def refresh(**kw):  # type: ignore[no-untyped-def]
        # The real refresh with the policy the collector handed it; the grid read is the first thing after the write.
        return run_refresh(home, settings=kw["settings"], policy=kw["policy"], grid_reader=lambda _: seen.append(read_policy(home)) or GridRead())

    chosen = {"nvd": {"enabled": False, "max_age_days": 9}, "kev": {"enabled": False}, "cvelist": {"enabled": False}, "epss": {"enabled": False}}
    ctx, _, _ = collector_run(mod, monkeypatch, home, settings={"immediate_fetch": True}, raw_sources=chosen, refresh=refresh)
    (held,) = seen
    assert held is not None, "written before the grid is read or any source starts"
    policy, configuration = held
    assert configuration == str(ctx.config.run_configuration_entity_id)
    assert policy["nvd"].max_age_days == 9 and not policy["kev"].enabled
    outside = load_settings(home)
    assert outside.policy_from == configuration and outside.immediate_fetch is True
    assert outside.sources["nvd"].max_age_days == 9 and not outside.sources["cvelist"].enabled
    written = json.loads((home / "run-policy.json").read_text())
    assert set(written) == {"version", "written_at", "run_configuration", "sources"} and written["sources"] == sources_config(chosen)
    assert sorted(p.name for p in home.iterdir() if "policy" in p.name) == ["run-policy.json"], "no half-written file is left"


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
def test_a_run_locked_out_leaves_the_last_run_s_policy(home) -> None:
    """vuln-mosaic-tap#142 review: only a run that holds the writer lock says what the last run did."""
    from tap_plugin.vuln_mosaic.locking import LockBusy, writer_lock

    from .conftest import run_settings as as_a_run

    write_run_policy(home, {"ghsa": {"enabled": True}})
    before = (home / "run-policy.json").read_text()
    other = policy_text(sources_config({"ghsa": {"enabled": False}}), "11111111-1111-4111-8111-111111111111", "2026-01-02T00:00:00+00:00")
    with writer_lock(home), pytest.raises(LockBusy):
        run_refresh(home, settings=as_a_run({}), policy=other)
    assert (home / "run-policy.json").read_text() == before and load_settings(home).policy_from == TEST_RUN_CONFIGURATION


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
def test_a_run_refused_at_its_start_leaves_the_last_run_s_policy(home, monkeypatch) -> None:
    """A run refused by a later start check (a ranked CSAF publisher with no feed) fetched nothing, so it is not
    "the last run" for a lookup or the command."""
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    from tap_cares.run_context import CollectionContext

    from .test_vuln_mosaic_csaf_cvss import CSAF

    write_run_policy(home, {"ghsa": {"enabled": True}})
    before = (home / "run-policy.json").read_text()
    monkeypatch.setattr(mod, "run_refresh", lambda **kw: pytest.fail("ran"))
    config = replace(fake_config(), settings={**BASE, "cvss_overwrite_sources": [CSAF], "cvss_source_precedence": ["CNA", CSAF]})
    ctx = CollectionContext(config, collector_class=mod.VulnMosaicRefreshCollector, registry_key="vuln_mosaic:refresh", run=None)
    with pytest.raises(mod.CvssSourceRefusedError):
        mod.VulnMosaicRefreshCollector(config).run(ctx)
    assert (home / "run-policy.json").read_text() == before


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
def test_a_policy_that_cannot_be_written_stops_the_run_before_any_source(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic import refresh as refresh_mod
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    home.mkdir(parents=True, exist_ok=True)
    read: list[int] = []

    def unwritable(_home, _text):  # type: ignore[no-untyped-def]
        raise files.RunPolicyUnwritten("read-only file system")

    monkeypatch.setattr(refresh_mod, "publish_run_policy", unwritable)

    def refresh(**kw):  # type: ignore[no-untyped-def]
        return run_refresh(home, settings=kw["settings"], policy=kw["policy"], grid_reader=lambda _: read.append(1))

    ctx, sealed, _ = collector_run(mod, monkeypatch, home, settings={}, refresh=refresh)
    assert read == [] and sealed.status == "failed"
    (error,) = [e for e in ctx.report.entries("error") if e["message_code"] == "RUN_POLICY_UNWRITTEN"]
    assert "read-only file system" in error["message"]


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
def test_over_a_shared_directory_the_last_run_s_policy_is_the_one_read(home) -> None:
    write_run_policy(home, {"ghsa": {"enabled": True}})
    assert load_settings(home).sources["ghsa"].enabled and load_settings(home).policy_from == TEST_RUN_CONFIGURATION
    other = "11111111-1111-4111-8111-111111111111"
    files.publish_run_policy(home, policy_text(sources_config({"ghsa": {"enabled": False}}), other, "2026-01-02T00:00:00+00:00"))
    assert not load_settings(home).sources["ghsa"].enabled and load_settings(home).policy_from == other


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
@pytest.mark.parametrize("text", ["{not json", "[]", '{"version": 2, "run_configuration": "x", "sources": {}}', '{"version": 1, "run_configuration": "x", "sources": {"kev": {}}}'])
def test_a_policy_file_no_run_wrote_is_refused(home, text) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "run-policy.json").write_text(text)
    with pytest.raises(SettingsError, match="run-policy.json"):
        load_settings(home)


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
@pytest.mark.parametrize(
    "change",
    [lambda d: d.pop("written_at"), lambda d: d.update(written_at=7), lambda d: d.update(note="by hand"), lambda d: d.pop("sources")],
    ids=["no-time", "time-not-text", "an-extra-key", "no-sources"],
)
def test_a_policy_file_is_the_four_keys_a_run_writes_and_nothing_else(home, change) -> None:
    """vuln-mosaic-tap#142 review: the document a run writes is version, time, run configuration and sources."""
    write_run_policy(home)
    assert load_settings(home).policy_from == TEST_RUN_CONFIGURATION
    document = json.loads((home / "run-policy.json").read_text())
    change(document)
    (home / "run-policy.json").write_text(json.dumps(document))
    with pytest.raises(SettingsError, match="run-policy.json is not a policy a refresh run wrote"):
        load_settings(home)


@pytest.mark.spec("req-vuln-mosaic-run-policy-4")
def test_with_no_policy_written_no_age_is_assumed_and_the_held_record_is_still_returned(home) -> None:
    """Before this, a caller outside a run fell back to 3 days when the settings were unreadable. Now none is assumed."""
    seed(home, PUBLISHED_SSVC, checked=utcnow().isoformat())
    assert load_settings(home).policy_from is None
    result = lookup.get_cve(PUBLISHED_SSVC, home=home)
    assert result.state == lookup.FOUND and result.record is not None
    assert result.dataset.stale is True and result.dataset.stale_reason == NO_POLICY
    write_run_policy(home)
    fresh = lookup.get_cve(PUBLISHED_SSVC, home=home)
    assert fresh.dataset.stale is False and fresh.dataset.stale_reason is None
    (home / "run-policy.json").write_text("{not json")
    unreadable = lookup.get_cve(PUBLISHED_SSVC, home=home)
    assert unreadable.state == lookup.FOUND and unreadable.dataset.stale is True
    assert unreadable.dataset.stale_reason == "the settings or the run policy are unreadable"


@pytest.mark.spec("req-vuln-mosaic-run-policy-4")
def test_a_refresh_outside_a_run_refuses_when_no_run_has_written_its_policy(home) -> None:
    home.mkdir(parents=True, exist_ok=True)
    with pytest.raises(NoRunPolicy, match="no refresh run has written its policy yet.*Run the collector once first"):
        run_refresh(home, fetcher_factory=lambda hosts: pytest.fail("fetched"))
    assert not (home / "stores").exists(), "nothing was started"


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-run-policy-4")
def test_the_refresh_command_says_so_and_runs_nothing(data_home) -> None:
    from django.core.management import call_command
    from django.core.management.base import CommandError

    with pytest.raises(CommandError, match="no refresh run has written its policy yet"):
        call_command("vuln_mosaic_refresh")


@pytest.mark.spec("req-vuln-mosaic-run-policy-5")
def test_the_upgrade_copies_what_the_file_says_key_for_key(data_home) -> None:
    from tap_cares.run_configuration import migrate_settings

    said = {
        "sources": {
            "cvelist": {"mode": "full", "max_age_days": 1},
            "kev": {"enabled": False},
            "nvd": {"enabled": True, "max_age_days": 9},
            "osv": {"enabled": True, "ecosystems": ["PyPI", "Wolfi"]},
            "csaf_vex": {"enabled": True, "feeds": [FEED]},
            "ubuntu_cve_tracker": {"enabled": True, "releases": ["jammy", "esm-infra/focal"]},
        },
        "immediate_fetch": True,
    }
    (data_home / "settings.json").write_text(json.dumps(said))
    v5 = {k: v for k, v in BASE.items() if k != "sources"}
    migrated = migrate_settings(_declaration(), v5, 5)
    assert {k: v for k, v in migrated.items() if k != "sources"} == v5, "nothing else is touched"
    assert migrated["sources"] == {
        "cvelist": {"enabled": True, "max_age_days": 1, "mode": "full"},
        "kev": {"enabled": False, "max_age_days": 3},
        "epss": {"enabled": True, "max_age_days": 3},
        "nvd": {"enabled": True, "max_age_days": 9},
        "osv": {"enabled": True, "max_age_days": 3, "ecosystems": ["PyPI", "Wolfi"]},
        "ghsa": {"enabled": False, "max_age_days": 3},
        "csaf_vex": {"enabled": True, "max_age_days": 3},
        "ubuntu_cve_tracker": {"enabled": True, "max_age_days": 3, "releases": ["jammy", "esm-infra/focal"]},
        "debian_security_tracker": {"enabled": False, "max_age_days": 3, "releases": []},
    }
    assert json.loads((data_home / "settings.json").read_text()) == said, "the step changes no file"
    # The upgraded configuration then runs only once the file is cleaned: its first run names what it copied.
    with pytest.raises(SettingsError, match=r"sources\.kev\.enabled = false \(the run configuration holds false\)"):
        run_settings(data_home, migrated["sources"], TEST_RUN_CONFIGURATION)
    (data_home / "settings.json").write_text(json.dumps({"sources": {"csaf_vex": {"feeds": [FEED]}}, "immediate_fetch": True}))
    settings = run_settings(data_home, migrated["sources"], TEST_RUN_CONFIGURATION)
    assert settings.sources["csaf_vex"].enabled and settings.sources["csaf_vex"].feeds[0].name == "example"
    assert settings.sources["osv"].ecosystems == ("PyPI", "Wolfi") and settings.immediate_fetch


@pytest.mark.spec("req-vuln-mosaic-run-policy-5")
def test_where_the_file_says_nothing_the_upgrade_copies_what_that_meant(data_home) -> None:
    """The one place a value is filled in: up to version 5 a file that left a key out meant exactly these."""
    assert not (data_home / "settings.json").exists()
    assert former_file_policy() == {
        "cvelist": {"enabled": True, "max_age_days": 3, "mode": "wanted"},
        "kev": {"enabled": True, "max_age_days": 3},
        "epss": {"enabled": True, "max_age_days": 3},
        "nvd": {"enabled": False, "max_age_days": 3},
        "osv": {"enabled": False, "max_age_days": 3, "ecosystems": []},
        "ghsa": {"enabled": False, "max_age_days": 3},
        "csaf_vex": {"enabled": False, "max_age_days": 3},
        "ubuntu_cve_tracker": {"enabled": False, "max_age_days": 3, "releases": []},
        "debian_security_tracker": {"enabled": False, "max_age_days": 3, "releases": []},
    }


@pytest.mark.spec("req-vuln-mosaic-run-policy-5")
@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        "[]",
        '{"sources": {"kev": {"max_age_days": 0}}}',
        '{"sources": {"kev": {"enabled": "yes"}}}',
        # vuln-mosaic-tap#142 review: a shape that is not the file's is not "the file says nothing".
        '{"sources": []}',
        '{"sources": "all"}',
        '{"sources": {"kev": []}}',
        '{"sources": {"kev": "on"}}',
        '{"sources": {"osv": {"ecosystems": "abc"}}}',
        '{"sources": {"osv": {"ecosystems": {"PyPI": true}}}}',
        '{"sources": {"ubuntu_cve_tracker": {"releases": "noble"}}}',
        '{"sources": {"debian_security_tracker": {"releases": 12}}}',
        '{"sources": {"nvd": null}}',
        '{"sources": null}',
    ],
)
def test_a_file_the_upgrade_cannot_read_refuses_the_upgrade(data_home, text) -> None:
    from tap_cares.run_configuration import SettingsInvalidError, migrate_settings

    (data_home / "settings.json").write_text(text)
    with pytest.raises(SettingsInvalidError, match="migration step 5->6 raised"):
        migrate_settings(_declaration(), {k: v for k, v in BASE.items() if k != "sources"}, 5)


@pytest.mark.spec("req-vuln-mosaic-run-policy-6")
@pytest.mark.parametrize(
    ("sources", "file", "named"),
    [
        ({"csaf_vex": {"enabled": True}}, {}, "sources.csaf_vex.feeds: the run configuration turns csaf_vex on, and settings.json names no feed"),
        ({"ubuntu_cve_tracker": {"enabled": True}}, {}, "sources.ubuntu_cve_tracker.releases: an enabled ubuntu_cve_tracker source names its releases"),
        ({"debian_security_tracker": {"enabled": True}}, {}, "sources.debian_security_tracker.releases: an enabled debian_security_tracker source names its releases"),
    ],
)
def test_a_run_refuses_a_policy_the_file_or_itself_cannot_serve(home, monkeypatch, sources, file, named) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    home.mkdir(parents=True, exist_ok=True)
    calls: list[int] = []
    ctx, sealed, _ = collector_run(mod, monkeypatch, home, settings={}, raw_file=file, raw_sources=sources, refresh=lambda **_: calls.append(1))
    assert calls == [] and sealed.status == "failed"
    assert any(e["message_code"] == "SETTINGS_INVALID" and named in e["message"] for e in ctx.report.entries("error"))
    assert read_policy(home) is None


@pytest.mark.spec("req-vuln-mosaic-run-policy-6")
def test_csaf_on_with_its_feeds_in_the_file_runs(home) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "settings.json").write_text(json.dumps({"sources": {"csaf_vex": {"feeds": [FEED]}}}))
    settings = run_settings(home, sources_config({"csaf_vex": {"enabled": True}}), TEST_RUN_CONFIGURATION)
    assert settings.sources["csaf_vex"].enabled and len(settings.sources["csaf_vex"].feeds) == 1
    assert load_file(home).feeds == settings.sources["csaf_vex"].feeds


@pytest.mark.spec("req-vuln-mosaic-run-policy-3")
def test_the_self_test_reads_the_configuration_s_sources(home) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector

    home.mkdir(parents=True, exist_ok=True)
    config = replace(fake_config(), settings={**BASE, "sources": sources_config({"nvd": {"enabled": True}, "kev": {"enabled": False}})})
    codes = {c.code for c in VulnMosaicRefreshCollector.self_test(config).checks}
    assert {"SETTINGS_VALID", "SOURCE_NVD_HOST", "SOURCE_KEV_DISABLED", "SOURCE_CVELIST_HOST"} <= codes
