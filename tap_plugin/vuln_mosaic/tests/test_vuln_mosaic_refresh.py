"""The refresh orchestration and the collector (req-vuln-mosaic-refresh, -nongoals, -fips, -corpus)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest

from tap_plugin.vuln_mosaic import refresh as refresh_mod
from tap_cares.tests.fakes import fake_config
from tap_plugin.vuln_mosaic.locking import LockBusy, writer_lock

from .conftest import GRID_ON, PUBLISHED_SSVC, FakeOpener, corpus, fetcher_for, file_part, grid_config, run_settings, sources_config
from .test_vuln_mosaic_cvelist import seed as seed_upstream, want
from .test_vuln_mosaic_files_sources import EPSS_URL, KEV_URL, epss_body, kev_body

PACKAGE = Path(refresh_mod.__file__).parent


@pytest.fixture
def home(data_home):
    """The collector takes no directory: it asks core for the plugin's data directory (req-vuln-mosaic-data-home)."""
    return data_home


def run(home, upstream, clock, opener, settings=None, ghsa_upstream=None):
    from tap_plugin.vuln_mosaic.gitops import Git

    return refresh_mod.run_refresh(
        home,
        settings=run_settings(settings or {}),
        now=clock,
        fetcher_factory=fetcher_for(opener),
        git_factory=lambda repo, h, remote=None: Git(
            repo, h, remote=(ghsa_upstream if remote else upstream).url, allow_protocol="file"
        ),
    )


def test_all_sources_refresh_clean(home, upstream, clock) -> None:
    seed_upstream(upstream)
    want(home, PUBLISHED_SSVC)
    report = run(home, upstream, clock, FakeOpener({KEV_URL: (kev_body(), {}), EPSS_URL: (epss_body(), {})}))
    assert [o.source for o in report.outcomes] == ["cvelist", "kev", "epss"]
    assert report.clean, report.summary()


def test_one_source_failing_never_skips_the_rest(home, upstream, clock) -> None:  # refresh-3
    seed_upstream(upstream)
    want(home, PUBLISHED_SSVC)
    report = run(home, upstream, clock, FakeOpener({KEV_URL: 503, EPSS_URL: (epss_body(), {})}))
    by = {o.source: o for o in report.outcomes}
    assert not by["kev"].ok and by["cvelist"].ok and by["epss"].ok
    assert report.failed_sources == ["kev"] and not report.clean
    assert "failed: kev" in report.summary()


def test_stale_source_makes_the_run_not_clean(home, upstream, clock) -> None:
    seed_upstream(upstream)
    want(home, PUBLISHED_SSVC)
    settings = {"sources": {"kev": {"max_age_days": 1}}}
    mirror = home.parent / "m"
    mirror.mkdir()
    body = kev_body()
    import hashlib

    (mirror / "k.json").write_bytes(body)
    (mirror / "manifest.json").write_text(json.dumps({"archive": "k.json", "sha256": hashlib.sha256(body).hexdigest(), "built": "2026-10-10T00:00:00Z", "source": "kev"}))
    settings["mirror"] = {"kev": str(mirror)}
    report = run(home, upstream, clock, FakeOpener({EPSS_URL: (epss_body(), {})}), settings)
    assert report.stale_sources == ["kev"] and not report.clean and "stale: kev" in report.summary()


def test_second_refresh_refuses_while_one_runs(home, upstream, clock) -> None:  # store-3 via the run
    with writer_lock(home):
        with pytest.raises(LockBusy):
            run(home, upstream, clock, FakeOpener({}))


def test_disabled_sources_are_not_touched(home, upstream, clock) -> None:
    settings = {"sources": {"cvelist": {"enabled": False}, "kev": {"enabled": False}, "epss": {"enabled": False}}}
    report = run(home, upstream, clock, FakeOpener({}), settings)
    assert report.outcomes == [] and report.clean


def test_collector_registered_with_literal_scope() -> None:  # refresh-4
    source = (PACKAGE / "apps.py").read_text()
    assert 'scope="vuln_mosaic"' in source and 'key="refresh"' in source


def replay(report, kw):
    """What the real ``run_refresh`` and grid write say through ``progress`` for a prepared ``report``: each phase ends
    as the real ones do, so a stubbed refresh still finishes its scopes (req-vuln-mosaic-refresh-progress)."""
    from tap_plugin.vuln_mosaic import progress as p

    progress, settings = kw["progress"], kw["settings"]
    if settings.grid.enabled:
        progress.begin(p.GRID_READ, "grid read (replayed)")
        progress.set("grid_ids", report.grid_ids)
        progress.end(p.GRID_READ)
    for outcome in report.outcomes:
        phase = p.source_phase(outcome.source)
        progress.begin(phase, f"{outcome.source} (replayed)")
        refresh_mod._source_done(progress, phase, outcome)
    enrich = report.enrich
    if enrich is not None and enrich.raised:  # the real write raises after its first phase began

        def raising(_settings, _home):
            progress.begin(p.GRID_ENRICH, "grid write (replayed)")
            raise RuntimeError("no")

        refresh_mod._enrich_grid(settings, raising, Path("."), report, progress)
    if enrich is not None and not enrich.raised:
        progress.end(p.GRID_ENRICH, p.FAILED if enrich.broken else p.COMPLETE, reason="grid_write_failed" if enrich.broken else "")
        if enrich.alas_retirement_not_planned:
            progress.end(p.RETIRE_ALAS, p.FAILED, reason="alas_retirement_not_planned")
        else:
            progress.end(p.RETIRE_ALAS)
        if settings.sources["csaf_vex"].enabled:
            if enrich.csaf_vex_not_planned:
                progress.end(p.CSAF_PLAN, p.FAILED, reason="csaf_vex_not_planned")
            else:
                progress.end(p.CSAF_PLAN)
    return report


def collector_run(mod, monkeypatch, home, report=None, *, settings=None, overwrite=("CNA",), precedence=("CNA",), refresh=None, limit=None, raw_sources=None, raw_file=None):
    """Run the collector the way core does, on a context core owns, and seal the report it built.

    ``run_refresh`` is replaced by one replaying ``report`` (or by ``refresh``); the settings file is
    written under ``home``, the plugin's data directory, which the collector gets from core's accessor.
    """
    from dataclasses import replace

    from tap_cares.run_context import CollectionContext
    from tap_cares.run_report import seal

    grid = None
    sources = sources_config((settings or {}).get("sources") if raw_sources is None else raw_sources)
    if settings is not None:
        # A test's ``grid`` and ``sources`` are the run configuration's (conftest.run_settings); the feeds, the
        # mirrors and ``immediate_fetch`` are the settings file's.
        grid = settings.get("grid")
        (home / "settings.json").write_text(json.dumps(file_part(settings) if raw_file is None else raw_file))
    seen: dict = {}
    monkeypatch.setattr(mod, "run_refresh", refresh or (lambda **kw: seen.update(kw) or replay(report, kw)))
    config = replace(fake_config(), settings={"cvss_overwrite_sources": list(overwrite), "cvss_source_precedence": list(precedence), "csaf_vex_max_concurrent_requests": 1, "sources": sources, **grid_config(grid), **({} if limit is None else {"max_nodes_per_run": limit})})
    # No run behind this context: the collector is driven directly, with no CollectionJob (tap#1737).
    ctx = CollectionContext(config, collector_class=mod.VulnMosaicRefreshCollector, registry_key="vuln_mosaic:refresh", run=None)
    raised = False
    try:
        mod.VulnMosaicRefreshCollector(config).run(ctx)
    except mod.VulnMosaicRefreshError:
        raised = True
    return ctx, seal(ctx.report, raised=raised), seen


def test_collector_lands_no_batch_and_a_failed_source_is_a_failed_scope(home, upstream, clock, monkeypatch) -> None:  # refresh-2, refresh-3 (unit half)
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    seed_upstream(upstream)
    want(home, PUBLISHED_SSVC)
    report = run(home, upstream, clock, FakeOpener({KEV_URL: 503, EPSS_URL: (epss_body(), {})}))
    ctx, sealed, seen = collector_run(mod, monkeypatch, home, report)
    assert ctx.produced_batches == [] and ctx.surfaces_declared is True and ctx.surfaces == []
    by = {(s["kind"], s["key"]): s for s in sealed.report["scopes"]}
    assert by[("source", "kev")]["status"] == "failed" and by[("source", "kev")]["reason"] == "source_failed"
    assert by[("source", "cvelist")]["status"] == "complete" and by[("source", "epss")]["status"] == "complete"
    # This refresh had no grid writer, so the grid phases never began: the collector reports them not attempted.
    assert by[("grid", "enrich")]["status"] == "not_attempted" and by[("grid", "enrich")]["reason"] == "grid_write_failed"
    assert sealed.report["scopes_declared"] == "declared"
    assert (sealed.status, sealed.conclusion, sealed.conclusion_reason) == ("complete", "partial", "scope_partial")
    assert "kev" in sealed.report["summary"] and ctx.report.summary == report.summary()
    assert any(e["message_code"] == "SOURCE_FAILED" for e in ctx.report.entries("error"))
    assert any(e["message_code"] == "SOURCE_REFRESHED" for e in ctx.report.entries("info"))
    # The configuration reaches the write (enrich-10), and so does the run's progress.
    keywords = dict(seen["grid_writer"].keywords)
    submit = keywords.pop("submit")
    assert keywords == {"overwrite_sources": ("CNA",), "precedence": ("CNA",), "max_nodes_per_run": None, "progress": seen["progress"]}
    # The patches land through the run's own context, a refused document returned and not raised (enrich-24).
    assert submit.func == ctx.submit_grift and submit.keywords == {"on_rejection": "return"}
    assert seen["settings"].sources["kev"].enabled  # the settings the scopes were declared from are the ones run


def test_a_clean_run_concludes_complete_with_a_scope_per_enabled_source(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
    from tap_plugin.vuln_mosaic.outcome import EnrichResult, RunReport, SourceOutcome

    report = RunReport(
        outcomes=[SourceOutcome("cvelist", stale=False), SourceOutcome("kev", stale=False), SourceOutcome("epss", stale=False)],
        enrich=EnrichResult(patched=2, fields=5),
        grid_ids=4,
    )
    _, sealed, _ = collector_run(mod, monkeypatch, home, report)
    assert [(s["kind"], s["key"], s["status"]) for s in sealed.report["scopes"]] == [
        ("grid", "read_ids", "complete"), ("source", "cvelist", "complete"), ("source", "kev", "complete"), ("source", "epss", "complete"),
        ("grid", "enrich", "complete"), ("grid", "retire_alas", "complete"), ("grid", "statements", "complete"),
    ]
    assert (sealed.status, sealed.conclusion) == ("complete", "complete")
    counts = sealed.report["counts"]["component"]
    assert counts["nodes_patched"] == 2 and counts["grid_ids"] == 4 and counts["fields_written"] == 5


def test_a_stale_source_is_a_partial_scope(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
    from tap_plugin.vuln_mosaic.outcome import RunReport, SourceOutcome

    settings = {"grid": {"enabled": False}, "sources": {"cvelist": {"enabled": False}, "epss": {"enabled": False}}}
    report = RunReport(outcomes=[SourceOutcome("kev", stale=True)])
    _, sealed, _ = collector_run(mod, monkeypatch, home, report, settings=settings)
    assert sealed.report["scopes"] == [{"kind": "source", "key": "kev", "status": "partial", "reason": "source_stale"}]
    assert (sealed.conclusion, sealed.conclusion_reason) == ("partial", "scope_partial")
    assert "stale: kev" in sealed.report["summary"]


def test_nothing_enabled_declares_no_scopes(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
    from tap_plugin.vuln_mosaic.outcome import RunReport

    settings = {"grid": {"enabled": False}, "sources": {n: {"enabled": False} for n in ("cvelist", "kev", "epss")}}
    _, sealed, _ = collector_run(mod, monkeypatch, home, RunReport(), settings=settings)
    assert sealed.report["scopes_declared"] == "none" and sealed.report["scopes"] == []
    assert (sealed.status, sealed.conclusion) == ("complete", "complete")


def test_a_busy_lock_attempts_no_scope_and_concludes_failed(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    def busy(**_):
        raise LockBusy("held")

    ctx, sealed, _ = collector_run(mod, monkeypatch, home, refresh=busy)
    assert {s["status"] for s in sealed.report["scopes"]} == {"not_attempted"}
    assert {s["reason"] for s in sealed.report["scopes"]} == {"refresh_already_running"}
    assert (sealed.conclusion, sealed.conclusion_reason) == ("failed", "refresh_already_running")
    assert any(e["message_code"] == "REFRESH_ALREADY_RUNNING" for e in ctx.report.entries("error"))


def test_invalid_settings_fail_the_run_before_any_scope(home, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    calls: list[int] = []
    ctx, sealed, _ = collector_run(mod, monkeypatch, home, settings={"sources": {"nope": {}}}, refresh=lambda **_: calls.append(1))
    assert calls == [], "no source is fetched on invalid settings"
    assert (sealed.status, sealed.conclusion, sealed.conclusion_reason) == ("failed", "failed", "error")
    assert sealed.report["scopes_declared"] == "undeclared"
    assert any(e["message_code"] == "SETTINGS_INVALID" for e in ctx.report.entries("error"))


def test_self_test_names_what_is_wrong(home, monkeypatch) -> None:  # refresh-5
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    (home / "settings.json").write_text('{"sources": {"nope": {}}}')
    monkeypatch.setattr(mod.shutil, "which", lambda name: None)
    result = mod.VulnMosaicRefreshCollector.self_test(fake_config())
    codes = {c.code for c in result.checks if c.is_failure}
    assert {"SETTINGS_INVALID", "GIT_MISSING"} <= codes
    home.chmod(0o500)
    try:
        locked = mod.VulnMosaicRefreshCollector.self_test(fake_config())
    finally:
        home.chmod(0o700)
    assert "HOME_UNWRITABLE" in {c.code for c in locked.checks if c.is_failure} or home.owner() == "root"


def test_self_test_names_a_directory_core_has_not_provisioned(home) -> None:  # data-home-4
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    home.rmdir()
    failed = {c.code for c in mod.VulnMosaicRefreshCollector.self_test(fake_config()).checks if c.is_failure}
    assert "HOME_UNAVAILABLE" in failed and "SETTINGS_INVALID" not in failed
    assert not home.exists()  # the self-test does not create what core provisions


def test_an_unprovisioned_directory_fails_the_run_before_any_scope(home, monkeypatch) -> None:  # data-home-4
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    home.rmdir()
    calls: list[int] = []
    ctx, sealed, _ = collector_run(mod, monkeypatch, home, refresh=lambda **_: calls.append(1))
    assert calls == [], "no source is fetched without the directory"
    assert (sealed.status, sealed.conclusion, sealed.conclusion_reason) == ("failed", "failed", "error")
    assert sealed.report["scopes_declared"] == "undeclared"
    assert any(e["message_code"] == "HOME_UNAVAILABLE" for e in ctx.report.entries("error"))
    assert not home.exists()


def test_a_refresh_leaves_no_executable_file_in_the_directory(home, upstream, clock) -> None:  # data-home-3
    # The manifest declares no `executes`, so the plugin marks nothing executable; git's default template would
    # (its sample hooks), which is why the repositories are created from an empty one.
    seed_upstream(upstream)
    want(home, PUBLISHED_SSVC)
    report = run(home, upstream, clock, FakeOpener({KEV_URL: (kev_body(), {}), EPSS_URL: (epss_body(), {})}))
    assert report.clean, report.summary()
    assert (home / "git" / "cvelistV5.git" / "HEAD").is_file()
    executable = [p for p in home.rglob("*") if p.is_file() and not p.is_symlink() and p.stat().st_mode & 0o111]
    assert executable == []


def test_manifest_declares_no_pages_panels_models_or_edges() -> None:  # nongoals-2
    manifest = tomllib.loads((PACKAGE / "tap-plugin.toml").read_text())
    for table in ("models", "edges", "pages", "panels"):
        assert table not in manifest
    assert "grift" not in manifest  # configurable: its configurations and schedules are an operator's (enrich-10)


def test_fips_declaration_present() -> None:  # fips-1
    manifest = tomllib.loads((PACKAGE / "tap-plugin.toml").read_text())
    fips = manifest["fips"]
    assert fips["status"] in {"compatible", "uses-nonvalidated"}
    assert fips["status"] == "compatible" or fips.get("reason")


@pytest.mark.spec("req-vuln-mosaic-enrich-22")
def test_the_configured_limit_reaches_the_grid_write(home, upstream, clock, monkeypatch) -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    seed_upstream(upstream)
    report = run(home, upstream, clock, FakeOpener({KEV_URL: (kev_body(), {}), EPSS_URL: (epss_body(), {})}))
    _, _, seen = collector_run(mod, monkeypatch, home, report, limit=7)
    assert seen["grid_writer"].keywords["max_nodes_per_run"] == 7
    # A settings file that still carries the old block stops the run before anything is fetched, naming where it went.
    (home / "settings.json").write_text(json.dumps({"grid": {"enrich": {"max_nodes_per_run": 10000}}}))
    ctx, sealed, _ = collector_run(mod, monkeypatch, home, report)
    assert sealed.status == "failed" and "run configuration" in ctx.report.summary
    assert any(e["message_code"] == "SETTINGS_INVALID" for e in ctx.report.entries("error"))


@pytest.mark.spec("req-vuln-mosaic-enrich-23")
@pytest.mark.parametrize(
    ("grid", "named"),
    [
        ({"enabled": False, "enrich": {"enabled": True}}, "grid_enrich_enabled is true while grid_enabled is false"),
        ({"enabled": True, "vulnerability_types": []}, "grid_vulnerability_types is empty"),
    ],
)
def test_a_contradictory_grid_configuration_is_refused_before_any_work(home, monkeypatch, grid, named) -> None:
    from dataclasses import replace

    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    calls: list[int] = []
    with pytest.raises(mod.GridChoicesRefusedError, match=named):
        collector_run(mod, monkeypatch, home, settings={"grid": grid}, refresh=lambda **_: calls.append(1))
    assert calls == [], "nothing was fetched, read or written"
    config = replace(fake_config(), settings={**GRID_ON, **grid_config(grid)})
    checks = {c.code: c for c in mod.VulnMosaicRefreshCollector.self_test(config).checks}
    assert "GRID_CHOICES_DISAGREE" in checks and named in checks["GRID_CHOICES_DISAGREE"].message
    agreed = {c.code for c in mod.VulnMosaicRefreshCollector.self_test(replace(fake_config(), settings=dict(GRID_ON))).checks}
    assert "GRID_CHOICES_AGREE" in agreed and "GRID_CHOICES_DISAGREE" not in agreed


@pytest.mark.spec("req-vuln-mosaic-enrich-10")
def test_the_collector_is_configurable_and_the_list_is_required() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector as cls

    from tap_cares.run_configuration import check_declaration, validation_errors

    declaration = check_declaration(cls)
    assert declaration.configurable and declaration.schema_version == 6
    order = {"cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1, **GRID_ON}
    assert validation_errors(declaration, {"cvss_overwrite_sources": [], **order}) == []
    assert validation_errors(declaration, {"cvss_overwrite_sources": ["Qualys knowledge base", "CNA", "CISA-ADP"], **order}) == []
    for bad in ({}, {"cvss_overwrite_sources": ["CNA", "CNA"], **order}, {"cvss_overwrite_sources": [""], **order}, {"cvss_overwrite_sources": "CNA", **order}, {"cvss_overwrite_sources": [], "other": 1, **order}):
        assert validation_errors(declaration, bad), bad
    assert not (PACKAGE / "grift").exists(), "no plugin seed for a configurable collector (seed-guard-2)"


def test_corpus_covers_the_required_shapes() -> None:  # corpus-1
    from .conftest import CNA_ONLY, NO_ADP_NO_CPE, REJECTED

    states = {c: json.loads(corpus(c))["cveMetadata"]["state"] for c in (PUBLISHED_SSVC, CNA_ONLY, NO_ADP_NO_CPE, REJECTED)}
    assert states[REJECTED] == "REJECTED" and states[PUBLISHED_SSVC] == "PUBLISHED"
    adp = json.loads(corpus(NO_ADP_NO_CPE))["containers"].get("adp", [])
    assert not any(c.get("providerMetadata", {}).get("shortName") == "CISA-ADP" for c in adp)


def test_git_links_only_the_system_openssl() -> None:  # fips-2 (git half; the crypto-providers check runs in conformance)
    import re
    import shutil
    import subprocess

    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not installed")
    exec_path = subprocess.run([git, "--exec-path"], capture_output=True, text=True, check=True).stdout.strip()
    helper = Path(exec_path) / "git-remote-https"
    if not helper.is_file():
        pytest.skip("git-remote-https is not installed")
    libs: set[bytes] = set()
    for binary in [helper]:
        libs |= set(re.findall(rb"lib[A-Za-z0-9_+-]+\.so[0-9.]*", binary.read_bytes()))
    roots = [Path(r) for r in ("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/local/lib") if Path(r).is_dir()]
    curl = next((p for r in roots for p in r.rglob("libcurl.so*") if p.is_file()), None)
    if curl is None:
        # git-remote-https is present and needs libcurl, so not finding it means this check cannot
        # speak for the image; fail rather than pass on the strength of nothing.
        pytest.fail("git-remote-https is installed but libcurl was not found under the library roots")
    libs |= set(re.findall(rb"lib[A-Za-z0-9_+-]+\.so[0-9.]*", curl.read_bytes()))
    names = b" ".join(sorted(libs))
    assert b"libssl" in names or b"libcrypto" in names, names
    for foreign in (b"gnutls", b"mbedtls", b"libnss", b"wolfssl", b"boringssl"):
        assert foreign not in names, foreign
