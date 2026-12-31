"""In-flight progress and status messages (req-vuln-mosaic-refresh-progress).

Everything here runs against core's own RunReport with an ``on_progress`` hook, so the snapshots asserted are the ones
core would publish to the run page mid-run. No network.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import logging
import re
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlencode

import pytest
from tap_plugin.vuln_mosaic import progress as p
from tap_plugin.vuln_mosaic import refresh as refresh_mod
from tap_plugin.vuln_mosaic.collectors.refresh import collector, gridwrite
from tap_plugin.vuln_mosaic.outcome import RunContext
from tap_plugin.vuln_mosaic.sources import csaf_vex as source
from tap_plugin.vuln_mosaic.sources import nvd, osv
from tap_plugin.vuln_mosaic.store import RecordStore

from tap_cares.run_report import RunReport, Scope

from .conftest import PUBLISHED_SSVC, FakeOpener, as_submit, corpus, fetcher_for, make_context, run_settings
from .test_vuln_mosaic_csaf import (
    CVE,
    DOC_URL,
    VEX_DIR,
    _changes,
    _routes,
    _settings,
    _store,
    _unlisted_routes,
    doc,
    sha,
)
from .test_vuln_mosaic_cvelist import seed, want
from .test_vuln_mosaic_enrich import Grid, _row
from .test_vuln_mosaic_files_sources import ECO_LIST, EPSS_URL, KEV_URL, NVD_ITEM, PYPI, epss_body, kev_body, osv_ctx

PACKAGE = Path(p.__file__).parent
SECOND = "CVE-2024-6387"
SECOND_URL = VEX_DIR + "2024/cve-2024-6387.json"


@pytest.fixture
def home(data_home):
    return data_home


def _report() -> tuple[RunReport, list[dict[str, Any]]]:
    snapshots: list[dict[str, Any]] = []
    return RunReport(on_progress=snapshots.append), snapshots


def _with(ctx: RunContext, report: RunReport) -> RunContext:
    return dataclasses.replace(ctx, progress=p.Progress(report))


def _warned(report: RunReport, caplog: pytest.LogCaptureFixture, code: str) -> dict[str, Any]:
    """The one warning with ``code``, on the report and on the log stream alike."""
    entries = [e for e in report.entries("warn") if e["message_code"] == code]
    assert entries, f"no {code} warning; got {[e['message_code'] for e in report.entries('warn')]}"
    logged = [r for r in caplog.records if getattr(r, "message_code", None) == code]
    assert logged and logged[0].levelno == logging.WARNING, f"{code} did not reach the log stream"
    assert logged[0].message_data == entries[0]["message_data"]
    return entries[0]


# -- phases as scopes, finished as each ends ------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-1")
def test_each_phase_is_a_declared_scope_finished_as_it_ends(home, upstream, clock) -> None:
    seed(upstream)
    want(home, PUBLISHED_SSVC)
    settings = run_settings({"grid": {"enabled": False}})
    scopes = collector._declared_scopes(settings)
    assert list(scopes) == ["source:cvelist", "source:kev", "source:epss"]
    report, snapshots = _report()
    report.declare_scopes(list(scopes.values()))
    from tap_plugin.vuln_mosaic.gitops import Git

    refresh_mod.run_refresh(
        home, settings=settings, now=clock,
        fetcher_factory=fetcher_for(FakeOpener({KEV_URL: (kev_body(), {}), EPSS_URL: (epss_body(), {})})),
        git_factory=lambda repo, h, remote=None: Git(repo, h, remote=upstream.url, allow_protocol="file"),
        progress=p.Progress(report, scopes),
    )
    # Each scope was finished while the run went on: the first was done before the second source made a request.
    done_when = [next(i for i, s in enumerate(snapshots) if s["done"]["complete"] == n) for n in (1, 2, 3)]
    kev_first = next(i for i, s in enumerate(snapshots) if "kev.http.requests" in s["counts"])
    assert done_when[0] < kev_first < done_when[1] < done_when[2]
    final = snapshots[-1]
    assert final["declared"] == 3 and final["done"]["complete"] == 3
    for phase in scopes:  # the time per phase, as a count
        assert f"{phase}.elapsed_ms" in final["counts"]
    assert final["counts"]["kev.http.requests"] == 1 and final["counts"]["kev.http.bytes"] == len(kev_body())
    assert final["counts"]["cvelist.git.prefetch.objects"] == 1 and "cvelist.git.fetch_tip.ms" in final["counts"]
    started = [e["message_data"]["phase"] for e in report.entries("info") if e["message_code"] == "PHASE_STARTED"]
    assert started == list(scopes)


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-1")
def test_the_collector_declares_a_scope_per_phase_in_run_order() -> None:
    settings = run_settings({})
    assert list(collector._declared_scopes(settings)) == [
        "grid:read_ids", "source:cvelist", "source:kev", "source:epss", "grid:enrich", "grid:retire_alas", "grid:statements",
    ]
    with_csaf = collector._declared_scopes(_settings())
    assert list(with_csaf)[-2:] == ["grid:csaf_vex_plan", "grid:statements"] and "source:csaf_vex" in with_csaf
    assert with_csaf["grid:csaf_vex_plan"] == Scope("grid", "csaf_vex_plan")


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-2")
def test_counts_move_while_the_source_runs(home, clock) -> None:
    """Two documents: the progress the page reads shows one published before the second is fetched."""
    routes = _routes()
    routes[SECOND_URL] = (doc(SECOND), {})
    routes[SECOND_URL + ".sha512"] = (sha(doc(SECOND)), {})
    report, snapshots = _report()
    ctx = dataclasses.replace(make_context(home, None, clock, _settings(), fetcher_for(FakeOpener(routes))), csaf_max_concurrent_requests=1)
    ctx = _with(dataclasses.replace(ctx, grid_ids=(CVE, SECOND)), report)
    with _store(home) as store:
        out = source.refresh(refresh_mod._labelled(ctx, "csaf_vex"), store)
    assert out.ok and out.counts["published"] == 2
    published = [s["counts"].get("csaf_vex.published") for s in snapshots]
    first = published.index(1)
    assert 2 not in published[:first] and published[-1] == 2
    requests_at_first = snapshots[first]["counts"]["csaf_vex.http.requests"]
    assert requests_at_first < snapshots[-1]["counts"]["csaf_vex.http.requests"], "counted only at the end"
    assert snapshots[-1]["counts"]["csaf_vex.documents_fetched"] == 2 and snapshots[-1]["counts"]["csaf_vex.changes_listed"] == 2
    codes = [e["message_code"] for e in report.entries("info")]
    assert codes.index("CSAF_READING_METADATA") < codes.index("CSAF_CHANGES_READ") < codes.index("CSAF_ABSENCE_PASS")


def test_a_run_that_stops_early_finishes_every_declared_scope() -> None:
    report, _ = _report()
    scopes = {phase: collector._scope(phase) for phase in ("grid:read_ids", "grid:enrich", "grid:statements")}
    report.declare_scopes(list(scopes.values()))
    progress = p.Progress(report, scopes)
    progress.begin("grid:read_ids", "read")
    progress.end("grid:read_ids")
    progress.begin("grid:enrich", "write")
    progress.finish_remaining("grid_write_failed")
    progress.end("grid:enrich")  # a phase ends once; a second end changes nothing
    statuses = {e["key"]: e["status"] for e in report._scopes.values()}
    assert statuses == {"read_ids": "complete", "enrich": "failed", "statements": "not_attempted"}


# -- one test per warning path: each carries its reason, on the report and the log stream ----------------------------


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-3")
class TestWarnings:
    def _csaf(self, home, clock, routes, ids=(CVE,)):  # type: ignore[no-untyped-def]
        report, _ = _report()
        ctx = _with(dataclasses.replace(dataclasses.replace(make_context(home, None, clock, _settings(), fetcher_for(FakeOpener(routes))), csaf_max_concurrent_requests=1), grid_ids=tuple(ids)), report)
        with _store(home) as store:
            source.refresh(ctx, store)
        return report

    def test_feed_skipped(self, home, clock, caplog) -> None:
        routes = _routes()
        routes[VEX_DIR + "changes.csv"] = 500
        entry = _warned(self._csaf(home, clock, routes), caplog, "CSAF_FEED_SKIPPED")
        assert entry["message_data"]["status"] == 500 and "HTTP 500" in entry["message_data"]["reason"]

    def test_listed_document_not_served(self, home, clock, caplog) -> None:
        routes = _routes()
        routes[DOC_URL] = 404
        entry = _warned(self._csaf(home, clock, routes), caplog, "CSAF_DOCUMENT_SKIPPED")
        assert entry["message_data"]["status"] == 404 and entry["message_data"]["cve"] == CVE

    def test_sha512_mismatch(self, home, clock, caplog) -> None:
        entry = _warned(self._csaf(home, clock, _routes(digest=sha(b"other"))), caplog, "CSAF_DOCUMENT_QUARANTINED")
        assert "does not match" in entry["message_data"]["reason"]

    def test_parse_failure(self, home, clock, caplog) -> None:
        bad = json.dumps({**json.loads(doc()), "product_tree": {"relationships": [None]}}).encode()
        entry = _warned(self._csaf(home, clock, _routes(body=bad)), caplog, "CSAF_DOCUMENT_QUARANTINED")
        assert entry["message_data"]["cve"] == CVE and entry["message_data"]["reason"]

    def test_publisher_refused(self, home, clock, caplog) -> None:
        routes = _routes()
        routes[DOC_URL] = 429
        entry = _warned(self._csaf(home, clock, routes), caplog, "CSAF_PUBLISHER_REFUSED")
        assert "HTTP 429" in entry["message"]

    def test_absence_check_failed(self, home, clock, caplog) -> None:
        self._csaf(home, clock, _routes())
        entry = _warned(self._csaf(home, clock, _unlisted_routes(503)), caplog, "CSAF_ABSENCE_CHECK_SKIPPED")
        assert entry["message_data"]["status"] == 503

    def test_absence_uncheckable(self, home, clock, caplog) -> None:
        with _store(home) as store, store.transaction():
            store.put(f"amazon/{CVE}", source.PUBLISHED, "2026-12-01T00:00:00Z", doc())  # held, its path never kept
        routes = _routes()
        routes[VEX_DIR + "changes.csv"] = (_changes(("2024/cve-2024-6387.json", "2024-07-04T00:00:00Z")), {})
        entry = _warned(self._csaf(home, clock, routes), caplog, "CSAF_ABSENCE_UNCHECKABLE")
        assert entry["message_data"]["cve"] == CVE

    def _nvd(self, home, clock, opener) -> RunReport:  # type: ignore[no-untyped-def]
        (home / "wanted").mkdir(parents=True, exist_ok=True)
        (home / "wanted" / "t.json").write_text(json.dumps({"ids": ["CVE-2021-44228"]}))
        report, _ = _report()
        ctx = _with(make_context(home, None, clock, run_settings({"sources": {"nvd": {"enabled": True}}}), fetcher_for(opener)), report)
        with RecordStore.open_writer(home, "nvd") as store:
            nvd.refresh(ctx, store, sleep=lambda s: None)
        return report

    def test_nvd_retried(self, home, clock, caplog) -> None:
        url = f"{nvd.BASE}?{urlencode({'cveIds': 'CVE-2021-44228'})}"
        attempts: list[int] = []

        class Flaky(FakeOpener):
            def open(self, request, timeout):  # type: ignore[no-untyped-def]
                attempts.append(1)
                if len(attempts) < 2:
                    raise urllib.error.HTTPError(request.full_url, 429, "slow", {}, None)  # type: ignore[arg-type]
                return super().open(request, timeout)

        entry = _warned(self._nvd(home, clock, Flaky({url: (json.dumps({"vulnerabilities": [NVD_ITEM], "totalResults": 1}).encode(), {})})), caplog, "NVD_REQUEST_RETRIED")
        assert entry["message_data"] == {"status": 429, "wait_s": 30.0}

    def test_nvd_quarantined(self, home, clock, caplog) -> None:
        url = f"{nvd.BASE}?{urlencode({'cveIds': 'CVE-2021-44228'})}"
        wrong = {"cve": {"id": "CVE-2021-99999", "vulnStatus": "Analyzed"}}
        entry = _warned(self._nvd(home, clock, FakeOpener({url: (json.dumps({"vulnerabilities": [wrong], "totalResults": 1}).encode(), {})})), caplog, "NVD_RECORD_QUARANTINED")
        # Quarantined under the id the object claims: one request asks for many ids, so "the id requested" is a set.
        assert entry["message_data"]["cve"] == "CVE-2021-99999" and "not among the ids requested" in entry["message_data"]["reason"]

    def test_git_record_quarantined(self, home, upstream, clock, caplog) -> None:
        from tap_plugin.vuln_mosaic.gitops import Git
        from tap_plugin.vuln_mosaic.sources import cvelist

        broken = json.loads(corpus(PUBLISHED_SSVC))
        broken["dataType"] = "SOMETHING_ELSE"
        seed(upstream)
        upstream.commit(upstream.put_record(PUBLISHED_SSVC, json.dumps(broken).encode()))
        want(home, PUBLISHED_SSVC)
        report, _ = _report()
        ctx = _with(make_context(home, upstream, clock), report)
        ctx = dataclasses.replace(ctx, git_factory=lambda repo, h, remote=None: Git(repo, h, remote=upstream.url, allow_protocol="file"))
        with RecordStore.open_writer(home, "cvelist") as store:
            cvelist.refresh(refresh_mod._labelled(ctx, "cvelist"), store)
        entry = _warned(report, caplog, "RECORD_QUARANTINED")
        assert entry["message_data"]["id"] == PUBLISHED_SSVC and entry["message_data"]["source"] == "cvelist"

    def test_osv_ecosystem_skipped(self, home, clock, caplog) -> None:
        report, _ = _report()
        osv.refresh(_with(osv_ctx(home, clock, FakeOpener({ECO_LIST: (b"PyPI\n", {})}), ecosystems=("Nope",)), report))
        assert _warned(report, caplog, "OSV_ECOSYSTEM_SKIPPED")["message_data"] == {"ecosystem": "Nope"}

    def test_osv_ecosystem_failed(self, home, clock, caplog) -> None:
        report, _ = _report()
        osv.refresh(_with(osv_ctx(home, clock, FakeOpener({ECO_LIST: (b"PyPI\n", {}), PYPI: (b"PK-not-a-zip", {})})), report))
        assert _warned(report, caplog, "OSV_ECOSYSTEM_FAILED")["message_data"]["ecosystem"] == "PyPI"

    def _write(self, home, grid, settings=None, limit=None):  # type: ignore[no-untyped-def]
        report, _ = _report()
        gridwrite.enrich_grid(
            run_settings(settings or {}), home, max_nodes_per_run=limit, execute=grid.execute, submit=as_submit(grid.batch), facts=lambda *a, **k: SimpleNamespace(values={"title": "T"}, record_state=None, ratings=None),
            overwrite_sources=(), precedence=("CNA",), progress=p.Progress(report),
        )
        return report

    def test_batch_retried_and_node_refused(self, home, caplog) -> None:
        report = self._write(home, Grid([_row(1), _row(2)], fail_eids={"eid-2"}))
        assert "retrying them one at a time" in _warned(report, caplog, "GRID_BATCH_RETRIED")["message"]
        assert "entity_version_conflict" in _warned(report, caplog, "GRID_NODE_REFUSED")["message"]

    def test_stopped_early(self, home, caplog) -> None:
        report = self._write(home, Grid([_row(i) for i in range(1, 4)]), limit=1)
        assert "max_nodes_per_run is 1" in _warned(report, caplog, "GRID_WRITE_STOPPED_EARLY")["message"]

    def test_type_unreadable(self, home, caplog) -> None:
        class Broken(Grid):
            def execute(self, query, inputs):  # type: ignore[no-untyped-def]
                raise RuntimeError("down")

        report = self._write(home, Broken([]))
        assert "down" in _warned(report, caplog, "GRID_TYPE_UNREADABLE")["message"]
        assert any(e["message_code"] == "GRID_WRITE_FAILED" for e in report.entries("error"))

    def test_alas_retirement_skipped(self, home, caplog, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic import vex

        monkeypatch.setattr(vex, "retire_alas_from_grid", lambda execute: (_ for _ in ()).throw(RuntimeError("unread")))
        assert "unread" in _warned(self._write(home, Grid([])), caplog, "ALAS_RETIREMENT_SKIPPED")["message"]

    def test_csaf_plan_skipped(self, home, caplog, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic import vex_csaf

        monkeypatch.setattr(vex_csaf, "plan_from_store", lambda *a: (_ for _ in ()).throw(RuntimeError("no store")))
        report, _ = _report()
        grid = Grid([])
        gridwrite.enrich_grid(_settings(), home, execute=grid.execute, submit=as_submit(grid.batch), overwrite_sources=(), precedence=("CNA",), progress=p.Progress(report))
        assert "no store" in _warned(report, caplog, "CSAF_PLAN_SKIPPED")["message"]

    def test_ratings_withdrawal_skipped(self, home, caplog, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic.lookup import FOUND

        monkeypatch.setattr(gridwrite, "held_cna_ratings", lambda execute: (_ for _ in ()).throw(RuntimeError("ratings down")))
        report, _ = _report()
        grid = Grid([_row(1, vuln_id="CVE-2021-44228")])
        gridwrite.enrich_grid(
            run_settings({}), home, execute=grid.execute, submit=as_submit(grid.batch),
            facts=lambda *a, **k: SimpleNamespace(values={}, record_state=FOUND, ratings=()),
            overwrite_sources=(), precedence=("CNA",), progress=p.Progress(report),
        )
        assert "ratings down" in _warned(report, caplog, "RATINGS_WITHDRAWAL_SKIPPED")["message"]


# -- call-site tokens ---------------------------------------------------------------------------------------------


_HEX = re.compile(r"^[0-9a-f]{4}$")
_LOG_PREFIX = re.compile(r"^\[([0-9a-f]{4})\] ")


def _sites(path: Path) -> list[str]:
    """Every site token a module uses: its ``_SITE_*`` constants and its logger calls' ``[hex]`` prefixes."""
    tree = ast.parse(path.read_text())
    tokens: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id.startswith("_SITE_") for t in node.targets):
            assert isinstance(node.value, ast.Constant) and _HEX.match(node.value.value), f"{path.name}: malformed site token"
            tokens.append(node.value.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "logger" and node.args and isinstance(node.args[0], ast.Constant):
                match = _LOG_PREFIX.match(str(node.args[0].value))
                if match:
                    tokens.append(match.group(1))
    return tokens


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-4")
def test_every_site_token_is_well_formed_and_unique_within_its_file() -> None:
    checked = 0
    for path in sorted(PACKAGE.rglob("*.py")):
        if "tests" in path.parts:
            continue
        tokens = _sites(path)
        dupes = sorted({t for t in tokens if tokens.count(t) > 1})
        assert not dupes, f"{path.relative_to(PACKAGE)} reuses site token(s) {dupes}"
        checked += len(tokens)
    assert checked > 40


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-4")
def test_every_report_call_names_a_site_constant() -> None:
    """A progress or report message's site is a module ``_SITE_*`` constant, so the uniqueness check above sees it."""
    for path in sorted(PACKAGE.rglob("*.py")):
        if "tests" in path.parts or path.name == "progress.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("info", "warn", "error")
                and isinstance(node.func.value, ast.Attribute | ast.Name)
                and getattr(node.func.value, "attr", getattr(node.func.value, "id", "")) in ("progress", "report")
            ):
                first = node.args[0] if node.args else None
                # gridwrite's _problem forwards its caller's site; its callers are checked below.
                forwarded = isinstance(first, ast.Name) and first.id == "site" and path.name == "gridwrite.py"
                assert forwarded or (isinstance(first, ast.Name) and first.id.startswith("_SITE_")), f"{path.name}:{node.lineno} names no site constant"
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_problem":
                site = node.args[2] if len(node.args) > 2 else None
                assert isinstance(site, ast.Name) and site.id.startswith("_SITE_"), f"{path.name}:{node.lineno} names no site constant"


@pytest.mark.spec("req-vuln-mosaic-refresh-progress-3")
def test_the_log_copy_is_redacted_before_any_handler(caplog) -> None:
    """Review round 1 (#89): the log channel leaves at once, so it is sanitized as the report is at its seal."""
    p.Progress().warn("ffff", "TEST_REDACTION", "probe", {"password": "hunter2-canary", "status": 503})
    record = next(r for r in caplog.records if getattr(r, "message_code", None) == "TEST_REDACTION")
    assert "hunter2-canary" not in json.dumps(record.message_data) and record.message_data["status"] == 503


def test_a_body_that_fails_mid_read_is_counted_failed() -> None:
    """Review round 1 (#89): a request whose body read raises is a failed request, not a good one."""
    from tap_plugin.vuln_mosaic.fetch import Fetcher, FetchError

    class Broken:
        headers: dict[str, str] = {}
        url = "https://example.com/x"

        def read(self, n):  # type: ignore[no-untyped-def]
            raise OSError("reset")

        def close(self) -> None:
            pass

    class Opener:
        def open(self, request, timeout):  # type: ignore[no-untyped-def]
            return Broken()

    report, _ = _report()
    fetcher = Fetcher(frozenset({"example.com"}), Opener())
    fetcher.progress, fetcher.label = p.Progress(report), "probe"
    with pytest.raises(FetchError):  # a transport failure mid-body is a FetchError since vuln-mosaic-tap#106
        fetcher.get_bytes("https://example.com/x", max_bytes=10)
    assert fetcher.progress.counts["probe.http.failed"] == 1 and fetcher.progress.counts["probe.http.requests"] == 1


def test_a_body_over_the_cap_or_shorter_than_declared_is_counted_as_a_failed_request(tmp_path) -> None:  # vuln-mosaic-tap#91
    """Both refusals come after the body is read; each is still one failed request in the source's counts."""

    from tap_plugin.vuln_mosaic.fetch import Fetcher, FetchError

    def fetcher_for_body(body: bytes, headers: dict[str, str]) -> Fetcher:
        fetcher = Fetcher(frozenset({"example.com"}), FakeOpener({"https://example.com/x": (body, headers)}))
        report, _ = _report()
        fetcher.progress, fetcher.label = p.Progress(report), "probe"
        return fetcher

    over = fetcher_for_body(b"x" * 11, {})
    with pytest.raises(FetchError, match="body larger than 10 bytes"):
        over.get_bytes("https://example.com/x", max_bytes=10)
    assert (over.progress.counts["probe.http.requests"], over.progress.counts["probe.http.failed"]) == (1, 1)

    short = fetcher_for_body(b"x" * 5, {"Content-Length": "9"})
    with pytest.raises(FetchError, match=r"truncated \(5 of 9 bytes\)"):
        short.download("https://example.com/x", tmp_path / "out", max_bytes=10)
    assert (short.progress.counts["probe.http.requests"], short.progress.counts["probe.http.failed"]) == (1, 1)

    whole = fetcher_for_body(b"x" * 5, {"Content-Length": "5"})
    assert whole.download("https://example.com/x", tmp_path / "whole", max_bytes=10).size == 5
    assert whole.progress.counts["probe.http.requests"] == 1 and "probe.http.failed" not in whole.progress.counts
