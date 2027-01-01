"""VM-22 (vuln-mosaic-tap#139): a claim the grid already holds unchanged is not sent again, and one refused claim
does not lose the rest.

The grid tests run the real plans against a real grid; the collector tests drive the collector's own submit with a
stand-in for core's import, so a refusal can be staged."""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from tap_plugin.vuln_mosaic import ratings, vex, vex_delta
from tap_plugin.vuln_mosaic.sources import ubuntu_cve_tracker as ubuntu_source

from .conftest import GRID_ON, sources_config
from .test_vuln_mosaic_distro_tracker import SCENARIO, _seed, _ubuntu_store, both, data_dir, scenario_uct  # noqa: F401

ORG = "00000000-0000-4000-8000-000000000004"
UBUNTU, DEBIAN = ubuntu_source.SOURCE, "debian_security_tracker"


# -- on a real grid ----------------------------------------------------------------------------------------------


def _enrich(home: Any) -> Any:
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

    from tap_grid.grift import grift_import
    from tap_grid.gryphon import execute_gryphon_raw

    return gridwrite.enrich_grid(both(), home, execute=execute_gryphon_raw, submit=grift_import, overwrite_sources=(), precedence=("CNA",))


def _land(home: Any) -> Any:
    """One grid write, landed as the collector lands it: one document per source."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import

    result = _enrich(home)
    for _label, claims in result.batches:
        landed = grift_import(statements_document(*vex_delta.envelopes_of(claims)))
        assert landed.success, landed.errors
    return result


def _labels(result: Any) -> dict[str, list[str]]:
    return {label: sorted(claim.key for claim in claims) for label, claims in result.batches}


@pytest.fixture
def grid(data_dir, clock):  # type: ignore[no-untyped-def]  # noqa: F811
    from tap_grid.services import create_node

    assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": SCENARIO}).success
    _seed(data_dir, clock)
    return data_dir


# The plans read the grid through Gryphon's read-only connection, which sees committed rows only.
real_grid = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


@real_grid
@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_second_run_with_nothing_changed_sends_nothing(grid) -> None:
    first = _land(grid)
    assert set(_labels(first)) == {UBUNTU, DEBIAN} and (first.vex_current, first.ratings_current) == (2, 2)
    assert (first.vex_unchanged, first.ratings_unchanged) == (0, 0)
    second = _land(grid)
    assert second.batches == [] and second.grift_nodes == [] and second.grift_edges == []
    assert (second.vex_current, second.vex_withdrawn, second.ratings_current, second.ratings_withdrawn) == (0, 0, 0, 0)
    assert (second.vex_unchanged, second.ratings_unchanged) == (2, 2)


@real_grid
@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_changed_claim_is_sent_alone_with_its_edges_and_stream(grid) -> None:
    _land(grid)
    with _ubuntu_store(grid) as store, store.transaction():
        store.put(SCENARIO, ubuntu_source.PUBLISHED, None, scenario_uct("released"))
    changed = _enrich(grid)
    assert set(_labels(changed)) == {UBUNTU}, "the Debian claims are as the grid holds them: no document for them"
    (claims,) = [claims for _label, claims in changed.batches]
    words = {json.loads(c.key)[4]: c for c in claims}
    assert set(words) == {"deferred", "released"}, "the new statement and the withdrawal of the old; the rating is unchanged"
    assert words["deferred"].withdrawn and words["deferred"].edges == [] and words["deferred"].streams == []
    new = words["released"]
    assert sorted(e["edge"]["edge_type"] for e in new.edges) == sorted([vex.ASSESSES, vex.SCOPED_TO])
    assert [s["entity"]["entity_type"] for s in new.streams] == [vex.STREAM_TYPE]
    assert (changed.vex_current, changed.vex_withdrawn, changed.vex_unchanged, changed.ratings_unchanged) == (1, 1, 1, 2)


@real_grid
@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_statement_that_lost_its_edge_is_sent_again_and_relinked(grid) -> None:
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class

    _land(grid)
    statement = get_model_class(vex.STATEMENT_TYPE).objects.live().get(source_key__startswith='["ubuntu-uct"')
    lost = Edge.objects.live().filter(from_entity=statement.entity, edge_type=vex.ASSESSES)
    assert lost.count() == 1
    Edge.objects.filter(pk=lost.get().pk).delete()
    again = _land(grid)
    assert _labels(again) == {UBUNTU: [statement.source_key]}, "its fields are equal, but it is unlinked: sent again"
    assert Edge.objects.live().filter(from_entity=statement.entity, edge_type=vex.ASSESSES).count() == 1
    assert _land(grid).batches == []


# -- CSAF claims, which carry times (VM-26) ------------------------------------------------------------------------


def _csaf_land(home: Any) -> Any:
    """One grid write with the CSAF feed on, landed as the collector lands it."""
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.gryphon import execute_gryphon_raw

    from . import test_vuln_mosaic_csaf as c

    result = gridwrite.enrich_grid(c._settings(), home, execute=execute_gryphon_raw, submit=grift_import, overwrite_sources=(), precedence=("CNA",))
    for _label, claims in result.batches:
        landed = grift_import(statements_document(*vex_delta.envelopes_of(claims)))
        assert landed.success, landed.errors
    return result


@pytest.fixture
def csaf_grid(home):  # type: ignore[no-untyped-def]
    from tap_grid.services import create_node

    from . import test_vuln_mosaic_csaf as c

    assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": c.CVE}).success
    return c._seeded(home)


@real_grid
@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_second_run_sends_no_csaf_claim_that_carries_times(csaf_grid) -> None:
    """A CSAF statement carries the document's times. The grid hands them back as the instants it holds, not as the
    text that was sent; that is not a change (VM-26)."""
    first = _csaf_land(csaf_grid)
    assert first.vex_current == 3 and first.vex_unchanged == 0
    second = _csaf_land(csaf_grid)
    assert second.batches == [], [sorted(claim.key for claim in claims) for _label, claims in second.batches]
    assert (second.vex_current, second.vex_unchanged) == (0, 3)


@real_grid
@pytest.mark.spec("req-vuln-mosaic-csaf-vex-7")
def test_a_csaf_claim_the_document_takes_back_is_withdrawn_on_the_grid(csaf_grid) -> None:
    """The withdrawal re-sends the claim as the grid holds it, times included, and the grid accepts it (VM-26)."""
    from tap_grid.registry import get_model_class

    from . import test_vuln_mosaic_csaf as c

    _csaf_land(csaf_grid)

    def drop_one_status(data: dict) -> None:
        status = data["vulnerabilities"][0]["product_status"]
        name = sorted(status)[0]
        status[name] = status[name][1:] if len(status[name]) > 1 else status.pop(name) and []
        for empty in [k for k, v in status.items() if not v]:
            del status[empty]

    feed = c._settings().sources["csaf_vex"].feeds[0]
    with c._store(csaf_grid) as store, store.transaction():
        store.put(c.source.record_id(feed, c.CVE), c.source.PUBLISHED, "2026-12-12T10:00:00Z", c.mutate(drop_one_status))
    after = _csaf_land(csaf_grid)
    assert after.vex_withdrawn == 1
    statement = get_model_class(vex.STATEMENT_TYPE).objects.live()
    assert (statement.filter(state="current").count(), statement.filter(state="withdrawn").count()) == (2, 1)


# -- the unchanged test itself, for the kinds the grid tests above do not reach -----------------------------------


def _rating(n: int, word: str = "Low") -> list[dict[str, Any]]:
    cve = f"CVE-2099-000{n}"
    return list(ratings.envelopes(ratings.Rating(f"cna:{ORG}:{cve}#", cve, "x", word, None), f"r{n}"))


def _held(envelopes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The rows a read of the current ratings would return for these envelopes."""
    return {e["node"]["source_key"]: dict(e["node"]) for e in envelopes if e["entity"]["entity_type"] != "edge"}


@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_cna_rating_held_with_its_edge_is_unchanged_and_one_without_is_sent() -> None:
    envelopes = [*_rating(1), *_rating(2), *_rating(3, "High")]
    held = _held([*_rating(1), *_rating(2), *_rating(3, "Low")])
    asked: list[dict[str, Any]] = []

    def execute(query: str, inputs: dict[str, Any]) -> dict[str, Any]:
        assert f"-[e:{ratings.RATES}]->" in query and "ORDER BY" not in query and "LIMIT" not in query
        asked.append(inputs)
        return {"rows": [{"source_key": f"cna:{ORG}:CVE-2099-0001#"}]}  # only the first rating has its RATES edge

    delta = vex_delta.changed_only(envelopes, {}, held, execute)
    assert sorted(c.key for c in delta.claims) == [f"cna:{ORG}:CVE-2099-0002#", f"cna:{ORG}:CVE-2099-0003#"]
    assert (delta.ratings_unchanged, delta.statements_unchanged, delta.unread) == (1, 0, None)
    # The edges are asked about only for the ratings whose fields are equal, bounded by their own keys.
    assert asked == [{"source": ratings.SOURCE, "state": "current", "first": f"cna:{ORG}:CVE-2099-0001#", "last": f"cna:{ORG}:CVE-2099-0002#"}]


@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_claim_with_fewer_edges_of_a_type_than_it_carries_is_sent() -> None:
    envelopes = _rating(1)
    second = dict(envelopes[1], entity=dict(envelopes[1]["entity"], ref="r1.second"))
    envelopes.append(second)  # two edges of one type on the one claim
    one = {"rows": [{"source_key": f"cna:{ORG}:CVE-2099-0001#"}]}
    assert vex_delta.changed_only(envelopes, {}, _held(_rating(1)), lambda q, i: one).ratings_unchanged == 0
    two = {"rows": one["rows"] * 2}
    assert vex_delta.changed_only(envelopes, {}, _held(_rating(1)), lambda q, i: two).ratings_unchanged == 1


@pytest.mark.spec("req-vuln-mosaic-ratings-8")
def test_a_withdrawal_travels_with_the_claim_that_replaces_it() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import _groups

    old = vex_delta.Claim(vex_delta.STATEMENT, '["ubuntu-uct", "CVE-2099-0001", "examplelib", "jammy", "deferred"]', {"node": {"state": "withdrawn"}})
    (new,) = vex_delta.claims_of(_rating(1))
    other = vex_delta.claims_of(_rating(2))[0]
    assert old.cve is None and old.group == new.group == "CVE-2099-0001"
    assert [sorted(c.key for c in group) for group in _groups([old, other, new])] == [sorted([old.key, new.key]), [other.key]]


@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_edges_that_cannot_be_read_skip_nothing() -> None:
    def execute(query: str, inputs: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the grid is away")

    delta = vex_delta.changed_only(_rating(1), {}, _held(_rating(1)), execute)
    assert [c.key for c in delta.claims] == [f"cna:{ORG}:CVE-2099-0001#"] and delta.ratings_unchanged == 0
    assert delta.unread == "RuntimeError: the grid is away"


@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_number_or_a_list_read_back_as_text_is_not_a_change() -> None:
    assert vex_delta.same("7.5", 7.5) and vex_delta.same('["a", "b"]', ["a", "b"]) and vex_delta.same(None, None)
    assert not vex_delta.same("7.4", 7.5) and not vex_delta.same('["a"]', ["a", "b"]) and not vex_delta.same(None, [])


# -- the collector's submit --------------------------------------------------------------------------------------


def _run(monkeypatch, home, enrich, refuses=lambda document: False, path="$.batches[0].nodes[0]"):  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
    from tap_plugin.vuln_mosaic.outcome import RunReport

    from tap_cares.run_context import CollectionContext
    from tap_cares.run_report import seal
    from tap_cares.tests.fakes import fake_config

    from .test_vuln_mosaic_refresh import replay

    report = RunReport(enrich=enrich)
    monkeypatch.setattr(mod, "run_refresh", lambda **kw: replay(report, kw))
    config = replace(fake_config(), settings={"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1, **GRID_ON})
    ctx = CollectionContext(config, collector_class=mod.VulnMosaicRefreshCollector, registry_key="vuln_mosaic:refresh", run=None)
    submitted: list[dict[str, Any]] = []

    def submit(document, **kw):  # type: ignore[no-untyped-def]
        assert kw == {"on_rejection": "return"}
        submitted.append(document)
        return SimpleNamespace(errors=[SimpleNamespace(message="a status the type cannot hold", path=path)] if refuses(document) else [])

    monkeypatch.setattr(ctx, "submit_grift", submit)
    home.mkdir(parents=True, exist_ok=True)
    config = replace(config, settings={**config.settings, "sources": sources_config({name: {"enabled": False} for name in ("cvelist", "kev", "epss")})})
    mod.VulnMosaicRefreshCollector(config).run(ctx)
    return submitted, seal(ctx.report, raised=False)


def _scopes(sealed: Any) -> set[tuple[str, str]]:
    return {(scope["key"], scope["status"]) for scope in sealed.report["scopes"]}


def _entries(report: Any) -> list[dict[str, Any]]:
    """Every diagnostic entry of a sealed report, wherever the report keeps them."""
    if isinstance(report, dict):
        if "message_code" in report and "message" in report:
            return [report]
        return [entry for value in report.values() for entry in _entries(value)]
    if isinstance(report, list):
        return [entry for value in report for entry in _entries(value)]
    return []


def _keys(document: dict[str, Any]) -> list[str]:
    return sorted(node["node"]["source_key"] for node in document["batches"][0]["nodes"])


def _enrich_result(**batches: list[dict[str, Any]]) -> Any:
    from tap_plugin.vuln_mosaic.outcome import EnrichResult

    enrich = EnrichResult()
    for label, envelopes in batches.items():
        claims = vex_delta.claims_of(envelopes)
        enrich.batches.append((label, claims))
        nodes, edges = vex_delta.envelopes_of(claims)
        enrich.grift_nodes.extend(nodes)
        enrich.grift_edges.extend(edges)
    return enrich


@pytest.mark.spec("req-vuln-mosaic-ratings-5")
@pytest.mark.django_db
def test_two_sources_go_as_two_documents(home, monkeypatch) -> None:
    enrich = _enrich_result(cna_ratings=[*_rating(1), *_rating(2)], csaf_vex=_rating(3))
    submitted, sealed = _run(monkeypatch, home, enrich)
    assert [_keys(d) for d in submitted] == [[f"cna:{ORG}:CVE-2099-0001#", f"cna:{ORG}:CVE-2099-0002#"], [f"cna:{ORG}:CVE-2099-0003#"]]
    assert ("statements", "complete") in _scopes(sealed)


@pytest.mark.spec("req-vuln-mosaic-ratings-8")
@pytest.mark.django_db
def test_one_refused_claim_is_named_and_every_other_claim_lands(home, monkeypatch) -> None:
    bad = f"cna:{ORG}:CVE-2099-0003#"
    enrich = _enrich_result(cna_ratings=[e for n in range(1, 6) for e in _rating(n)], csaf_vex=_rating(7))
    submitted, sealed = _run(monkeypatch, home, enrich, refuses=lambda document: bad in _keys(document))
    landed = sorted(key for d in submitted if bad not in _keys(d) for key in _keys(d))
    assert landed == sorted(f"cna:{ORG}:CVE-2099-000{n}#" for n in (1, 2, 4, 5, 7)), "everything but the refused CVE's claim"
    assert [_keys(d) for d in submitted if bad in _keys(d)][-1] == [bad], "the halving ends at the one CVE"
    assert ("statements", "partial") in _scopes(sealed)
    refused = [m for m in _entries(sealed.report) if m["message_code"] == "STATEMENTS_CLAIMS_REFUSED"]
    assert len(refused) == 1, "the refused CVE is named once"
    assert "the grid refused the 1 claim(s) of CVE-2099-0003" in refused[0]["message"] and "a status the type cannot hold" in refused[0]["message"]


@pytest.mark.spec("req-vuln-mosaic-ratings-5")
@pytest.mark.django_db
def test_when_the_grid_refuses_everything_the_scope_fails(home, monkeypatch) -> None:
    enrich = _enrich_result(cna_ratings=[*_rating(1), *_rating(2)])
    _, sealed = _run(monkeypatch, home, enrich, refuses=lambda document: True)
    assert ("statements", "failed") in _scopes(sealed)


@pytest.mark.spec("req-vuln-mosaic-ratings-8")
@pytest.mark.django_db
def test_a_refusal_that_names_no_record_is_not_split(home, monkeypatch) -> None:
    enrich = _enrich_result(cna_ratings=[e for n in range(1, 6) for e in _rating(n)])
    submitted, sealed = _run(monkeypatch, home, enrich, refuses=lambda document: True, path="$.metadata")
    assert len(submitted) == 1, "a smaller document would be refused the same way: one submission, no halving"
    assert ("statements", "failed") in _scopes(sealed)
    codes = [m["message_code"] for m in _entries(sealed.report)]
    assert codes.count("STATEMENTS_DOCUMENT_REFUSED") == 1 and "STATEMENTS_CLAIMS_REFUSED" not in codes


@pytest.mark.spec("req-vuln-mosaic-ratings-7")
def test_a_time_is_compared_as_an_instant_however_it_is_spelt() -> None:
    from datetime import UTC, datetime

    held = datetime(2024, 6, 26, tzinfo=UTC)
    assert vex_delta.same_instant(held, "2024-06-26T00:00:00Z")
    assert vex_delta.same_instant("2024-06-26T00:00:00+00:00", "2024-06-26T00:00:00Z")
    assert vex_delta.same_instant("2024-06-26T02:00:00+02:00", "2024-06-26T00:00:00.000Z")
    assert vex_delta.same_instant(None, None)
    assert not vex_delta.same_instant(held, "2024-06-26T00:00:01Z")
    assert not vex_delta.same_instant(held, None) and not vex_delta.same_instant(None, "2024-06-26T00:00:00Z")
    assert not vex_delta.same_instant("2024-06-26T00:00:00", "2024-06-26T00:00:00Z"), "no offset is not UTC"
    assert not vex_delta.same_instant("2024-06-26T00:00:00", "2024-06-26T00:00:00.000"), "no offset names no instant"
    assert vex_delta.same_instant("2024-06-26T00:00:00", "2024-06-26T00:00:00")


@pytest.mark.spec("req-vuln-mosaic-ratings-5")
def test_csaf_claims_go_a_document_per_publisher() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

    def claim(key: str) -> vex_delta.Claim:
        return vex_delta.Claim(vex_delta.RATING, key, {"node": {"source_key": key}})

    claims = [claim("csaf:vendor-b:CVE-2099-0001"), claim("csaf:vendor-a:CVE-2099-0001"), claim("csaf:vendor-a:CVE-2099-0002")]
    batches = gridwrite._by_publisher("csaf_vex", claims)
    assert [(label, [c.key for c in group]) for label, group in batches] == [
        ("csaf_vex:vendor-a", ["csaf:vendor-a:CVE-2099-0001", "csaf:vendor-a:CVE-2099-0002"]),
        ("csaf_vex:vendor-b", ["csaf:vendor-b:CVE-2099-0001"]),
    ]
