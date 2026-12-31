"""A configured CSAF VEX publisher's CVSS may become the vulnerability record's own (Issue# 98 - vuln-mosaic-tap).

req-vuln-mosaic-enrich-18..21: ``cvss_source_precedence`` may rank a publisher as ``CSAF:<namespace>``; ranked, the
metric its held document gives fills the record's CVSS slot under the usual fill and overwrite rules; a ranked
publisher with no enabled feed is refused; the configuration stays at version 3. Every publisher, URL and CVE id here
is invented, in the issue's scenario. The documents are Amazon Linux's corpus document re-labelled to that publisher:
the only product mapper built is Amazon Linux's, and what is read here is the document's CVSS, not its products.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from tap_plugin.vuln_mosaic import csaf_cvss, ratings, vex
from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
from tap_plugin.vuln_mosaic.enrich import FIELDS, facts_for, plan_patch
from tap_plugin.vuln_mosaic.sources import csaf_vex as source
from tap_plugin.vuln_mosaic.store import RecordStore

from .conftest import GRID_ON, as_submit, run_settings

CORPUS = Path(__file__).parent / "corpus" / "csaf"
CVE = "CVE-2099-0008"
ORG = "00000000-0000-4000-8000-000000000008"
NS = "https://security.example.com"
PUBLISHER = "Example Linux"
CSAF = f"CSAF:{NS}"
VECTOR = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
V3 = {"version": "3.1", "baseScore": 5.5, "baseSeverity": "MEDIUM", "vectorString": VECTOR}
CNA_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
NVD_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
CHECKED = "2099-01-01T00:00:00Z"
DEFAULT_ORDER = ("CNA", "CISA-ADP", "NVD")


def _feed(name: str = "example", host: str = "security.example.com") -> dict:
    return {
        "name": name,
        "provider_metadata_url": f"https://{host}/.well-known/csaf/provider-metadata.json",
        "vex_directory_url": f"https://{host}/csaf/vex/",
        "product_mapper": "amazon_linux",
    }


def _settings(*feeds: dict, enabled: bool = True):  # type: ignore[no-untyped-def]
    return run_settings({"sources": {"csaf_vex": {"enabled": enabled, "feeds": list(feeds or (_feed(),))}}})


def _document(scores: list | None = None) -> bytes:
    data = json.loads((CORPUS / "cve-2026-124333.json").read_bytes())
    data["document"]["publisher"].update(name=PUBLISHER, namespace=NS)
    vuln = data["vulnerabilities"][0]
    vuln["cve"] = CVE
    products = copy.deepcopy(vuln["scores"][0]["products"])
    vuln["scores"] = [{**entry, "products": products} for entry in ([{"cvss_v3": V3}] if scores is None else scores)]
    return json.dumps(data).encode()


def _seed(home, source_name: str, state: str, record: dict) -> None:  # type: ignore[no-untyped-def]
    with RecordStore.open_writer(home, source_name) as store:
        store.put(CVE, state, None, json.dumps(record).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)


def _seed_csaf(home, feed: dict | None = None, raw: bytes | None = None, state: str = source.PUBLISHED) -> None:  # type: ignore[no-untyped-def]
    feed = feed or _feed()
    with RecordStore.open_writer(home, source.SOURCE) as store, store.transaction():
        if raw is not None or state != source.PUBLISHED:
            store.put(f"{feed['name']}/{CVE}", state, "2099-01-01T00:00:00Z", raw if raw is not None else b"")
        store.set_meta(f"namespace:{feed['name']}", NS)
        store.set_meta(f"author:{feed['name']}", PUBLISHER)


def _record(cna_metrics: list | None = None, state: str = "PUBLISHED") -> dict:
    """The issue's record: a CNA container with no metric and no CISA-ADP container."""
    cna: dict = {"providerMetadata": {"orgId": ORG, "shortName": "examplelinux"}}
    if cna_metrics is not None:
        cna["metrics"] = cna_metrics
    return {"cveMetadata": {"cveId": CVE, "state": state}, "containers": {"cna": cna}}


def _nvd(metrics: dict | None = None, status: str = "Received") -> dict:
    return {"cve": {"id": CVE, "vulnStatus": status, "metrics": metrics or {}}}


def _scenario(home):  # type: ignore[no-untyped-def]
    _seed(home, "cvelist", "PUBLISHED", _record())
    _seed(home, "nvd", "Received", _nvd())
    _seed_csaf(home, raw=_document())
    return home


def _cvss(values: dict) -> dict:
    return {k: v for k, v in values.items() if k.startswith("cvss_")}


def _facts(home, order, settings=None):  # type: ignore[no-untyped-def]
    with csaf_cvss.open_csaf_cvss(home, settings or _settings(), order) as reader:
        return facts_for(CVE, home, precedence=order, csaf=reader).values


@pytest.fixture
def home(data_home):  # type: ignore[no-untyped-def]
    return data_home


class Grid:
    """One compliance_vulnerability node for the CVE; the id read; everything else empty. Patches are recorded."""

    def __init__(self) -> None:
        self.batches: list = []

    def execute(self, query, inputs):  # type: ignore[no-untyped-def]
        after = inputs.get("after", "")
        if "AS eid" in query and f"(v:{vex.VULNERABILITY_TYPE})" in query:
            node = {"eid": "eid-1", "ver": 1, "vuln_id": CVE, **dict.fromkeys(FIELDS)}
            return {"rows": [node] if CVE > after else []}
        if "AS id" in query:
            return {"rows": [{"id": CVE}] if CVE > after else []}
        return {"rows": []}

    def batch(self, ops, **kw):  # type: ignore[no-untyped-def]
        self.batches.append(ops)
        return SimpleNamespace(success=True, results=[], errors=[])


def _enrich(home, grid, order, overwrite=()):  # type: ignore[no-untyped-def]
    return gridwrite.enrich_grid(
        _settings(), home, execute=grid.execute, submit=as_submit(grid.batch), overwrite_sources=overwrite, precedence=order
    )


def _rating_nodes(out) -> list[dict]:  # type: ignore[no-untyped-def]
    return [n["node"] for n in out.grift_nodes if n["entity"]["entity_type"] == ratings.RATING_TYPE]


@pytest.mark.spec("req-vuln-mosaic-enrich-21")
def test_the_issue_scenario_cve_2099_0008(home) -> None:
    """Unranked, the record keeps no score while the rating node carries the publisher's; ranked last, the empty
    record gets the publisher's whole metric, named by its namespace. The rating node is the same both ways."""
    _scenario(home)
    assert _cvss(facts_for(CVE, home, precedence=DEFAULT_ORDER).values) == {}
    expected = {"cvss_score": 5.5, "cvss_vector": VECTOR, "cvss_version": "3.1", "cvss_source": CSAF}
    assert _cvss(_facts(home, (*DEFAULT_ORDER, CSAF))) == expected
    assert plan_patch(dict.fromkeys(FIELDS), _facts(home, (*DEFAULT_ORDER, CSAF))).items() >= expected.items()

    before, after = Grid(), Grid()
    unranked = _enrich(home, before, DEFAULT_ORDER)
    ranked = _enrich(home, after, (*DEFAULT_ORDER, CSAF), overwrite=("CISA-ADP", "NVD", CSAF))
    assert not any("cvss_score" in op.payload for ops in before.batches for op in ops)
    (patch,) = [op.payload for ops in after.batches for op in ops]
    assert patch.items() >= expected.items()
    rated = _rating_nodes(ranked)
    assert rated == _rating_nodes(unranked) and len(rated) == 1
    assert (rated[0]["source_key"], rated[0]["issuer"], rated[0]["cvss_score"], rated[0]["cvss_vector"]) == (
        f"csaf:{NS}:{CVE}", PUBLISHER, 5.5, VECTOR,
    )  # fmt: skip


@pytest.mark.spec("req-vuln-mosaic-enrich-18")
class TestRanked:
    def test_unranked_the_store_is_never_opened(self, home, monkeypatch) -> None:
        _scenario(home)
        monkeypatch.setattr(gridwrite, "open_csaf_cvss", lambda *a, **k: pytest.fail("opened"))
        _enrich(home, Grid(), DEFAULT_ORDER)

    def test_read_only_when_the_order_reaches_it(self, home) -> None:
        _scenario(home)
        _seed(home, "cvelist", "PUBLISHED", _record([{"cvssV3_1": {"version": "3.1", "baseScore": 3.1, "vectorString": CNA_VECTOR}}]))
        never = SimpleNamespace(metric=lambda *a: pytest.fail("CSAF read"))
        assert facts_for(CVE, home, precedence=("CNA", CSAF), csaf=never).values["cvss_source"] == "CNA"  # type: ignore[arg-type]
        assert _facts(home, (CSAF, "CNA"))["cvss_source"] == CSAF

    def test_a_listed_lower_source_is_replaced_and_an_unlisted_slot_is_kept(self, home) -> None:
        _scenario(home)
        held = {**dict.fromkeys(FIELDS), "cvss_score": "9.8", "cvss_vector": NVD_VECTOR, "cvss_version": "3.1", "cvss_source": "NVD"}
        ours = _facts(home, (CSAF, "NVD"))
        assert plan_patch(held, ours, overwrite_sources=("NVD",))["cvss_source"] == CSAF
        assert _cvss(plan_patch(held, ours, overwrite_sources=())) == {}, "a filled slot is never overwritten unless listed"
        mine = {**held, "cvss_score": "5.5", "cvss_vector": VECTOR, "cvss_source": CSAF}
        assert _cvss(plan_patch(mine, ours, overwrite_sources=(CSAF,))) == {}, "an identical group is not rewritten"

    @pytest.mark.parametrize(
        ("scores", "version"),
        [
            ([{"cvss_v2": {"version": "2.0", "baseScore": 4.9, "baseSeverity": "MEDIUM", "vectorString": "AV:L/AC:L/Au:N/C:N/I:N/A:C"}}], "2.0"),
            ([{"cvss_v3": V3, "cvss_v2": {"version": "2.0", "baseScore": 4.9, "baseSeverity": "MEDIUM", "vectorString": "AV:L/AC:L/Au:N/C:N/I:N/A:C"}}], "3.1"),
        ],
    )
    def test_newest_version_first_and_v2_when_that_is_all(self, home, scores, version) -> None:
        _scenario(home)
        _seed_csaf(home, raw=_document(scores))
        assert _facts(home, (CSAF,))["cvss_version"] == version

    def test_a_v4_entry_is_not_read_and_offers_no_metric(self, home) -> None:
        """CSAF 2.0 scores carry cvss_v2 and cvss_v3 only; a cvss_v4 key is not read, so it offers nothing."""
        _scenario(home)
        v4 = {"version": "4.0", "baseScore": 6.8, "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"}
        _seed_csaf(home, raw=_document([{"cvss_v4": v4}]))
        assert _cvss(_facts(home, (CSAF,))) == {}

    def test_an_absent_or_unreadable_document_moves_the_order_on(self, home) -> None:
        _scenario(home)
        _seed(home, "nvd", "Analyzed", _nvd({"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 9.8, "vectorString": NVD_VECTOR}}]}, "Analyzed"))
        _seed_csaf(home, state=source.ABSENT)
        assert _facts(home, (CSAF, "NVD"))["cvss_source"] == "NVD"
        _seed_csaf(home, raw=b"{not json")
        assert _facts(home, (CSAF, "NVD"))["cvss_source"] == "NVD"

    def test_a_rejected_record_adds_no_publisher_score(self, home) -> None:
        _scenario(home)
        _seed(home, "cvelist", "REJECTED", _record(state="REJECTED"))
        assert _cvss(_facts(home, (CSAF,))) == {}

    def test_of_two_feeds_of_one_publisher_the_first_with_a_metric_is_its(self, home) -> None:
        _scenario(home)
        first, second = _feed("first"), _feed("second", "mirror.example.com")
        _seed_csaf(home, first, raw=_document([]))
        _seed_csaf(home, second, raw=_document())
        assert _facts(home, (CSAF,), _settings(first, second))["cvss_score"] == 5.5

    def test_ranked_without_a_reader_is_refused_not_skipped(self, home) -> None:
        _scenario(home)
        with pytest.raises(ValueError, match="no CSAF VEX store was opened"):
            facts_for(CVE, home, precedence=(CSAF,))


@pytest.mark.spec("req-vuln-mosaic-enrich-19")
class TestRefused:
    def test_csaf_vex_off_is_named(self) -> None:
        problem = csaf_cvss.settings_problem((*DEFAULT_ORDER, CSAF), _settings(enabled=False))
        assert problem and CSAF in problem and "csaf_vex source is not enabled" in problem
        assert csaf_cvss.settings_problem(DEFAULT_ORDER, _settings(enabled=False)) is None
        assert csaf_cvss.settings_problem((CSAF,), _settings()) is None

    def test_a_namespace_no_feed_has_is_named_with_the_feeds_read_and_unread(self) -> None:
        problem = csaf_cvss.namespace_problem(("CSAF:https://other.example.com",), {"example": NS, "later": None})
        assert problem and "CSAF:https://other.example.com" in problem
        assert f"example = {NS}" in problem and "not been read: later" in problem
        assert csaf_cvss.namespace_problem((CSAF,), {"example": NS}) is None

    def test_the_grid_write_fails_before_any_node_is_read(self, home) -> None:
        from tap_plugin.vuln_mosaic.progress import GRID_ENRICH, Progress

        _scenario(home)
        grid = Grid()
        progress = Progress()
        with pytest.raises(csaf_cvss.CsafSourceError, match="CSAF:https://other.example.com"):
            gridwrite.enrich_grid(
                _settings(), home, execute=grid.execute, submit=as_submit(grid.batch), overwrite_sources=(),
                precedence=("CSAF:https://other.example.com",), progress=progress,
            )  # fmt: skip
        assert grid.batches == [] and progress.done(GRID_ENRICH)

    def test_a_feed_never_read_cannot_resolve(self, home) -> None:
        with pytest.raises(csaf_cvss.CsafSourceError, match="not been read: example"):
            csaf_cvss.open_csaf_cvss(home, _settings(), (CSAF,))

    def test_the_run_refuses_before_any_work_when_csaf_vex_is_off(self, home, monkeypatch) -> None:
        from dataclasses import replace

        from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

        from tap_cares.run_context import CollectionContext
        from tap_cares.tests.fakes import fake_config

        monkeypatch.setattr(mod, "run_refresh", lambda **kw: pytest.fail("ran"))
        settings = {"cvss_overwrite_sources": [CSAF], "cvss_source_precedence": ["CNA", CSAF], "csaf_vex_max_concurrent_requests": 1, **GRID_ON}
        config = replace(fake_config(), settings=settings)
        ctx = CollectionContext(config, collector_class=mod.VulnMosaicRefreshCollector, registry_key="vuln_mosaic:refresh", run=None)
        with pytest.raises(mod.CvssSourceRefusedError, match="csaf_vex source is not enabled"):
            mod.VulnMosaicRefreshCollector(config).run(ctx)

    def test_self_test_reports_it_misconfigured(self) -> None:
        from dataclasses import replace

        from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

        from tap_cares.tests.fakes import fake_config

        settings = {"cvss_overwrite_sources": [CSAF], "cvss_source_precedence": ["CNA", CSAF], "csaf_vex_max_concurrent_requests": 1, **GRID_ON}
        result = mod.VulnMosaicRefreshCollector.self_test(replace(fake_config(), settings=settings))
        failed = [c for c in result.checks if c.code == "CVSS_SOURCE_NOT_CONFIGURED"]
        assert failed and CSAF in failed[0].message


@pytest.mark.spec("req-vuln-mosaic-enrich-20")
def test_the_schema_accepts_a_publisher_and_still_refuses_anything_else() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector as cls

    from tap_cares.run_configuration import check_declaration, validation_errors

    assert cls.CONFIG_SCHEMA_VERSION == 6  # raised since: max_nodes_per_run (-22), the grid choices (-23), the sources (run-policy-1)
    declaration = check_declaration(cls)
    base = {"cvss_overwrite_sources": [], "csaf_vex_max_concurrent_requests": 1, **GRID_ON}
    assert not validation_errors(declaration, {**base, "cvss_source_precedence": list(DEFAULT_ORDER)})
    assert not validation_errors(declaration, {**base, "cvss_source_precedence": ["CNA", CSAF]})
    for bad in (["CSAF:"], ["CSAF: x"], [f"csaf:{NS}"], ["EXAMPLE"], ["cna"], [CSAF, CSAF], ["CNA\n"], [f"{CSAF}\n"], [" CNA"]):
        assert validation_errors(declaration, {**base, "cvss_source_precedence": bad}), bad
