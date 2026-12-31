"""A CNA's own rating is kept, and where the CVSS score comes from is configured (VM-2, Issue# 61 - vuln-mosaic-tap).

req-vuln-mosaic-ratings: the CNA's non-CVSS "other" metric becomes compliance_core's issuer rating node, verbatim.
req-vuln-mosaic-enrich-13..15: ``cvss_source_precedence`` picks the CVSS source, is required (run configuration v2
refuses v1), and must agree with ``cvss_overwrite_sources``. Every vendor, URL and CVE id here is invented, in the
issue's scenario.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from tap_plugin.vuln_mosaic import ratings
from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
from tap_plugin.vuln_mosaic.enrich import FIELDS, facts_for, plan_patch, precedence_conflicts
from tap_plugin.vuln_mosaic.lookup import FOUND
from tap_plugin.vuln_mosaic.records import CnaRating, extract_record
from tap_plugin.vuln_mosaic.settings import parse_settings
from tap_plugin.vuln_mosaic.store import RecordStore

CVE = "CVE-2099-0004"
ORG = "00000000-0000-4000-8000-000000000004"
POLICY = "https://vendor.example.com/security-policy"
CHECKED = "2099-01-01T00:00:00Z"
CNA_VECTOR = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
ADP_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
NVD_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
RATING = {"other": {"type": POLICY, "content": {"text": "Low"}}}


@pytest.fixture
def home(data_home):
    return data_home


def _record(cna_metrics: list | None = None, adp_metrics: list | None = None, org: str | None = ORG, state: str = "PUBLISHED") -> dict:
    cna: dict = {"providerMetadata": {"orgId": org, "shortName": "examplevendor"} if org else {"shortName": "examplevendor"}}
    if cna_metrics is not None:
        cna["metrics"] = cna_metrics
    containers: dict = {"cna": cna}
    if adp_metrics is not None:
        containers["adp"] = [{"providerMetadata": {"orgId": "a", "shortName": "CISA-ADP"}, "metrics": adp_metrics}]
    return {"cveMetadata": {"cveId": CVE, "state": state}, "containers": containers}


def _cvss(score: float, vector: str | None) -> dict:
    block = {"version": "3.1", "baseScore": score, "baseSeverity": "X"}
    if vector:
        block["vectorString"] = vector
    return {"cvssV3_1": block}


def _nvd(score: float = 5.5) -> dict:
    data = {"version": "3.1", "baseScore": score, "vectorString": NVD_VECTOR}
    return {"cve": {"id": CVE, "vulnStatus": "Analyzed", "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": data}]}}}


def _seed(home, source: str, state: str, record: dict) -> None:
    with RecordStore.open_writer(home, source) as store:
        store.put(CVE, state, None, json.dumps(record).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)


@pytest.mark.spec("req-vuln-mosaic-ratings-1")
class TestTheCnaRating:
    def test_the_policy_shape_is_kept_verbatim_with_its_scale(self) -> None:
        parsed = extract_record(_record([RATING]))
        assert parsed.cna_ratings == (CnaRating(ORG, "examplevendor", "Low", POLICY),)

    def test_the_second_shape_reads_content_other(self) -> None:
        metric = {"other": {"type": "unknown", "content": {"other": "moderate"}}}
        assert extract_record(_record([metric])).cna_ratings == (CnaRating(ORG, "examplevendor", "moderate", "unknown"),)

    def test_ssvc_and_wordless_metrics_are_not_ratings(self) -> None:
        ssvc = {"other": {"type": "ssvc", "content": {"text": "Track"}}}
        wordless = {"other": {"type": POLICY, "content": {"score": 3}}}
        assert extract_record(_record([ssvc, wordless, _cvss(3.1, CNA_VECTOR)])).cna_ratings == ()

    def test_no_org_id_no_rating_and_no_cna_none(self) -> None:
        assert extract_record(_record([RATING], org=None)).cna_ratings is None
        assert extract_record({"cveMetadata": {"cveId": CVE}, "containers": {}}).cna_ratings is None

    def test_the_facts_carry_it_beside_the_record_state(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _record([RATING]))
        facts = facts_for(CVE, home, precedence=("CNA",))
        assert facts.record_state == FOUND and facts.ratings == (CnaRating(ORG, "examplevendor", "Low", POLICY),)


@pytest.mark.spec("req-vuln-mosaic-enrich-13")
class TestPrecedence:
    def test_the_issue_scenario_the_configured_order_decides(self, home) -> None:
        """No CNA CVSS, an ADP 9.8: with CNA first the ADP still fills; with NVD before the ADP, NVD does."""
        _seed(home, "cvelist", "PUBLISHED", _record([RATING], [_cvss(9.8, ADP_VECTOR)]))
        _seed(home, "nvd", "Analyzed", _nvd())
        assert facts_for(CVE, home, precedence=("CNA", "CISA-ADP", "NVD")).values["cvss_source"] == "CISA-ADP"
        v = facts_for(CVE, home, precedence=("CNA", "NVD", "CISA-ADP")).values
        assert (v["cvss_source"], v["cvss_score"], v["cvss_vector"]) == ("NVD", 5.5, NVD_VECTOR)

    def test_a_partial_metric_never_shadows_a_whole_one_below_it(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _record([_cvss(3.1, None)], [_cvss(9.8, ADP_VECTOR)]))
        assert facts_for(CVE, home, precedence=("CNA", "CISA-ADP")).values["cvss_source"] == "CISA-ADP"

    def test_a_source_left_out_is_never_used(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _record([RATING], [_cvss(9.8, ADP_VECTOR)]))
        assert not {k for k in facts_for(CVE, home, precedence=("CNA",)).values if k.startswith("cvss")}

    def test_nvd_is_not_read_when_an_earlier_source_answers(self, home, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic import enrich

        # The record states a CWE, so NVD is not read for one either (req-vuln-mosaic-nvd-12 reads it only when the
        # record states none); with the CNA answering the score, nothing is left to read NVD for.
        record = _record([_cvss(3.1, CNA_VECTOR)])
        record["containers"]["cna"]["problemTypes"] = [{"descriptions": [{"lang": "en", "description": "CWE-79", "cweId": "CWE-79", "type": "CWE"}]}]
        _seed(home, "cvelist", "PUBLISHED", record)
        monkeypatch.setattr(enrich, "get_nvd", lambda *a, **k: pytest.fail("NVD read"))
        values = facts_for(CVE, home, precedence=("CNA", "NVD")).values
        assert values["cvss_source"] == "CNA" and values["cwes"] == ["CWE-79"]

    def test_a_rejected_record_adds_no_score_from_anywhere(self, home) -> None:
        _seed(home, "cvelist", "REJECTED", _record([_cvss(3.1, CNA_VECTOR)], state="REJECTED"))
        _seed(home, "nvd", "Analyzed", _nvd())
        assert not {k for k in facts_for(CVE, home, precedence=("NVD", "CNA")).values if k.startswith("cvss")}

    def test_an_unknown_source_is_refused_not_skipped(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _record())
        with pytest.raises(ValueError, match="EXAMPLE"):
            facts_for(CVE, home, precedence=("EXAMPLE",))

    def test_a_higher_ranked_source_replaces_a_listed_lower_one(self, home) -> None:
        """With NVD over CISA-ADP and CISA-ADP overwritable, a held ADP group moves to NVD's."""
        _seed(home, "cvelist", "PUBLISHED", _record([RATING], [_cvss(9.8, ADP_VECTOR)]))
        _seed(home, "nvd", "Analyzed", _nvd())
        held = {**dict.fromkeys(FIELDS), "cvss_score": "9.8", "cvss_vector": ADP_VECTOR, "cvss_version": "3.1", "cvss_source": "CISA-ADP"}
        patch = plan_patch(held, facts_for(CVE, home, precedence=("NVD", "CISA-ADP")).values, overwrite_sources=("CISA-ADP",))
        assert patch["cvss_source"] == "NVD" and patch["cvss_score"] == 5.5


@pytest.mark.spec("req-vuln-mosaic-enrich-14")
class TestPrecedenceAgreesWithOverwrite:
    def test_every_pair_whose_lower_is_unlisted_is_named(self) -> None:
        assert precedence_conflicts(("CNA", "NVD", "CISA-ADP"), ("CISA-ADP",)) == [("CNA", "NVD")]
        assert precedence_conflicts(("CNA", "NVD", "CISA-ADP"), ("NVD", "CISA-ADP")) == []
        assert precedence_conflicts(("CNA",), ()) == []

    def test_the_run_refuses_before_any_work_naming_the_pair(self, home, monkeypatch) -> None:
        from dataclasses import replace

        from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

        from tap_cares.run_context import CollectionContext
        from tap_cares.tests.fakes import fake_config

        monkeypatch.setattr(mod, "run_refresh", lambda **kw: pytest.fail("ran"))
        config = replace(fake_config(), settings={"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA", "CISA-ADP"], "csaf_vex_max_concurrent_requests": 1})
        ctx = CollectionContext(config, collector_class=mod.VulnMosaicRefreshCollector, registry_key="vuln_mosaic:refresh", run=None)
        with pytest.raises(mod.PrecedenceRefusedError, match="CNA is ranked over CISA-ADP, but CISA-ADP is not in cvss_overwrite_sources"):
            mod.VulnMosaicRefreshCollector(config).run(ctx)

    def test_self_test_reports_it_misconfigured(self) -> None:
        from dataclasses import replace

        from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

        from tap_cares.tests.fakes import fake_config

        config = replace(fake_config(), settings={"cvss_overwrite_sources": [], "cvss_source_precedence": ["NVD", "CNA"], "csaf_vex_max_concurrent_requests": 1})
        result = mod.VulnMosaicRefreshCollector.self_test(config)
        failed = [c for c in result.checks if c.code == "PRECEDENCE_DISAGREES_WITH_OVERWRITE"]
        assert failed and "NVD is ranked over CNA" in failed[0].message


@pytest.mark.spec("req-vuln-mosaic-enrich-15")
def test_a_version_1_configuration_is_refused_until_precedence_is_declared() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector as cls

    from tap_cares.run_configuration import SettingsInvalidError, check_declaration, migrate_settings, validation_errors

    declaration = check_declaration(cls)
    with pytest.raises(SettingsInvalidError, match="declare cvss_source_precedence"):
        migrate_settings(declaration, {"cvss_overwrite_sources": ["CNA"]}, 1)
    assert validation_errors(declaration, {"cvss_overwrite_sources": []})  # no default for it at version 2
    for bad in ([], ["CNA", "CNA"], ["EXAMPLE"], "CNA"):
        assert validation_errors(declaration, {"cvss_overwrite_sources": [], "cvss_source_precedence": bad}), bad


# --- the grid write ------------------------------------------------------------------------------


class Grid:
    """The grid's read path for vulnerability nodes and for this plugin's held ratings; writes are recorded."""

    def __init__(self, nodes, held=()):
        self.nodes, self.held, self.batches = nodes, list(held), []

    def execute(self, query, inputs):
        if ratings.RATING_TYPE in query:
            return {"rows": [r for r in sorted(self.held, key=lambda r: r["source_key"]) if r["source_key"] > inputs["after"]]}
        return {"rows": [n for n in sorted(self.nodes, key=lambda r: r["vuln_id"]) if n["vuln_id"] > inputs["after"]]}

    def batch(self, ops, **kw):
        self.batches.append(ops)
        return SimpleNamespace(success=True, results=[], errors=[])


def _node(vuln_id: str) -> dict:
    return {"eid": f"eid-{vuln_id}", "ver": 1, "vuln_id": vuln_id, **dict.fromkeys(FIELDS)}


def _held(key: str, rating: str = "Moderate") -> dict:
    return {"source_key": key, "issuer": "examplevendor", "rating": rating, "scale": POLICY, "cvss_score": None, "cvss_vector": None, "cvss_version": None}


def _facts_with(by_id: dict):
    def facts(vuln_id, _home, **_):
        state, rated = by_id.get(vuln_id, (None, None))
        return SimpleNamespace(values={}, record_state=state, ratings=rated)

    return facts


def _write(grid, facts, settings=None):
    return gridwrite.enrich_grid(
        parse_settings(settings or {}), None, execute=grid.execute, batch=grid.batch, facts=facts,
        overwrite_sources=(), precedence=("CNA",),
    )  # fmt: skip


@pytest.mark.spec("req-vuln-mosaic-ratings-2")
class TestTheGridWrite:
    def test_a_rating_becomes_a_node_and_an_edge_to_the_held_vulnerability(self) -> None:
        out = _write(Grid([_node(CVE)]), _facts_with({CVE: (FOUND, (CnaRating(ORG, "examplevendor", "Low", POLICY),))}))
        assert out.ratings_current == 1 and len(out.grift_nodes) == 1 and len(out.grift_edges) == 1
        node, edge = out.grift_nodes[0]["node"], out.grift_edges[0]["edge"]
        assert (node["source"], node["source_key"], node["issuer"], node["rating"], node["scale"], node["state"]) == (
            "vuln_mosaic", f"cna:{ORG}:{CVE}#{POLICY}", "examplevendor", "Low", POLICY, "current",
        )  # fmt: skip
        assert edge["to_key"] == {"entity_type": ratings.VULNERABILITY_TYPE, "key": {"vuln_id": CVE}}
        assert edge["from_ref"] == out.grift_nodes[0]["entity"]["ref"] and edge["edge_type"] == ratings.RATES

    def test_only_compliance_vulnerabilities_are_rated(self) -> None:
        settings = {"grid": {"vulnerability_types": ["example__vuln"]}}
        out = _write(Grid([_node(CVE)]), _facts_with({CVE: (FOUND, (CnaRating(ORG, "x", "Low", None),))}), settings)
        assert out.grift_nodes == []

    def test_two_scales_keep_two_ratings_and_one_scale_keeps_its_first_and_says_so(self) -> None:
        """Codex on PR# 68 - vuln-mosaic-tap: a second rating on another scale was dropped behind the first's key."""
        other_scale = "https://vendor.example.com/another-policy"
        both = (CnaRating(ORG, "examplevendor", "Low", POLICY), CnaRating(ORG, "examplevendor", "P3", other_scale))
        out = _write(Grid([_node(CVE)]), _facts_with({CVE: (FOUND, both)}))
        assert {(n["node"]["rating"], n["node"]["source_key"]) for n in out.grift_nodes} == {
            ("Low", f"cna:{ORG}:{CVE}#{POLICY}"),
            ("P3", f"cna:{ORG}:{CVE}#{other_scale}"),
        }
        clash = (CnaRating(ORG, "examplevendor", "Low", POLICY), CnaRating(ORG, "examplevendor", "High", POLICY))
        out = _write(Grid([_node(CVE)]), _facts_with({CVE: (FOUND, clash)}))
        assert [n["node"]["rating"] for n in out.grift_nodes] == ["Low"]
        assert any("more than one rating on scale" in p and "'High' is not" in p for p in out.problems)

    def test_the_key_gives_back_its_cve_whatever_the_scale_holds(self) -> None:
        for scale in (POLICY, None, "a:b#c"):
            assert ratings.cve_of(ratings.cna_key(ORG, CVE, scale)) == CVE

    def test_a_long_rating_is_written_whole(self) -> None:
        """No assumed vendor length (Q91): compliance_core stores the issuer's words unbounded, so nothing is cut."""
        long = CnaRating(ORG, "x" * 4000, "L" * 8192, "https://vendor.example.com/" + "p" * 4000)
        node = _write(Grid([_node(CVE)]), _facts_with({CVE: (FOUND, (long,))})).grift_nodes[0]["node"]
        assert (node["rating"], node["issuer"], node["scale"]) == (long.rating, long.issuer, long.scale)
        assert len(node["name"]) == ratings.NAME_BOUND


@pytest.mark.spec("req-vuln-mosaic-ratings-3")
class TestWithdrawal:
    def test_a_rating_the_record_no_longer_carries_is_resent_withdrawn(self) -> None:
        key = f"cna:{ORG}:{CVE}#{POLICY}"
        out = _write(Grid([_node(CVE)], held=[_held(key)]), _facts_with({CVE: (FOUND, ())}))
        assert out.ratings_withdrawn == 1
        node = out.grift_nodes[0]["node"]
        assert (node["source_key"], node["state"], node["rating"]) == (key, "withdrawn", "Moderate")

    def test_a_rating_still_published_is_resent_current_not_withdrawn(self) -> None:
        key = f"cna:{ORG}:{CVE}#{POLICY}"
        out = _write(Grid([_node(CVE)], held=[_held(key)]), _facts_with({CVE: (FOUND, (CnaRating(ORG, "examplevendor", "Low", POLICY),))}))
        assert (out.ratings_current, out.ratings_withdrawn) == (1, 0)

    def test_an_unread_cve_and_another_producers_key_are_left_alone(self) -> None:
        other = "CVE-2099-0005"
        held = [_held(f"cna:{ORG}:{other}#{POLICY}"), _held(f"csaf:https://alas.aws.amazon.com:{CVE}")]
        out = _write(Grid([_node(CVE), _node(other)], held=held), _facts_with({CVE: (FOUND, ())}))  # other: never read
        assert out.grift_nodes == []

    @pytest.mark.spec("req-vuln-mosaic-enrich-22")
    def test_the_held_ratings_read_bound_is_warned_not_silent(self, monkeypatch) -> None:
        keys = [f"cna:{ORG}:{CVE}#{POLICY}", f"cna:{ORG}:{CVE}#other"]
        monkeypatch.setattr(gridwrite, "PAGE", 1)
        monkeypatch.setattr(gridwrite, "MAX_ROWS", 2)  # exactly the ratings held: whether more exist is not known
        out = _write(Grid([_node(CVE)], held=[_held(k) for k in keys]), _facts_with({CVE: (FOUND, ())}))
        assert out.ratings_withdrawn == 2, "the ratings that were read are still withdrawn"
        assert any("ratings after" in p and "may not have been read" in p for p in out.problems), out.problems
        monkeypatch.setattr(gridwrite, "MAX_ROWS", 100)
        quiet = _write(Grid([_node(CVE)], held=[_held(k) for k in keys]), _facts_with({CVE: (FOUND, ())}))
        assert quiet.ratings_withdrawn == 2 and not any("may not have been read" in p for p in quiet.problems)

    @pytest.mark.spec("req-vuln-mosaic-ratings-7")
    def test_a_held_ratings_read_that_stopped_early_skips_nothing_and_says_so(self, monkeypatch) -> None:
        """0.14 line: the held ratings are read up to a bound. Read whole, a rating the grid holds as planned, with
        its edge, is not sent again (VM-22); read in part, nothing is skipped, every rating is sent, and the run
        says so."""

        class Linked(Grid):
            def execute(self, query, inputs):
                if "-[e:" in query:  # the edge read: every held rating has its edge
                    return {"rows": [{"source_key": r["source_key"]} for r in self.held]}
                return super().execute(query, inputs)

        key = f"cna:{ORG}:{CVE}#{POLICY}"
        facts = _facts_with({CVE: (FOUND, (CnaRating(ORG, "examplevendor", "Low", POLICY),))})
        whole = _write(Linked([_node(CVE)], held=[_held(key, "Low")]), facts)
        assert (whole.ratings_current, whole.ratings_unchanged, whole.grift_nodes) == (0, 1, [])
        monkeypatch.setattr(gridwrite, "PAGE", 1)
        monkeypatch.setattr(gridwrite, "MAX_ROWS", 1)  # exactly the rating held: whether more exist is not known
        part = _write(Linked([_node(CVE)], held=[_held(key, "Low")]), facts)
        assert (part.ratings_current, part.ratings_unchanged, len(part.grift_nodes)) == (1, 0, 1)
        assert any("no CNA rating is skipped as unchanged and every one is sent" in p for p in part.problems), part.problems

    def test_an_unreadable_held_list_withdraws_nothing(self) -> None:
        grid = Grid([_node(CVE)])

        def execute(query, inputs):
            if ratings.RATING_TYPE in query:
                raise RuntimeError("grid down")
            return grid.execute(query, inputs)

        out = gridwrite.enrich_grid(
            parse_settings({}), None, execute=execute, batch=grid.batch, facts=_facts_with({CVE: (FOUND, ())}),
            overwrite_sources=(), precedence=("CNA",),
        )  # fmt: skip
        assert out.grift_nodes == [] and any("none was withdrawn" in p for p in out.problems)


@pytest.mark.spec("req-vuln-mosaic-ratings-4")
class TestOneSharedShape:
    def test_an_issuers_own_cvss_rides_on_its_rating(self) -> None:
        rating = ratings.Rating(f"alas:{CVE}", CVE, "Amazon Linux", "Important", "https://alas.example.com/faqs.html",
                                cvss_score=6.5, cvss_vector=ADP_VECTOR, cvss_version="3.1")  # fmt: skip
        node, _ = ratings.envelopes(rating, "r0")
        assert (node["node"]["cvss_score"], node["node"]["cvss_version"]) == (6.5, "3.1")
        assert node["entity"]["entity_type"] == ratings.RATING_TYPE


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-ratings-5")
class TestTheCollectorSubmitsOnce:
    def _run(self, monkeypatch, home, enrich, errors=()):
        from dataclasses import replace

        from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
        from tap_plugin.vuln_mosaic.outcome import RunReport

        from tap_cares.run_context import CollectionContext
        from tap_cares.run_report import seal
        from tap_cares.tests.fakes import fake_config

        from .test_vuln_mosaic_refresh import replay

        report = RunReport(enrich=enrich)
        monkeypatch.setattr(mod, "run_refresh", lambda **kw: replay(report, kw))
        config = replace(fake_config(), settings={"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1})
        ctx = CollectionContext(config, collector_class=mod.VulnMosaicRefreshCollector, registry_key="vuln_mosaic:refresh", run=None)
        submitted: list = []
        monkeypatch.setattr(ctx, "submit_grift", lambda doc, **kw: submitted.append((doc, kw)) or SimpleNamespace(errors=list(errors)))
        settings = {"sources": {name: {"enabled": False} for name in ("cvelist", "kev", "epss")}}
        (home / "settings.json").write_text(json.dumps(settings))
        mod.VulnMosaicRefreshCollector(config).run(ctx)
        return submitted, seal(ctx.report, raised=False)

    def test_one_batch_with_every_gathered_node(self, home, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic.outcome import EnrichResult

        from tap_plugin.vuln_mosaic import vex_delta

        enrich = EnrichResult()
        for n in range(3):
            node, edge = ratings.envelopes(ratings.Rating(f"cna:{ORG}:CVE-2099-000{n}", f"CVE-2099-000{n}", "x", "Low", None), f"r{n}")
            enrich.grift_nodes.append(node)
            enrich.grift_edges.append(edge)
        # One source's claims are one document (VM-22: a document per source).
        enrich.batches.append((gridwrite.CNA_RATINGS, vex_delta.claims_of([*enrich.grift_nodes, *enrich.grift_edges])))
        submitted, sealed = self._run(monkeypatch, home, enrich)
        assert len(submitted) == 1 and submitted[0][1] == {"on_rejection": "return"}
        batch = submitted[0][0]["batches"]
        assert len(batch) == 1 and len(batch[0]["nodes"]) == 3 and len(batch[0]["edges"]) == 3
        assert {"kind": "grid", "key": "statements", "status": "complete"} in sealed.report["scopes"]

    def test_nothing_gathered_submits_nothing(self, home, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic.outcome import EnrichResult

        submitted, sealed = self._run(monkeypatch, home, EnrichResult())
        assert submitted == [] and {"kind": "grid", "key": "statements", "status": "complete"} in sealed.report["scopes"]

    def test_a_refused_batch_fails_its_scope_and_the_patches_stand(self, home, monkeypatch) -> None:
        from tap_plugin.vuln_mosaic.outcome import EnrichResult

        enrich = EnrichResult(patched=2)
        node, edge = ratings.envelopes(ratings.Rating(f"cna:{ORG}:{CVE}", CVE, "x", "Low", None), "r0")
        enrich.grift_nodes.append(node)
        enrich.grift_edges.append(edge)
        from tap_plugin.vuln_mosaic import vex_delta

        enrich.batches.append((gridwrite.CNA_RATINGS, vex_delta.claims_of([node, edge])))
        _, sealed = self._run(monkeypatch, home, enrich, errors=[SimpleNamespace(message="refused")])
        scopes = {(s["key"], s["status"]) for s in sealed.report["scopes"]}
        assert ("enrich", "complete") in scopes and ("statements", "failed") in scopes


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-ratings-6")
def test_the_batch_lands_on_a_real_grid_and_a_rerun_keeps_one_node() -> None:
    """End to end through grift_import, with compliance_core 0.9.5 installed as the declared dependency."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class, list_entity_types
    from tap_grid.services import create_node

    assert ratings.RATING_TYPE in set(list_entity_types()), "compliance_core >= 0.9.5 is a declared dependency"
    assert create_node(ratings.VULNERABILITY_TYPE, {"vuln_id": CVE}).success
    key = f"cna:{ORG}:{CVE}"
    for rating, state in (("Low", "current"), ("Moderate", "current"), ("Moderate", "withdrawn")):
        node, edge = ratings.envelopes(ratings.Rating(key, CVE, "examplevendor", rating, POLICY, state=state), "r0")
        result = grift_import(statements_document([node], [edge]))
        assert result.success, result.errors
    rows = get_model_class(ratings.RATING_TYPE).objects.live()
    assert [(r.rating, r.state) for r in rows] == [("Moderate", "withdrawn")]
    vuln = get_model_class(ratings.VULNERABILITY_TYPE).objects.get(vuln_id=CVE)
    rates = Edge.objects.live().filter(from_entity=rows.get().entity, edge_type=ratings.RATES)
    assert [e.to_entity_id for e in rates] == [vuln.entity_id]
