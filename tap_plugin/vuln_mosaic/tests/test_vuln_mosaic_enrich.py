"""Filling unobserved facts on vulnerability nodes from the local datasets (req-vuln-mosaic-enrich)."""

from __future__ import annotations

import importlib
import json
from types import SimpleNamespace

import pytest

from tap_plugin.vuln_mosaic import enrich as enrich_mod
from tap_plugin.vuln_mosaic import refresh as refresh_mod
from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
from tap_plugin.vuln_mosaic.enrich import FIELDS, facts_for, plan_patch
from tap_plugin.vuln_mosaic.outcome import EnrichResult
from tap_plugin.vuln_mosaic.settings import SettingsError, parse_settings
from tap_plugin.vuln_mosaic.store import RecordStore

from .conftest import GRID_ON, LOG4SHELL, FakeOpener, as_submit, fetcher_for, run_settings
from .test_vuln_mosaic_panel import seed

#: The order the code applied before cvss_source_precedence was configurable (req-vuln-mosaic-enrich-13).
LEGACY_ORDER = ("CNA", "CISA-ADP", "NVD")

EMPTY = {name: None for name in FIELDS}
TOCTOU = "GHSA-fmf4-pr35-46c2"


@pytest.fixture
def home(data_home):
    """The plugin's data directory: the seeded KEV and EPSS builds stage through core, which stages only there."""
    return data_home


# --- what the datasets say ---------------------------------------------------------------------


def test_facts_for_a_cve_carry_record_kev_and_epss(home) -> None:  # enrich-1
    seed(home)
    v = facts_for(LOG4SHELL, home, precedence=LEGACY_ORDER).values
    assert v["cvss_score"] == 10.0 and v["cvss_version"] == "3.1" and v["cvss_source"] == "CISA-ADP"
    assert v["cvss_vector"].startswith("CVSS:3.1/") and v["cwes"] == ["CWE-502", "CWE-400", "CWE-20"]
    assert (v["ssvc_exploitation"], v["ssvc_automatable"], v["ssvc_technical_impact"]) == ("active", "yes", "total")
    assert v["kev"] is True and v["kev_catalog_version"] == "2026.10.15" and v["kev_added"] == "2021-12-10"
    assert v["kev_due_date"] == "2021-12-24" and v["kev_ransomware_use"] == "Known"
    assert (v["epss_score"], v["epss_percentile"], v["epss_date"]) == (0.97, 0.99, "2026-10-16")
    assert v["record_url"] == f"https://cveawg.mitre.org/api/cve/{LOG4SHELL}"
    assert v["title"] and v["description"] and v["published_at"].startswith("2021-12-10")
    assert set(v) <= set(FIELDS)


def test_nothing_held_means_no_facts(home) -> None:  # enrich-1
    assert facts_for(LOG4SHELL, home, precedence=LEGACY_ORDER).values == {}
    assert facts_for("not an id", home, precedence=LEGACY_ORDER).values == {}


def test_a_stale_or_unchecked_kev_and_epss_say_nothing(home) -> None:  # enrich-3
    seed(home, checked="2020-01-01T00:00:00Z")  # far past the three-day limit
    v = facts_for(LOG4SHELL, home, precedence=LEGACY_ORDER).values
    assert "kev" not in v and "epss_score" not in v and v["cvss_score"] == 10.0, "the record itself still counts"


def test_not_listed_is_a_fact_only_from_a_fresh_catalog(home) -> None:  # enrich-3
    seed(home, cve_id="CVE-2022-0001")
    v = facts_for("CVE-2022-0001", home, precedence=LEGACY_ORDER).values
    assert v["kev"] is True  # the seed lists its own id; use a different id for not-listed
    other = facts_for(LOG4SHELL, home, precedence=LEGACY_ORDER).values  # held nowhere: no record, but the catalogs are fresh
    assert other["kev"] is False and other["kev_catalog_version"] == "2026.10.15" and "kev_added" not in other


def test_a_rejected_record_adds_nothing(home) -> None:  # enrich-4
    with RecordStore.open_writer(home, "cvelist") as store:
        store.put(LOG4SHELL, "REJECTED", None, b"{}")
        store.set_facts(as_of="2099-01-01T00:00:00Z", checked_at="2099-01-01T00:00:00Z", source_version="x", fetched_at="2099-01-01T00:00:00Z")
    assert "cvss_score" not in facts_for(LOG4SHELL, home, precedence=LEGACY_ORDER).values


def _advisory(**over) -> bytes:
    record = {
        "id": TOCTOU, "summary": "A summary", "details": "The details.", "published": "2026-09-01T00:00:00Z",
        "modified": "2026-09-02T00:00:00Z", "aliases": [],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"cwe_ids": ["CWE-506"], "github_reviewed": True}, **over,
    }
    return json.dumps(record).encode()


def _seed_ghsa(home, state="PUBLISHED", raw=None) -> None:
    with RecordStore.open_writer(home, "ghsa") as store:
        store.put(TOCTOU, state, None, raw or _advisory())
        store.set_facts(as_of="2099-01-01T00:00:00Z", checked_at="2099-01-01T00:00:00Z", source_version="x", fetched_at="2099-01-01T00:00:00Z")


def test_facts_for_a_ghsa_only_node(home) -> None:  # enrich-1
    _seed_ghsa(home)
    v = facts_for(TOCTOU, home, precedence=LEGACY_ORDER).values
    assert v["cwes"] == ["CWE-506"] and v["cvss_score"] == 9.8 and v["cvss_source"] == "GitHub advisory"
    assert v["title"] == "A summary" and v["record_url"] == f"https://github.com/advisories/{TOCTOU}"
    assert "kev" not in v and "epss_score" not in v, "KEV and EPSS are keyed by CVE id"


def test_a_withdrawn_advisory_adds_nothing(home) -> None:  # enrich-4
    _seed_ghsa(home, state="WITHDRAWN", raw=_advisory(withdrawn="2026-09-03T00:00:00Z"))
    assert facts_for(TOCTOU, home, precedence=LEGACY_ORDER).values == {}


def test_a_v4_only_advisory_leaves_the_score_unwritten(home) -> None:  # enrich-1: never a guessed number
    _seed_ghsa(home, raw=_advisory(severity=[{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]))
    v = facts_for(TOCTOU, home, precedence=LEGACY_ORDER).values
    assert "cvss_score" not in v and v["cwes"] == ["CWE-506"]


# --- what may be written -----------------------------------------------------------------------


FACTS = {
    "title": "T", "description": "D", "cwes": ["CWE-79"], "cvss_score": 7.5, "cvss_vector": "V", "cvss_version": "3.1",
    "cvss_source": "CNA", "kev": True, "kev_catalog_version": "2026.10.15", "kev_added": "2026-01-01",
    "epss_score": 0.5, "epss_percentile": 0.9, "epss_date": "2026-10-16", "record_url": "U",
}  # fmt: skip


def test_a_partly_filled_group_is_never_rolled_back_or_clobbered() -> None:  # enrich-3
    newer_kev = {**EMPTY, "kev": None, "kev_catalog_version": "2027.01.01"}
    assert not {k for k in plan_patch(newer_kev, FACTS) if k.startswith("kev")}, "stamped newer than our catalog"
    sibling = {**EMPTY, "kev": None, "kev_added": "2021-12-10"}
    assert not {k for k in plan_patch(sibling, FACTS) if k.startswith("kev")}, "part of a group, no stamp: another writer's"
    newer_epss = {**EMPTY, "epss_score": None, "epss_date": "2027-01-01"}
    assert not {k for k in plan_patch(newer_epss, FACTS) if k.startswith("epss")}
    older_epss = {**EMPTY, "epss_score": None, "epss_date": "2026-01-01"}
    assert plan_patch(older_epss, FACTS)["epss_score"] == 0.5, "stamped older: ours moves it forward"


def test_an_unobserved_node_gets_everything(home) -> None:  # enrich-2
    assert plan_patch(EMPTY, FACTS) == FACTS


def test_what_the_node_has_is_never_overwritten(home) -> None:  # enrich-2
    current = {**EMPTY, "title": "scanner title", "cwes": ["CWE-1"], "record_url": "theirs"}
    patch = plan_patch(current, FACTS)
    assert "title" not in patch and "cwes" not in patch and "record_url" not in patch
    assert patch["description"] == "D", "a missing fact is filled"


def test_an_empty_cwe_list_is_unobserved_and_filled() -> None:  # enrich-2, VM-24
    assert plan_patch({**EMPTY, "cwes": []}, FACTS)["cwes"] == ["CWE-79"]
    assert "cwes" not in plan_patch(EMPTY, {**FACTS, "cwes": []}), "an empty list is never written"


def test_the_cvss_group_is_written_whole_or_not_at_all() -> None:  # enrich-2
    assert "cvss_score" not in plan_patch({**EMPTY, "cvss_source": "Vendor"}, FACTS)
    assert "cvss_vector" not in plan_patch({**EMPTY, "cvss_score": 5.0}, FACTS)
    group = {k: plan_patch(EMPTY, FACTS)[k] for k in ("cvss_score", "cvss_vector", "cvss_version", "cvss_source")}
    assert group == {"cvss_score": 7.5, "cvss_vector": "V", "cvss_version": "3.1", "cvss_source": "CNA"}


QUALYS = {**dict.fromkeys(FIELDS), "cvss_score": 5.0, "cvss_vector": "Q", "cvss_version": "3", "cvss_source": "Qualys knowledge base"}
LISTED = ("Qualys knowledge base", "CNA", "CISA-ADP")
OURS = {k: FACTS[k] for k in ("cvss_score", "cvss_vector", "cvss_version", "cvss_source")}


@pytest.mark.spec("req-vuln-mosaic-enrich-8")
def test_a_listed_source_is_overwritten_with_our_whole_group() -> None:
    patch = plan_patch(QUALYS, FACTS, overwrite_sources=LISTED)
    assert {k: patch[k] for k in OURS} == OURS


@pytest.mark.spec("req-vuln-mosaic-enrich-8")
def test_an_unlisted_source_is_left_and_empty_list_is_fill_only() -> None:
    assert not {k for k in plan_patch(QUALYS, FACTS, overwrite_sources=("CNA",)) if k.startswith("cvss")}
    assert not {k for k in plan_patch(QUALYS, FACTS, overwrite_sources=()) if k.startswith("cvss")}
    assert not {k for k in plan_patch(QUALYS, FACTS) if k.startswith("cvss")}, "the pure default is fill-only"


@pytest.mark.spec("req-vuln-mosaic-enrich-8")
def test_the_match_is_exact_and_case_sensitive() -> None:
    for near in ("qualys knowledge base", "Qualys knowledge base ", "Qualys"):
        held = {**QUALYS, "cvss_source": near}
        assert not {k for k in plan_patch(held, FACTS, overwrite_sources=LISTED) if k.startswith("cvss")}, near


@pytest.mark.spec("req-vuln-mosaic-enrich-8")
def test_our_own_earlier_score_is_refreshed_and_an_identical_one_is_not_rewritten() -> None:
    older = {**QUALYS, "cvss_score": 9.8, "cvss_vector": "OLD", "cvss_version": "3.0", "cvss_source": "CNA"}
    patch = plan_patch(older, FACTS, overwrite_sources=LISTED)
    assert {k: patch[k] for k in OURS} == OURS
    same = {**QUALYS, **OURS}
    assert not {k for k in plan_patch(same, FACTS, overwrite_sources=LISTED) if k.startswith("cvss")}
    adp = {**QUALYS, "cvss_source": "CISA-ADP"}
    assert plan_patch(adp, FACTS, overwrite_sources=LISTED)["cvss_source"] == "CNA", "the record's primary metric wins"


@pytest.mark.spec("req-vuln-mosaic-enrich-8")
def test_ours_wins_whatever_its_version() -> None:
    v4 = {**FACTS, "cvss_version": "4.0", "cvss_vector": "CVSS:4.0/AV:N", "cvss_score": 9.3}
    assert plan_patch(QUALYS, v4, overwrite_sources=LISTED)["cvss_version"] == "4.0"
    v2 = {**FACTS, "cvss_version": "2.0", "cvss_vector": "AV:N/AC:L", "cvss_score": 6.8}
    assert plan_patch(QUALYS, v2, overwrite_sources=LISTED)["cvss_version"] == "2.0"


@pytest.mark.spec("req-vuln-mosaic-enrich-9")
def test_with_no_whole_metric_of_ours_the_listed_score_stays() -> None:
    no_score = {k: v for k, v in FACTS.items() if not k.startswith("cvss")}
    assert not {k for k in plan_patch(QUALYS, no_score, overwrite_sources=LISTED) if k.startswith("cvss")}
    no_vector = {k: v for k, v in FACTS.items() if k != "cvss_vector"}
    assert not {k for k in plan_patch(QUALYS, no_vector, overwrite_sources=LISTED) if k.startswith("cvss")}


@pytest.mark.spec("req-vuln-mosaic-enrich-8")
def test_the_grid_write_carries_the_overwrite(home) -> None:
    grid = Grid([_row(1, **{k: QUALYS[k] for k in OURS})])
    facts = lambda _id, _home, **_: SimpleNamespace(values=dict(OURS), record_state=None, ratings=None)  # noqa: E731
    out = run_write(grid, home, facts=facts, overwrite=LISTED)
    assert out.patched == 1
    (ops, _), = grid.batches
    assert {k: ops[0].payload[k] for k in OURS} == OURS
    untouched = Grid([_row(1, **{k: QUALYS[k] for k in OURS})])
    assert run_write(untouched, home, facts=facts).patched == 0 and untouched.batches == []


def test_kev_versions_compare_as_numbers_not_as_text() -> None:  # enrich-3
    held = {**EMPTY, "kev": True, "kev_catalog_version": "2026.9.1"}
    newer = {**FACTS, "kev_catalog_version": "2026.10.15"}
    assert plan_patch(held, newer)["kev_catalog_version"] == "2026.10.15", "10 is above 9 although '10' sorts below '9'"
    held = {**EMPTY, "kev": True, "kev_catalog_version": "2026.10.15"}
    assert "kev" not in plan_patch(held, {**FACTS, "kev_catalog_version": "2026.9.1"})
    assert "kev" not in plan_patch({**held, "kev_catalog_version": "weird"}, FACTS), "an unorderable stamp moves nothing"


def test_a_cvss_metric_without_a_vector_writes_no_cvss_at_all() -> None:  # enrich-2
    partial = {"cvss_score": 7.5, "cvss_version": "3.1", "cvss_source": "CNA"}
    assert not {k for k in plan_patch(EMPTY, partial) if k.startswith("cvss")}


def test_kev_is_rewritten_only_for_a_newer_catalog() -> None:  # enrich-3
    held = {**EMPTY, "kev": True, "kev_catalog_version": "2026.10.15", "kev_added": "2026-01-01"}
    assert not {k for k in plan_patch(held, FACTS) if k.startswith("kev")}, "the same catalog: nothing to say"
    older = {**held, "kev_catalog_version": "2026.09.01", "kev": False}
    assert plan_patch(older, FACTS)["kev"] is True, "a newer catalog corrects an older answer"
    newer = {**held, "kev_catalog_version": "2026.11.01", "kev": False}
    assert "kev" not in plan_patch(newer, FACTS), "never move a node back to an older catalog"
    unversioned = {**EMPTY, "kev": False}
    assert "kev" not in plan_patch(unversioned, FACTS), "a value with no catalog version is another writer's"


def test_delisting_withdraws_the_old_kev_details() -> None:  # enrich-3
    held = {**EMPTY, "kev": True, "kev_catalog_version": "2026.09.01", "kev_added": "2020-01-01", "kev_due_date": "2020-02-01"}
    patch = plan_patch(held, {"kev": False, "kev_catalog_version": "2026.10.15"})
    assert patch["kev"] is False and patch["kev_added"] is None and patch["kev_due_date"] is None
    assert patch["kev_catalog_version"] == "2026.10.15"


def test_a_newer_listing_without_a_detail_clears_the_old_one() -> None:  # enrich-3
    held = {**EMPTY, "kev": True, "kev_catalog_version": "2026.09.01", "kev_due_date": "2020-02-01", "kev_required_action": "old"}
    facts = {"kev": True, "kev_catalog_version": "2026.10.15", "kev_added": "2026-01-01"}
    patch = plan_patch(held, facts)
    assert patch["kev_due_date"] is None and patch["kev_required_action"] is None and patch["kev_added"] == "2026-01-01"


def test_epss_is_rewritten_only_for_a_newer_day() -> None:  # enrich-3
    held = {**EMPTY, "epss_score": 0.1, "epss_percentile": 0.2, "epss_date": "2026-10-16"}
    assert not {k for k in plan_patch(held, FACTS) if k.startswith("epss")}, "same day: nothing to say"
    assert plan_patch({**held, "epss_date": "2026-10-01"}, FACTS)["epss_score"] == 0.5
    assert "epss_score" not in plan_patch({**held, "epss_date": "2026-10-30"}, FACTS)
    assert "epss_score" not in plan_patch({**EMPTY, "epss_score": 0.3}, FACTS), "undated: another writer's"


def test_a_node_that_already_has_it_all_needs_no_patch() -> None:  # enrich-2
    assert plan_patch(dict(FACTS), FACTS) == {}


# --- writing to the grid -----------------------------------------------------------------------


def _row(n: int, vuln_id: str | None = None, **over) -> dict:
    return {"eid": f"eid-{n}", "ver": 1, "vuln_id": vuln_id or f"CVE-2026-{n:05d}", **EMPTY, **over}


class Grid:
    """A stand-in for the grid's read and write paths."""

    def __init__(self, rows, fail_eids=()):
        self.rows, self.fail, self.batches = rows, set(fail_eids), []

    def execute(self, query, inputs):
        if "v.entity_id > $eid" not in query:
            # The write phase's reads of held statements and ratings: this grid holds none. Answering them with
            # vulnerability rows would be a full page with no key to go on from, which is now named as a stall.
            return {"rows": []}
        window = [r for r in sorted(self.rows, key=lambda r: r["vuln_id"]) if r["vuln_id"] > inputs["after"]]
        return {"rows": window[: gridwrite.PAGE]}

    def batch(self, ops, **kw):
        self.batches.append((ops, kw))
        bad = [i for i, op in enumerate(ops) if op.target in self.fail]
        results = [SimpleNamespace(success=i not in bad, errors=[SimpleNamespace(message="entity_version_conflict")] if i in bad else []) for i in range(len(ops))]
        return SimpleNamespace(success=not bad, results=results, errors=[])


def _facts(_id, _home, **_):
    return SimpleNamespace(values={"cwes": ["CWE-506"], "title": "T"}, record_state=None, ratings=None)


def run_write(grid, home, settings=None, facts=_facts, overwrite=(), limit=None):
    return gridwrite.enrich_grid(
        run_settings(settings or {}), home, execute=grid.execute, submit=as_submit(grid.batch), facts=facts, overwrite_sources=overwrite,
        precedence=LEGACY_ORDER, max_nodes_per_run=limit,
    )


@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_only_nodes_with_something_to_add_are_patched_with_their_version(home) -> None:  # enrich-5
    grid = Grid([_row(1), _row(2, ver=7, title="kept", cwes=["CWE-1"])])
    out = run_write(grid, home)
    ops = [op for batch, _ in grid.batches for op in batch]
    assert len(ops) == 1, "an update of the one node; a node with nothing to add is not touched"
    assert ops[0].target == "eid-1" and ops[0].entity_expected_version == 1
    assert ops[0].entity_type == "compliance_core__compliance_vulnerability"
    assert ops[0].payload == {"cwes": ["CWE-506"], "title": "T"}, "only the fields being written, lists whole"
    assert (out.patched, out.unchanged, out.failed, out.fields) == (1, 1, 0, 2)


@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_the_patches_are_one_grift_updates_document_that_never_creates(home) -> None:
    """The document itself: one labelled batch, an `updates` section whose knobs are stated, no node or edge beside it."""
    documents: list[dict] = []
    out = gridwrite.enrich_grid(
        run_settings({}), home, execute=Grid([_row(1), _row(2)]).execute, facts=_facts, overwrite_sources=(), precedence=LEGACY_ORDER,
        submit=lambda document: documents.append(document) or SimpleNamespace(errors=[], warnings=[]),
    )
    (document,) = documents
    (batch,) = document["batches"]
    assert batch["nodes"] == [] and batch["edges"] == [] and "deletes" not in batch and "purges" not in batch
    assert batch["batch_entity"]["name"] == batch["batch_node"]["name"] == "vuln_mosaic enrichment"
    assert batch["batch_node"]["source"] == "tap_plugin.vuln_mosaic" and batch["batch_node"]["description"]
    updates = batch["updates"]
    assert (updates["on_missing"], updates["on_other_source"], updates["edges"]) == ("warn", "overwrite", [])
    assert [r["entity"] for r in updates["nodes"]] == [
        {"entity_id": f"eid-{n}", "entity_type": "compliance_core__compliance_vulnerability", "dimensions": {}, "entity_expected_version": 1}
        for n in (1, 2)
    ]
    assert all(set(r) == {"entity", "node"} for r in updates["nodes"]), "no removal list: nothing is ever released"
    assert out.patched == 2


@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_a_node_gone_since_the_read_is_named_and_the_rest_of_its_document_lands(home) -> None:
    class Vanishing(Grid):
        def batch(self, ops, **kw):
            result = super().batch(ops, **kw)
            result.gone = ["eid-2"]
            return result

    out = run_write(Vanishing([_row(n) for n in range(1, 4)]), home)
    assert (out.patched, out.failed, out.fields) == (2, 1, 4)
    assert out.problems == ["grid write: node eid-2: no longer on the grid, nothing was written to it"]


def test_patches_go_in_batches_of_fifty(home) -> None:  # enrich-5
    grid = Grid([_row(n) for n in range(1, 121)])
    out = run_write(grid, home)
    assert [len(ops) for ops, _ in grid.batches] == [50, 50, 20] and out.patched == 120


def test_one_refused_patch_costs_only_its_own_node(home) -> None:  # enrich-6
    grid = Grid([_row(n) for n in range(1, 6)], fail_eids={"eid-3"})
    out = run_write(grid, home)
    assert (out.patched, out.failed) == (4, 1)
    assert len(out.problems) == 1 and "eid-3" in out.problems[0] and "entity_version_conflict" in out.problems[0]


@pytest.mark.spec("req-vuln-mosaic-enrich-22")
def test_the_per_run_bound_leaves_the_rest_for_the_next_run(home) -> None:  # enrich-6
    grid = Grid([_row(n) for n in range(1, 6)])
    out = run_write(grid, home, limit=2)
    assert (out.patched, out.stopped_early) == (2, True)
    assert not run_write(Grid([_row(1)]), home, limit=2).stopped_early


@pytest.mark.spec("req-vuln-mosaic-enrich-22")
def test_a_run_configuration_without_a_limit_patches_every_node(home) -> None:
    # More nodes than the removed default of 2000 (VM-13), and than a read page and a write batch: none is left.
    count = 2101
    grid = Grid([_row(n) for n in range(1, count + 1)])
    out = run_write(grid, home)
    assert (out.patched, out.stopped_early, out.failed) == (count, False, 0)
    assert sum(len(ops) for ops, _ in grid.batches) == count and max(len(ops) for ops, _ in grid.batches) == gridwrite.CHUNK
    assert not any("stopped" in problem for problem in out.problems)


@pytest.mark.spec("req-vuln-mosaic-enrich-22")
def test_without_a_limit_refused_nodes_do_not_end_the_run_early(home) -> None:
    # No limit means no attempt bound either: every node is attempted once, the refused ones named.
    grid = Grid([_row(n) for n in range(1, 13)], fail_eids={f"eid-{n}" for n in range(1, 11)})
    out = run_write(grid, home)
    assert (out.patched, out.failed, out.stopped_early) == (2, 10, False)


@pytest.mark.spec("req-vuln-mosaic-enrich-25")
def test_the_node_read_has_no_bound_and_ends_at_a_short_page(home, monkeypatch) -> None:
    monkeypatch.setattr(gridwrite, "PAGE", 2)
    assert not hasattr(gridwrite, "MAX_ROWS")
    grid = Grid([_row(n) for n in range(1, 10)])
    out = run_write(grid, home)
    assert out.patched == 9 and out.problems == []
    # A grid that ends exactly at a page boundary costs one more, empty, read and says nothing.
    even = run_write(Grid([_row(n) for n in range(1, 9)]), home)
    assert even.patched == 8 and even.problems == []


@pytest.mark.spec("req-vuln-mosaic-enrich-25")
def test_nodes_sharing_one_id_across_a_page_boundary_are_all_read(home, monkeypatch) -> None:
    """Five nodes carry one vuln_id (the same id under different dimensions) and a page holds two: paged on the id
    alone, the three after the first page would be skipped."""
    monkeypatch.setattr(gridwrite, "PAGE", 2)
    rows = [{**_row(1), "eid": f"eid-a{n}"} for n in range(5)] + [_row(2)]
    asked: list[tuple[str, str]] = []

    def execute(query, inputs):
        assert "v.entity_id > $eid" in query and "ORDER BY vuln_id ASC, eid ASC" in query
        asked.append((inputs["after"], inputs["eid"]))
        ordered = sorted(rows, key=lambda r: (r["vuln_id"], r["eid"]))
        return {"rows": [dict(r) for r in ordered if (r["vuln_id"], r["eid"]) > (inputs["after"], inputs["eid"])][:2]}

    grid = Grid(rows)
    out = gridwrite.enrich_grid(
        run_settings({}), home, execute=execute, submit=as_submit(grid.batch), facts=_facts, overwrite_sources=(), precedence=LEGACY_ORDER
    )
    assert out.patched == 6 and sorted(op.target for ops, _ in grid.batches for op in ops) == sorted(r["eid"] for r in rows)
    assert asked[0] == ("", gridwrite.NIL_ID) and asked[1] == (rows[0]["vuln_id"], "eid-a1")


@pytest.mark.spec("req-vuln-mosaic-enrich-25")
def test_a_read_that_does_not_advance_ends_and_is_named(home, monkeypatch) -> None:
    monkeypatch.setattr(gridwrite, "PAGE", 2)
    calls: list[int] = []

    def execute(query, inputs):
        if "v.entity_id > $eid" not in query:
            return {"rows": []}  # the later reads of the write phase (held ratings, statements): nothing held
        calls.append(1)
        return {"rows": [dict(_row(1)), dict(_row(2))]}  # the same full page whatever is asked

    grid = Grid([])
    out = gridwrite.enrich_grid(
        run_settings({}), home, execute=execute, submit=as_submit(grid.batch), facts=_facts, overwrite_sources=(), precedence=LEGACY_ORDER
    )
    assert len(calls) == 2, "the page after the first is the same: the read ends there"
    stalled = [p for p in out.problems if "the read stopped advancing after 2 nodes" in p]
    assert len(stalled) == 1 and "later nodes were not read or enriched this run" in stalled[0], "a part read is never a clean run"
    assert out.patched + out.unchanged + out.unresolved + out.failed <= 2, "the repeated page's nodes are not worked a second time"


@pytest.mark.spec("req-vuln-mosaic-enrich-23")
@pytest.mark.parametrize("grid", [{}, {"enabled": False}, {"vulnerability_types": ["a__b"]}, {"enrich": {"enabled": True}}, {"enrich": {"max_nodes_per_run": 10000}}])
def test_a_grid_block_in_the_settings_file_is_refused_by_name(grid) -> None:
    """Whatever it holds: a read or a write turned off by hand must not quietly come back on."""
    with pytest.raises(SettingsError, match=r"settings invalid at grid: .*run configuration.*grid_enabled.*max_nodes_per_run"):
        parse_settings({"grid": grid})
    assert parse_settings({}).grid is None, "settings from the file alone state no grid choice"


@pytest.mark.spec("req-vuln-mosaic-enrich-23")
def test_grid_work_asked_of_settings_from_no_run_is_refused(home) -> None:
    from tap_plugin.vuln_mosaic.settings import run_grid

    with pytest.raises(SettingsError, match="no grid choices"):
        run_grid(parse_settings({}))
    with pytest.raises(SettingsError, match="no grid choices"):
        gridwrite.enrich_grid(
            parse_settings({}), home, execute=lambda *a, **k: {"rows": []}, submit=lambda document: pytest.fail("wrote"),
            overwrite_sources=(), precedence=("CNA",),
        )


@pytest.mark.spec("req-vuln-mosaic-enrich-23")
def test_the_three_grid_choices_are_required_and_nothing_defaults_them() -> None:
    from tap_cares import run_configuration as rc

    mod = importlib.import_module("tap_plugin.vuln_mosaic.collectors.refresh.collector")
    cls, grid_problem, grid_settings = mod.VulnMosaicRefreshCollector, mod.grid_problem, mod.grid_settings
    validation_errors = rc.validation_errors
    declaration = rc.check_declaration(cls)
    v4 = {"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1}
    assert declaration.schema_version == 5
    with pytest.raises(rc.SettingsInvalidError, match="declare grid_enabled"):
        rc.migrate_settings(declaration, v4, 4)
    for name in GRID_ON:
        assert name in cls.CONFIG_SCHEMA["required"] and "default" not in cls.CONFIG_SCHEMA["properties"][name]
        assert validation_errors(declaration, {**v4, **{k: v for k, v in GRID_ON.items() if k != name}}), name
    assert validation_errors(declaration, {**v4, **GRID_ON}) == []
    many = [f"plugin__type_{n}" for n in range(40)]
    assert validation_errors(declaration, {**v4, **GRID_ON, "grid_vulnerability_types": many}) == [], "no maximum of our own"
    for bad in (["Bad Slug; x"], ["single"], ["a__b", "a__b"], ["a__b\n"], "a__b", [1]):
        assert validation_errors(declaration, {**v4, **GRID_ON, "grid_vulnerability_types": bad}), bad
    for name in ("grid_enabled", "grid_enrich_enabled"):
        assert validation_errors(declaration, {**v4, **GRID_ON, name: "yes"}), name
    chosen = grid_settings({**GRID_ON, "grid_enrich_enabled": False})
    assert (chosen.enabled, chosen.vulnerability_types, chosen.enrich) == (True, ("compliance_core__compliance_vulnerability",), False)
    assert grid_problem(GRID_ON) is None and grid_problem({**GRID_ON, "grid_enabled": False, "grid_enrich_enabled": False}) is None
    assert "grid_enrich_enabled is true while grid_enabled is false" in grid_problem({**GRID_ON, "grid_enabled": False})
    assert "grid_vulnerability_types is empty" in grid_problem({**GRID_ON, "grid_vulnerability_types": []})


@pytest.mark.spec("req-vuln-mosaic-enrich-22")
def test_the_limit_is_optional_and_a_version_3_configuration_carries_forward() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector as cls

    from tap_cares.run_configuration import check_declaration, validation_errors

    declaration = check_declaration(cls)
    v3 = {"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1}
    assert cls.CONFIG_MIGRATIONS[4](v3) == v3
    current = {**v3, **GRID_ON}
    assert validation_errors(declaration, current) == [], "absent is the stated choice: no limit"
    assert validation_errors(declaration, {**current, "max_nodes_per_run": 60000}) == [], "no maximum"
    for bad in (0, -1, "10", None, 1.5):
        assert validation_errors(declaration, {**current, "max_nodes_per_run": bad}), bad
    assert "default" not in cls.CONFIG_SCHEMA["properties"]["max_nodes_per_run"]
    assert "max_nodes_per_run" not in cls.CONFIG_SCHEMA["required"]


def test_a_node_whose_id_is_not_an_id_is_never_looked_up(home) -> None:  # enrich-6
    asked: list[str] = []

    def facts(vuln_id, h):
        asked.append(vuln_id)
        return _facts(vuln_id, h)

    out = run_write(Grid([_row(1, vuln_id="not an id"), _row(2, vuln_id="../etc")]), home, facts=facts)
    assert asked == [] and out.patched == 0 and not Grid([]).batches


@pytest.mark.spec("req-vuln-mosaic-enrich-22")
def test_refused_nodes_do_not_starve_the_ones_after_them(home) -> None:  # enrich-6
    grid = Grid([_row(n) for n in range(1, 9)], fail_eids={"eid-1", "eid-2", "eid-3"})
    out = run_write(grid, home, limit=2)
    assert out.patched == 2 and out.failed == 3 and out.stopped_early, out


def test_the_grid_is_read_lazily_not_all_at_once(home, monkeypatch) -> None:  # enrich-6
    monkeypatch.setattr(gridwrite, "PAGE", 2)
    pages: list[str] = []
    grid = Grid([_row(n) for n in range(1, 9)])

    def execute(query, inputs):
        if "compliance_vex_statement" not in query and "compliance_vulnerability_rating" not in query:
            pages.append(inputs["after"])  # the vulnerability pages; the alas retirement's two reads are its own
        return grid.execute(query, inputs)

    out = gridwrite.enrich_grid(
        run_settings({}),
        home,
        max_nodes_per_run=1,
        execute=execute,
        submit=as_submit(grid.batch),
        facts=_facts,
        overwrite_sources=(),
        precedence=LEGACY_ORDER,
    )
    assert out.patched == 1 and len(pages) == 1, "stopped at the bound without reading the rest of the grid"


def test_a_node_with_no_version_is_not_written_blind(home) -> None:  # enrich-5
    grid = Grid([_row(1, ver=None)])
    out = run_write(grid, home)
    assert out.failed == 1 and grid.batches == []


def test_the_grid_is_read_in_pages(home, monkeypatch) -> None:
    monkeypatch.setattr(gridwrite, "PAGE", 2)
    grid = Grid([_row(n) for n in range(1, 8)])
    assert run_write(grid, home).patched == 7


def test_an_unreadable_type_is_named_and_nothing_is_written(home) -> None:  # enrich-6
    def execute(query, inputs):
        raise LookupError("unknown entity type")

    out = gridwrite.enrich_grid(
        run_settings({}), home, execute=execute, submit=lambda document: pytest.fail("wrote"), overwrite_sources=(), precedence=LEGACY_ORDER
    )
    assert out.patched == 0 and out.problems and "LookupError" in out.problems[0]
    assert out.broken, "no configured type could be read: the run is not clean"


def test_one_unreadable_type_among_readable_ones_is_only_a_warning(home) -> None:  # enrich-6
    grid = Grid([_row(1)])

    def execute(query, inputs):
        if "bad__type" in query:
            raise LookupError("unknown entity type")
        return grid.execute(query, inputs)

    settings = run_settings({"grid": {"vulnerability_types": ["bad__type", "compliance_core__compliance_vulnerability"]}})
    out = gridwrite.enrich_grid(settings, home, execute=execute, submit=as_submit(grid.batch), facts=_facts, overwrite_sources=(), precedence=LEGACY_ORDER)
    assert out.patched == 1 and out.problems and not out.broken


# --- the run -------------------------------------------------------------------------------------


def _run(home, upstream, clock, writer, settings=None):
    from tap_plugin.vuln_mosaic.gitops import Git

    return refresh_mod.run_refresh(
        home,
        settings=run_settings({"sources": {"kev": {"enabled": False}, "epss": {"enabled": False}, "cvelist": {"enabled": False}}, **(settings or {})}),
        now=clock,
        fetcher_factory=fetcher_for(FakeOpener({})),
        git_factory=lambda repo, h, remote=None: Git(repo, h, remote=upstream.url, allow_protocol="file"),
        grid_writer=writer,
    )


def test_the_write_runs_once_after_the_sources(home, upstream, clock) -> None:  # enrich-7
    calls: list[str] = []
    report = _run(home, upstream, clock, lambda s, h: calls.append("write") or EnrichResult(patched=3))
    assert calls == ["write"] and report.enrich.patched == 3


@pytest.mark.parametrize("grid", [{"enrich": {"enabled": False}}, {"enabled": False}])
def test_the_write_can_be_switched_off(home, upstream, clock, grid) -> None:  # enrich-7
    calls: list[int] = []
    report = _run(home, upstream, clock, lambda s, h: calls.append(1) or EnrichResult(), {"grid": grid})
    assert calls == [] and report.enrich is None


def test_a_write_phase_that_fails_outright_makes_the_run_not_clean(home, upstream, clock) -> None:  # enrich-7
    def boom(settings, h):
        raise RuntimeError("grid said no")

    report = _run(home, upstream, clock, boom)
    assert report.enrich.problems == ["grid write: RuntimeError: grid said no"]
    assert not report.clean and report.failed_sources == [] and "grid write failed" in report.summary()


def test_a_broken_write_phase_fails_the_grid_scope(data_home, monkeypatch) -> None:  # enrich-7
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod
    from tap_plugin.vuln_mosaic.outcome import RunReport

    from .test_vuln_mosaic_refresh import collector_run

    settings = {"sources": {n: {"enabled": False} for n in ("cvelist", "kev", "epss")}}
    report = RunReport(enrich=EnrichResult(raised=True, problems=["grid write: RuntimeError: no"]))
    ctx, sealed, _ = collector_run(mod, monkeypatch, data_home, report, settings=settings, overwrite=())
    assert sealed.report["scopes"] == [
        {"kind": "grid", "key": "read_ids", "status": "complete"},
        {"kind": "grid", "key": "enrich", "status": "failed", "reason": "grid_write_failed"},
        # the phases after the one that raised were never tried, the ratings among them (ratings-5)
        {"kind": "grid", "key": "retire_alas", "status": "not_attempted", "reason": "grid_write_failed"},
        {"kind": "grid", "key": "statements", "status": "not_attempted", "reason": "grid_write_failed"},
    ]
    # The grid read completed before the write failed, so the run is partial rather than failed outright.
    assert (sealed.conclusion, sealed.conclusion_reason) == ("partial", "scope_partial")
    assert "grid write failed" in sealed.report["summary"]
    assert any(e["message_code"] == "GRID_WRITE_FAILED" for e in ctx.report.entries("error"))


def test_a_newer_epss_score_without_a_percentile_is_not_written_as_a_mixed_group(home) -> None:  # enrich-3
    held = {**EMPTY, "epss_score": 0.1, "epss_percentile": 0.9, "epss_date": "2026-01-01"}
    assert plan_patch(held, {"epss_score": 0.2, "epss_date": "2026-02-01"}) == {}


def test_one_refused_node_is_not_a_broken_write_phase() -> None:  # enrich-6
    assert not EnrichResult(patched=4, failed=1).broken
    assert EnrichResult(failed=2).broken and EnrichResult(raised=True).broken


def test_no_writer_means_no_write(home, upstream, clock) -> None:
    assert _run(home, upstream, clock, None).enrich is None


def test_the_enrichment_core_stays_free_of_the_grid() -> None:  # enrich-7
    import inspect

    text = inspect.getsource(enrich_mod)
    assert "tap_grid" not in text and "django" not in text
    assert "from tap_grid" in inspect.getsource(gridwrite).split("def _write")[1]


# --- values as the grid returns them (VM-4, vuln-mosaic-tap#62) ----------------------------------


@pytest.mark.spec("req-vuln-mosaic-enrich-11")
def test_an_identical_score_read_back_as_text_is_not_rewritten() -> None:
    # Gryphon returns a FloatField as text: held "8.1" is the same observation as our 8.1.
    adp = {"cvss_score": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "cvss_version": "3.1", "cvss_source": "CISA-ADP"}
    held = {**EMPTY, **adp, "cvss_score": "8.1"}
    assert plan_patch(held, adp, overwrite_sources=("CISA-ADP",)) == {}
    assert plan_patch({**held, "cvss_score": "8.10"}, adp, overwrite_sources=("CISA-ADP",)) == {}
    moved = plan_patch({**held, "cvss_score": "9.8"}, adp, overwrite_sources=("CISA-ADP",))
    assert moved == adp, "a different score is still replaced, whole"
    assert plan_patch({**held, "cvss_score": "n/a"}, adp, overwrite_sources=("CISA-ADP",)) == adp, "text that is no number differs"


@pytest.mark.spec("req-vuln-mosaic-enrich-11")
def test_kev_and_epss_read_back_as_text_plan_nothing_for_the_same_stamp() -> None:
    # Both groups move only on a strictly newer stamp, so a value's type alone can never plan a patch.
    held = {**EMPTY, "kev": "true", "kev_catalog_version": "2026.10.15", "kev_added": "2021-12-10",
            "epss_score": "0.5", "epss_percentile": "0.6", "epss_date": "2026-10-16"}  # fmt: skip
    patch = plan_patch(held, FACTS)
    assert not {k for k in patch if k.startswith(("kev", "epss"))}


@pytest.mark.spec("req-vuln-mosaic-enrich-11")
def test_a_second_run_over_an_identical_listed_group_writes_nothing(home) -> None:
    grid = Grid([_row(1, **{**{k: QUALYS[k] for k in OURS}, **OURS, "cvss_score": str(OURS["cvss_score"])})])
    facts = lambda _id, _home, **_: SimpleNamespace(values=dict(OURS), record_state=None, ratings=None)  # noqa: E731
    out = run_write(grid, home, facts=facts, overwrite=LISTED)
    assert out.patched == 0 and out.unchanged == 1 and grid.batches == []


# --- VM-8: the datasets are read once per run, not once per node (vuln-mosaic-tap#92) ----------------------------


@pytest.mark.spec("req-vuln-mosaic-enrich-16")
def test_one_enrich_run_reads_epss_kev_and_settings_once_not_per_node(home, monkeypatch) -> None:
    """600 nodes over two pages of the node read: the EPSS file is read once per page, the KEV catalog and the
    settings once per run. Each used to be read once per node, about 0.12 s a node on a real stack."""
    from tap_plugin.vuln_mosaic import files as files_mod
    from tap_plugin.vuln_mosaic import lookup

    seed(home)
    rows = [_row(i) for i in range(1, 600)] + [_row(600, vuln_id=LOG4SHELL, ver=3)]
    opened: list[str] = []
    real_open = files_mod.open_current
    monkeypatch.setattr(files_mod, "open_current", lambda h, source, artifact: opened.append(source) or real_open(h, source, artifact))
    loads: list[int] = []
    real_load = lookup.load_settings
    monkeypatch.setattr(lookup, "load_settings", lambda *a, **k: loads.append(1) or real_load(*a, **k))
    grid = Grid(rows)
    out = gridwrite.enrich_grid(run_settings({}), home, execute=grid.execute, submit=as_submit(grid.batch), overwrite_sources=(), precedence=LEGACY_ORDER)
    assert opened.count("epss") == 2, f"EPSS read {opened.count('epss')} times for 600 nodes"
    assert opened.count("kev") == 1 and len(loads) == 1
    # Every node's patch is what an uncached lookup gives it: log4shell its KEV and EPSS groups, the rest kev=false.
    patched = {op.target: op.payload for ops, _ in grid.batches for op in ops}
    monkeypatch.undo()
    def uncached(vuln_id: str) -> dict:
        return plan_patch({**EMPTY}, facts_for(vuln_id, home, precedence=LEGACY_ORDER).values, overwrite_sources=())

    unheld = uncached(rows[0]["vuln_id"])  # none of CVE-2026-00001..00599 is held: one uncached lookup stands for all
    expected = {row["eid"]: unheld for row in rows[:-1]} | {"eid-600": uncached(LOG4SHELL)}
    assert out.patched == 600 and patched == expected
    assert patched["eid-600"]["kev"] is True and patched["eid-600"]["epss_score"] == 0.97 and patched["eid-1"] == {"kev": False, "kev_catalog_version": "2026.10.15"}


@pytest.mark.spec("req-vuln-mosaic-enrich-16")
def test_outside_a_run_each_lookup_still_reads_for_itself(home) -> None:
    """The cache lives only inside run_cache: the panel and the commands read as they always did."""
    from tap_plugin.vuln_mosaic.lookup import SCORED, get_epss, run_cache

    seed(home)
    with run_cache(home) as cache:
        assert get_epss(LOG4SHELL, home=home).state == SCORED and cache.reads["epss"] == 1
        get_epss(LOG4SHELL, home=home)
        assert cache.reads["epss"] == 1, "an id already read is not read again"
    assert get_epss(LOG4SHELL, home=home).state == SCORED and cache.reads["epss"] == 1


@pytest.mark.spec("req-vuln-mosaic-enrich-16")
def test_the_epss_scores_held_are_one_pages_not_the_runs(home) -> None:
    """Review round 1 (#93): each page's priming replaces the last, so the held scores never grow with the run."""
    from tap_plugin.vuln_mosaic.lookup import SCORED, get_epss, run_cache

    seed(home)
    with run_cache(home) as cache:
        cache.prime_epss([LOG4SHELL, "CVE-2026-00001"])
        assert set(cache._epss) == {LOG4SHELL}
        cache.prime_epss(["CVE-2026-00002", "CVE-2026-00003"])  # the next page
        assert cache._epss == {} and cache._epss_asked == {"CVE-2026-00002", "CVE-2026-00003"}
        assert get_epss(LOG4SHELL, home=home).state == SCORED  # an id no longer held is read again, correctly


def test_an_id_asked_outside_its_page_does_not_drop_the_page(home) -> None:
    from tap_plugin.vuln_mosaic.lookup import run_cache

    seed(home)
    with run_cache(home) as cache:
        cache.prime_epss([LOG4SHELL])
        cache.epss("CVE-2026-00009")  # not on the page: read alone, added
        assert LOG4SHELL in cache._epss and cache.reads["epss"] == 2


def test_an_id_on_two_pages_costs_no_extra_pass(home) -> None:
    """Review round 2 (#93): an id that straddles a page boundary keeps its score; no extra pass for it."""
    from tap_plugin.vuln_mosaic.lookup import SCORED, run_cache

    seed(home)
    with run_cache(home) as cache:
        cache.prime_epss([LOG4SHELL])
        cache.prime_epss([LOG4SHELL, "CVE-2026-00001"])
        assert cache.epss(LOG4SHELL).state == SCORED and cache.reads["epss"] == 2
        assert set(cache._epss) == {LOG4SHELL}
