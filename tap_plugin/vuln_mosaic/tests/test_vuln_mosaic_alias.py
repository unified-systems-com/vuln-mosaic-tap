"""Nodes keyed by an id that is not a CVE id: aliases, and KEV and EPSS through them (req-vuln-mosaic-alias)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tap_plugin.vuln_mosaic import csaf, enrich, files, ids, lookup
from tap_plugin.vuln_mosaic.advisory_index import AdvisoryIndex
from tap_plugin.vuln_mosaic.collectors.refresh import gridread, gridwrite
from tap_plugin.vuln_mosaic.enrich import FIELDS, facts_for, plan_patch
from tap_plugin.vuln_mosaic.lookup import FOUND, get_osv, run_cache
from tap_plugin.vuln_mosaic.sources import csaf_vex
from tap_plugin.vuln_mosaic.staleness import DatasetFacts
from tap_plugin.vuln_mosaic.store import RecordStore
from tap_plugin.vuln_mosaic.wanted import ingest_grid

from .conftest import as_submit, run_settings
from .test_vuln_mosaic_csaf import AMAZON, FEED
from .test_vuln_mosaic_csaf import doc as csaf_doc
from .test_vuln_mosaic_osv_mal import MAL, hold, mal_record

ORDER = ("CNA", "CISA-ADP", "NVD")
GHSA = "GHSA-fmf4-pr35-46c2"
GO = "GO-2024-2687"
ALAS = "ALAS2023-2024-649"  # named by the held sample document of CVE-2024-6387
A, B, C = "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"
EMPTY = dict.fromkeys(FIELDS)
FRESH = "2099-01-01T00:00:00Z"
CSAF_ON = {"sources": {"csaf_vex": {"enabled": True, "feeds": [FEED]}}}


@pytest.fixture
def home(data_home):
    return data_home


def hold_kev(home: Path, listed: dict[str, str], checked: str = FRESH) -> None:
    """Publish a KEV catalog listing each id with the date it was added."""
    entries = [{"cveID": cve, "dateAdded": added, "dueDate": "2030-01-01", "requiredAction": f"fix {cve}"} for cve, added in listed.items()]
    with files.stage(home) as stage:
        (stage / "known_exploited_vulnerabilities.json").write_text(json.dumps({"catalogVersion": "2026.10.15", "vulnerabilities": entries}))
        files.publish(home, "kev", "b1", stage, DatasetFacts(as_of="2026-10-15T00:00:00Z", checked_at=checked, source_version="2026.10.15"))


def hold_epss(home: Path, scores: dict[str, tuple[float, float]], checked: str = FRESH) -> None:
    rows = "".join(f"{cve},{score},{pct}\n" for cve, (score, pct) in scores.items())
    with files.stage(home) as stage:
        (stage / "epss_scores.csv.gz").write_bytes(gzip.compress(f"#model_version:v1,score_date:2026-10-16T12:00:00Z\ncve,epss,percentile\n{rows}".encode()))
        files.publish(home, "epss", "b1", stage, DatasetFacts(as_of="2026-10-16T12:00:00Z", checked_at=checked, source_version="v1"))


def hold_ghsa(home: Path, aliases: list[str]) -> None:
    record = {"id": GHSA, "summary": "A summary", "details": "The details.", "published": "2026-09-01T00:00:00Z", "modified": "2026-09-02T00:00:00Z",
              "aliases": aliases, "database_specific": {"cwe_ids": ["CWE-79"], "github_reviewed": True}}
    with RecordStore.open_writer(home, "ghsa") as store:
        store.put(GHSA, "PUBLISHED", None, json.dumps(record).encode())
        store.set_facts(as_of=FRESH, checked_at=FRESH, source_version="x", fetched_at=FRESH)


def go_record(aliases: list[str], **over) -> dict:
    return {"id": GO, "summary": "Request smuggling in net/http", "details": "Details.", "published": "2024-04-03T00:00:00Z",
            "modified": "2024-05-01T00:00:00Z", "aliases": aliases, **over}


def hold_csaf(home: Path, *cve_ids: str, raw: dict[str, bytes] | None = None) -> None:
    """Hold each CVE's sample CSAF document the way a refresh leaves it, with the feed's publisher recorded."""
    feed = run_settings(CSAF_ON).sources["csaf_vex"].feeds[0]
    with RecordStore.open_writer(home, csaf_vex.SOURCE) as store:
        store.set_meta(csaf_vex.namespace_key(feed), AMAZON.namespace)
        store.set_meta(csaf_vex.author_key(feed), AMAZON.name)
        for cve in cve_ids:
            store.put(f"{feed.name}/{cve}", csaf_vex.PUBLISHED, None, (raw or {}).get(cve) or csaf_doc(cve))


def index(home: Path) -> AdvisoryIndex:
    return AdvisoryIndex(home, run_settings(CSAF_ON))


# --- ids ---------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-4")
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        (GO, "osv"),
        ("GO-2021-0113", "osv"),
        ("ALAS-2021-1553", "advisory"),
        ("ALAS2-2026-3122", "advisory"),
        ("ALAS2023-2024-649", "advisory"),
        ("ALAS2CORRETTO8-2021-001", "advisory"),
        ("ALAS2JAVA-OPENJDK11-2021-001", "advisory"),
        ("ALAS2KERNEL-5.10-2026-123", "advisory"),
    ],
)
def test_the_observed_families_are_ids_the_grid_read_takes(value, kind) -> None:
    assert ids.validate_grid_id(value) == value and ids.id_kind(value) == kind
    with pytest.raises(ValueError):
        ids.validate_vuln_id(value)  # the wanted files and the want command take only ids fetched one by one


@pytest.mark.spec("req-vuln-mosaic-alias-4")
@pytest.mark.parametrize(
    "value",
    [
        "RHSA-2024:1234", "USN-6859-1", "DSA-5724-1", "ELSA-2024-4312", "PYSEC-2021-1", "alas-2021-1553", "go-2024-2687",
        "ALAS-2021-1553\n", "ALAS-2021-1553.html", "ALAS/../2021-1", "ALAS-2021", "ALAS", "GO-2024-", "GO-24-2687", "GO-2024-2687 ",
        "ALAS2-2026-1234567", "ALAS" + "A" * 80 + "-2026-1", "ALAS-A-B-C-D-2026-1", "ALAS2_X-2026-1", 7, None,
    ],
)
def test_anything_else_is_still_refused(value) -> None:
    with pytest.raises(ValueError):
        ids.validate_grid_id(value)
    assert not isinstance(value, str) or ids.id_kind(value) is None


@pytest.mark.spec("req-vuln-mosaic-alias-4")
def test_the_new_ids_are_read_from_the_grid_and_join_no_wanted_table(home) -> None:
    rows = sorted([GO, ALAS, "CVE-2026-00001", "RHSA-2024:1234"])
    read = gridread.read_grid_ids(run_settings({}), lambda query, inputs: {"rows": [{"id": i} for i in rows if i > inputs["after"]]})
    assert read.ids == sorted([GO, ALAS, "CVE-2026-00001"])
    assert len(read.problems) == 1 and "not a CVE, GHSA, MAL, GO or ALAS id: 'RHSA-2024:1234'" in read.problems[0]
    for source, kind in (("cvelist", "cve"), ("ghsa", "ghsa")):
        with RecordStore.open_writer(home, source) as store:
            taken, problems = ingest_grid(store, [GO, ALAS], kind=kind)
            assert (taken, problems) == (0, []) and not store.wanted_ids(), "nothing is fetched per id for either family"


@pytest.mark.spec("req-vuln-mosaic-alias-3")
def test_an_osv_lookup_takes_a_go_id_and_nothing_else_new(home) -> None:
    assert ids.validate_osv_id(GO) == GO and ids.validate_osv_id(MAL) == MAL
    for bad in (ALAS, "CVE-2024-0001", GHSA, "../x"):
        with pytest.raises(ValueError):
            get_osv(bad, home=home)


# --- GitHub advisories (VM-16) -----------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-1")
@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_a_ghsa_node_gets_its_aliases_and_kev_and_epss_through_its_cve(home) -> None:
    hold_ghsa(home, [A, "PYSEC-2024-9"])
    hold_kev(home, {A: "2024-03-01"})
    hold_epss(home, {A: (0.42, 0.9)})
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert v["aliases"] == [A, "PYSEC-2024-9"], "every alias the advisory lists, in its order"
    assert v["kev"] is True and v["kev_added"] == "2024-03-01" and v["kev_required_action"] == f"fix {A}"
    assert (v["epss_score"], v["epss_percentile"], v["epss_date"]) == (0.42, 0.9, "2026-10-16")
    assert v["title"] == "A summary" and v["cwes"] == ["CWE-79"] and set(v) <= set(FIELDS)
    assert set(plan_patch(EMPTY, v)) >= {"aliases", "kev", "kev_added", "epss_score", "epss_percentile", "epss_date"}


@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_several_aliases_any_listed_earliest_details_and_the_highest_score(home) -> None:
    hold_ghsa(home, [A, B, C])
    hold_kev(home, {C: "2024-06-01", B: "2023-01-15"})
    hold_epss(home, {A: (0.10, 0.50), B: (0.30, 0.70), C: (0.90, 0.99)})
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert v["kev"] is True and v["kev_added"] == "2023-01-15" and v["kev_required_action"] == f"fix {B}", "the alias listed earliest"
    assert (v["epss_score"], v["epss_percentile"]) == (0.90, 0.99), "the highest-scoring alias, with its own percentile"


@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_an_alias_listed_twice_is_one_candidate(home) -> None:
    hold_ghsa(home, [A, A, B])
    hold_kev(home, {A: "2024-03-01"})
    hold_epss(home, {A: (0.42, 0.9), B: (0.42, 0.1)})
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert v["aliases"] == [A, B] and v["kev_added"] == "2024-03-01" and v["epss_percentile"] == 0.9, "a tie goes to the lower id"


@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_not_listed_needs_a_fresh_catalog_that_lists_none_of_them(home) -> None:
    hold_ghsa(home, [A, B])
    hold_kev(home, {C: "2024-06-01"})
    hold_epss(home, {C: (0.9, 0.99)})
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert v["kev"] is False and v["kev_catalog_version"] == "2026.10.15" and "kev_added" not in v
    assert "epss_score" not in v, "no alias is scored: nothing is said"


@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_a_stale_kev_or_epss_adds_nothing_through_an_alias(home) -> None:
    hold_ghsa(home, [A])
    hold_kev(home, {A: "2024-03-01"}, checked="2020-01-01T00:00:00Z")
    hold_epss(home, {A: (0.42, 0.9)}, checked="2020-01-01T00:00:00Z")
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert v["aliases"] == [A] and not {"kev", "kev_added", "epss_score"} & v.keys()


@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_no_cve_alias_means_no_kev_or_epss_and_nothing_else_is_inherited(home) -> None:
    hold_kev(home, {A: "2024-03-01"})
    hold_epss(home, {A: (0.42, 0.9)})
    hold_ghsa(home, ["PYSEC-2024-9"])
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert v["aliases"] == ["PYSEC-2024-9"] and not {"kev", "epss_score"} & v.keys(), "kev is never false by default"
    hold_ghsa(home, [])
    assert "aliases" not in facts_for(GHSA, home, precedence=ORDER).values, "an advisory with none says nothing"
    hold_ghsa(home, [A])
    v = facts_for(GHSA, home, precedence=ORDER).values
    assert "cvss_score" not in v and v["title"] == "A summary" and v["cwes"] == ["CWE-79"], "the alias's own record is not read"


@pytest.mark.spec("req-vuln-mosaic-alias-1")
def test_aliases_only_grow() -> None:
    ours = {"aliases": [A, "PYSEC-2024-9"]}
    assert plan_patch({**EMPTY}, ours) == {"aliases": [A, "PYSEC-2024-9"]}
    assert plan_patch({**EMPTY, "aliases": []}, ours) == {"aliases": [A, "PYSEC-2024-9"]}, "an advisory gains its CVE later"
    assert plan_patch({**EMPTY, "aliases": ["X-1", A]}, ours) == {"aliases": ["X-1", A, "PYSEC-2024-9"]}, "kept, in its order, then ours"
    assert plan_patch({**EMPTY, "aliases": json.dumps(["X-1"])}, ours) == {"aliases": ["X-1", A, "PYSEC-2024-9"]}
    assert plan_patch({**EMPTY, "aliases": ["PYSEC-2024-9", A, "X-1"]}, ours) == {}, "nothing to add: no patch"
    for odd in ("not json", {"a": 1}, [1, 2], 7):
        assert plan_patch({**EMPTY, "aliases": odd}, ours) == {}, "a value that cannot be merged safely is left alone"
    assert plan_patch({**EMPTY, "aliases": ["X-1"]}, {}) == {}


@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_held_kev_and_epss_on_the_node_move_only_for_a_newer_dataset(home) -> None:
    hold_ghsa(home, [A])
    hold_kev(home, {A: "2024-03-01"})
    hold_epss(home, {A: (0.42, 0.9)})
    v = facts_for(GHSA, home, precedence=ORDER).values
    held = {**EMPTY, **v}
    assert plan_patch(held, v) == {}, "a second run writes nothing"
    newer = {**held, "kev_catalog_version": "2026.11.01", "epss_date": "2026-10-30", "kev": False, "epss_score": 0.01}
    assert not {"kev", "epss_score"} & plan_patch(newer, v).keys()


# --- Go vulnerability database ids (VM-14) -----------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-3")
def test_a_go_node_gets_the_record_its_aliases_and_kev_and_epss(home) -> None:
    hold(home, "Go", {f"{GO}.json": go_record([A, "GHSA-4v7x-pqxf-cx7m"])})
    hold_kev(home, {A: "2024-04-10"})
    hold_epss(home, {A: (0.2, 0.8)})
    got = get_osv(GO, home=home)
    assert got.state == FOUND and got.malware is False and got.ecosystem == "Go"
    v = facts_for(GO, home, precedence=ORDER).values
    assert v["title"] == "Request smuggling in net/http" and v["record_url"] == f"https://pkg.go.dev/vuln/{GO}"
    assert v["aliases"] == [A, "GHSA-4v7x-pqxf-cx7m"] and v["kev"] is True and v["epss_score"] == 0.2
    assert "cwes" not in v, "CWE-506 is our mapping for a malicious package, not for a Go vulnerability"
    assert "cvss_score" not in v and set(v) <= set(FIELDS)
    assert enrich.alias_cves(GO, home) == (A,)


@pytest.mark.spec("req-vuln-mosaic-alias-3")
def test_a_go_record_keeps_its_own_cwe_and_a_malware_record_keeps_ours(home) -> None:
    hold(home, "Go", {f"{GO}.json": go_record([], database_specific={"cwe_ids": ["CWE-444"]}), f"{MAL}.json": mal_record()})
    assert facts_for(GO, home, precedence=ORDER).values["cwes"] == ["CWE-444"]
    mal = facts_for(MAL, home, precedence=ORDER).values
    assert mal["cwes"] == [enrich.MALWARE_CWE] and mal["record_url"] == f"https://osv.dev/vulnerability/{MAL}" and "aliases" not in mal


@pytest.mark.spec("req-vuln-mosaic-alias-5")
def test_a_go_id_not_held_or_withdrawn_is_unresolved_and_adds_nothing(home) -> None:
    facts = facts_for(GO, home, precedence=ORDER)
    assert facts.values == {} and facts.unresolved
    hold(home, "Go", {f"{GO}.json": go_record([A], withdrawn="2024-06-01T00:00:00Z")})
    facts = facts_for(GO, home, precedence=ORDER)
    assert facts.values == {} and facts.unresolved and enrich.alias_cves(GO, home) == ()
    assert not facts_for(MAL, home, precedence=ORDER).unresolved, "an unheld MAL id stays as quiet as before"


@pytest.mark.spec("req-vuln-mosaic-alias-3")
def test_one_run_opens_each_held_zip_once_and_looks_an_id_up_once(home) -> None:
    hold(home, "Alpine", {"x.json": {"id": "x"}})
    hold(home, "Go", {f"{GO}.json": go_record([A]), "GO-2024-0002.json": go_record([B], id="GO-2024-0002")})
    with run_cache(home) as cache:
        for _ in range(3):
            assert get_osv(GO, home=home).state == FOUND and get_osv("GO-2024-0002", home=home).state == FOUND
            assert get_osv("GO-2024-0003", home=home).state == lookup.NOT_FETCHED
        assert cache.reads["osv"] == 2, "one open per held ecosystem for the whole run"
        assert set(cache.osv_results) == {GO, "GO-2024-0002", "GO-2024-0003"}
    assert get_osv(GO, home=home).state == FOUND, "outside a run the lookup reads as before"


# --- Amazon Linux advisory ids (VM-15) ---------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-4")
def test_an_advisory_id_resolves_to_the_cves_of_the_held_documents_that_name_it(home) -> None:
    hold_csaf(home, "CVE-2024-6387", "CVE-2021-44228")
    found = index(home)
    assert found.cves(ALAS) == ("CVE-2024-6387",) and found.cves("ALAS2-2021-1730") == ("CVE-2021-44228",)
    assert found.cves("ALAS2-2099-1") == () and (found.documents, found.unreadable) == (2, 0)
    hold_kev(home, {"CVE-2024-6387": "2024-07-02"})
    hold_epss(home, {"CVE-2024-6387": (0.6, 0.97)})
    facts = facts_for(ALAS, home, precedence=ORDER, advisories=found)
    v = facts.values
    assert v["aliases"] == ["CVE-2024-6387"] and v["kev"] is True and v["kev_added"] == "2024-07-02" and v["epss_score"] == 0.6
    assert not facts.unresolved and not {"title", "cvss_score", "record_url"} & v.keys(), "nothing else is the advisory's"
    assert (v["cwes"], v["cwes_source"]) == ([], "inherited"), "no CVE record is held: an empty inherited list, never written (alias-7)"
    assert enrich.alias_cves(ALAS, home, advisories=found) == ("CVE-2024-6387",)


@pytest.mark.spec("req-vuln-mosaic-alias-4")
def test_an_advisory_covering_several_held_cves_lists_them_sorted(home) -> None:
    second = json.loads(csaf_doc("CVE-2024-6387"))
    text = json.dumps(second).replace("CVE-2024-6387", "CVE-2024-0001").replace("cve-2024-6387", "cve-2024-0001")
    hold_csaf(home, "CVE-2024-6387", "CVE-2024-0001", raw={"CVE-2024-0001": text.encode()})
    assert index(home).cves(ALAS) == ("CVE-2024-0001", "CVE-2024-6387")


@pytest.mark.spec("req-vuln-mosaic-alias-5")
def test_an_advisory_id_nothing_held_names_is_unresolved(home) -> None:
    for advisories in (None, index(home)):  # the CSAF source off, or on with nothing held
        facts = facts_for(ALAS, home, precedence=ORDER, advisories=advisories)
        assert facts.values == {} and facts.unresolved
    off = AdvisoryIndex(home, run_settings({}))
    hold_csaf(home, "CVE-2024-6387")
    assert off.cves(ALAS) == (), "a source that is off is not read, whatever it still holds"


@pytest.mark.spec("req-vuln-mosaic-alias-4")
def test_an_unreadable_held_document_costs_only_its_own_advisories(home) -> None:
    hold_csaf(home, "CVE-2024-6387", "CVE-2021-44228", raw={"CVE-2021-44228": b"{not json"})
    found = index(home)
    assert found.cves(ALAS) == ("CVE-2024-6387",) and found.cves("ALAS2-2021-1730") == ()
    assert (found.documents, found.unreadable) == (1, 1)


def test_the_sample_documents_still_name_the_advisories_these_tests_use() -> None:
    record = csaf.parse_document(csaf_doc("CVE-2024-6387"), "CVE-2024-6387", AMAZON, "amazon_linux")
    assert ALAS in {a for s in record.statements for a in s.advisories}


# --- the grid write ----------------------------------------------------------------------------


class Grid:
    def __init__(self, rows):
        self.rows, self.batches = rows, []

    def execute(self, query, inputs):
        window = [r for r in sorted(self.rows, key=lambda r: r["vuln_id"]) if r["vuln_id"] > inputs["after"]]
        return {"rows": window[: gridwrite.PAGE]}

    def batch(self, ops, **kw):
        self.batches.append((ops, kw))
        return SimpleNamespace(success=True, results=[SimpleNamespace(success=True, errors=[]) for _ in ops], errors=[])

    @property
    def patches(self) -> dict[str, dict]:
        return {op.target: op.payload for ops, _ in self.batches for op in ops}


def _row(n: int, vuln_id: str, **over) -> dict:
    return {"eid": f"eid-{n}", "ver": 1, "vuln_id": vuln_id, **EMPTY, **over}


def write(grid, home, settings=None):
    return gridwrite.enrich_grid(run_settings(settings or {}), home, execute=grid.execute, submit=as_submit(grid.batch), precedence=ORDER, overwrite_sources=())


@pytest.mark.spec("req-vuln-mosaic-alias-1")
@pytest.mark.spec("req-vuln-mosaic-alias-2")
def test_the_grid_write_fills_all_three_families_in_one_run(home, monkeypatch) -> None:
    hold_ghsa(home, [A])
    hold(home, "Go", {f"{GO}.json": go_record([B])})
    hold_csaf(home, "CVE-2024-6387")
    hold_kev(home, {A: "2024-03-01"})
    hold_epss(home, {A: (0.42, 0.9), B: (0.2, 0.8), "CVE-2024-6387": (0.6, 0.97)})
    primed: list[set[str]] = []
    real = lookup.RunCache.prime_epss
    monkeypatch.setattr(lookup.RunCache, "prime_epss", lambda self, ids: (primed.append(set(ids := list(ids))), real(self, ids))[1])
    grid = Grid([_row(1, GHSA), _row(2, GO), _row(3, ALAS), _row(4, "RHSA-2024:1234"), _row(5, GHSA.replace("46c2", "46c3"), title="kept")])
    out = write(grid, home, CSAF_ON)
    p = grid.patches
    assert p["eid-1"]["aliases"] == [A] and p["eid-1"]["kev"] is True and p["eid-1"]["epss_score"] == 0.42
    assert p["eid-2"]["aliases"] == [B] and p["eid-2"]["kev"] is False and p["eid-2"]["epss_score"] == 0.2
    assert p["eid-3"] == {"aliases": ["CVE-2024-6387"], "kev": False, "kev_catalog_version": "2026.10.15",
                          "epss_score": 0.6, "epss_percentile": 0.97, "epss_date": "2026-10-16"}
    assert "eid-4" not in p and "eid-5" not in p, "an id of no accepted family, and an advisory not held, are not touched"
    assert (out.patched, out.failed, out.unresolved) == (3, 0, 0)
    assert not [p for p in out.problems if p.startswith("grid write")], "the CSAF statement plan reports its own, separately"
    assert {A, B, "CVE-2024-6387"} <= primed[0], "the aliases' scores are read in the page's one pass of the file"


@pytest.mark.spec("req-vuln-mosaic-alias-1")
def test_a_second_run_writes_nothing_and_held_values_are_left_alone(home) -> None:
    hold_ghsa(home, [A])
    hold_kev(home, {A: "2024-03-01"})
    hold_epss(home, {A: (0.42, 0.9)})
    first = Grid([_row(1, GHSA)])
    write(first, home)
    again = Grid([_row(1, GHSA, **first.patches["eid-1"])])
    assert write(again, home).patched == 0 and not again.batches
    held = Grid([_row(1, GHSA, **{**first.patches["eid-1"], "aliases": ["X-1"], "title": "theirs"})])
    write(held, home)
    assert held.patches["eid-1"] == {"aliases": ["X-1", A]}, "their alias is kept and ours added; their title is not replaced"


@pytest.mark.spec("req-vuln-mosaic-alias-5")
def test_unresolved_ids_are_counted_and_named_once_and_their_nodes_left_alone(home) -> None:
    ids = [f"GO-2024-{n:04d}" for n in range(1, 24)] + ["ALAS2-2099-1"]
    grid = Grid([_row(n, vuln_id) for n, vuln_id in enumerate(ids, 1)])
    report: list[tuple[str, str]] = []
    progress = SimpleNamespace(
        warn=lambda site, code, message: report.append((code, message)), info=lambda *a, **k: None, set=lambda *a, **k: None,
        add=lambda *a, **k: None, begin=lambda *a, **k: None, end=lambda *a, **k: None, total=lambda *a, **k: None,
    )
    out = gridwrite.enrich_grid(run_settings(CSAF_ON), home, execute=grid.execute, submit=as_submit(grid.batch), precedence=ORDER, overwrite_sources=(), progress=progress)
    assert not grid.batches and (out.patched, out.failed, out.unresolved) == (0, 0, 24)
    warned = [message for code, message in report if code == "GRID_IDS_UNRESOLVED"]
    assert len(warned) == 1 and warned[0].startswith("grid write: 24 id(s) are in no dataset held")
    assert warned[0].count("GO-2024-") + warned[0].count("ALAS2-2099-1") == 20 and warned[0].endswith(", and 4 more")
    assert not out.problems and not out.broken, "a dataset this install does not hold is not a failed run"
