"""A distribution advisory's node takes the CWE ids of the CVEs it covers, marked inherited
(req-vuln-mosaic-alias-7), and a held advisory's CVEs become wanted by cvelist (req-vuln-mosaic-alias-8).

The advisory's own document names no CWE. The list on its node is the sorted union of its CVEs' lists, each read
by the rule that CVE's own node is filled by (the CVE record's, else NVD's), and is written with
``cwes_source = "inherited"`` (compliance_core 0.10.1 on). Records here are built, not real.
"""

from __future__ import annotations

import json

import pytest
from tap_plugin.vuln_mosaic import refresh as refresh_mod
from tap_plugin.vuln_mosaic.enrich import CWES, CWES_SOURCE, INHERITED, facts_for, plan_patch
from tap_plugin.vuln_mosaic.outcome import RunReport
from tap_plugin.vuln_mosaic.sources import csaf_vex as source
from tap_plugin.vuln_mosaic.store import RecordStore

from .conftest import FakeOpener
from .test_vuln_mosaic_advisory_docs import ALAS, FEED, WITH_ADVISORIES, advisory, ctx, hold_advisory, index, routes, store_of
from .test_vuln_mosaic_alias import EMPTY, ORDER, Grid, _row, write

A, B, C = "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"  # the built advisory names A and B
CHECKED = "2099-01-01T00:00:00Z"
ON = {"sources": {"csaf_vex": {"enabled": True, "feeds": [WITH_ADVISORIES]}}}


@pytest.fixture
def home(data_home):  # type: ignore[no-untyped-def]
    return data_home


def hold_cve(home, cve_id: str, *cwes: str, state: str = "PUBLISHED") -> None:  # type: ignore[no-untyped-def]
    cna: dict = {"providerMetadata": {"orgId": "o"}, "descriptions": [{"lang": "en", "value": "A flaw."}]}
    if cwes:
        cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": c, "cweId": c, "type": "CWE"} for c in cwes]}]
    record = {"cveMetadata": {"cveId": cve_id, "state": state}, "containers": {"cna": cna}}
    with RecordStore.open_writer(home, "cvelist") as store:
        store.put(cve_id, state, None, json.dumps(record).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)


def hold_nvd(home, cve_id: str, *cwes: str) -> None:  # type: ignore[no-untyped-def]
    weakness = {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": c} for c in cwes]}
    record = {"cve": {"id": cve_id, "vulnStatus": "Analyzed", "lastModified": "2099-01-02T00:00:00.000", "weaknesses": [weakness]}}
    with RecordStore.open_writer(home, "nvd") as store:
        store.put(cve_id, "Analyzed", None, json.dumps(record).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)


def facts(home):  # type: ignore[no-untyped-def]
    return facts_for(ALAS, home, precedence=ORDER, advisories=index_on(home)).values


def index_on(home):  # type: ignore[no-untyped-def]
    return index(home)


def held(**over):  # type: ignore[no-untyped-def]
    """A node's present values: nothing observed but what is given."""
    return {**EMPTY, **over}


# -- what is inherited ---------------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_an_advisory_takes_the_sorted_union_of_its_cves_cwes_marked_inherited(home) -> None:
    hold_advisory(home)
    hold_cve(home, A, "CWE-787", "CWE-125")
    hold_cve(home, B, "CWE-125", "CWE-20")
    got = facts(home)
    assert got[CWES] == ["CWE-125", "CWE-20", "CWE-787"] and got[CWES_SOURCE] == INHERITED
    assert "title" not in got and "cvss_score" not in got, "a CVE's title and CVSS are not the advisory's"


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_a_cve_whose_record_names_no_cwe_gives_nvds(home) -> None:
    hold_advisory(home)
    hold_cve(home, A)
    hold_nvd(home, A, "CWE-416")
    hold_cve(home, B, "CWE-20")
    hold_nvd(home, B, "CWE-999")  # not read: the record's own list wins
    assert facts(home)[CWES] == ["CWE-20", "CWE-416"]


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_a_cve_not_held_or_rejected_gives_nothing_and_with_no_cwe_anywhere_neither_field_is_written(home) -> None:
    hold_advisory(home)
    hold_cve(home, B, "CWE-20", state="REJECTED")
    got = facts(home)
    assert got[CWES] == [] and got[CWES_SOURCE] == INHERITED, "offered empty: that is what clears an earlier list"
    grid = Grid([_row(1, ALAS)])
    assert write(grid, home, ON).patched == 1
    assert not {CWES, CWES_SOURCE} & grid.patches["eid-1"].keys()


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_the_grid_write_gives_the_node_the_list_and_its_mark_and_a_second_run_writes_nothing(home) -> None:
    hold_advisory(home)
    hold_cve(home, A, "CWE-787")
    grid = Grid([_row(1, ALAS)])
    assert write(grid, home, ON).patched == 1
    patch = grid.patches["eid-1"]
    assert (patch[CWES], patch[CWES_SOURCE]) == (["CWE-787"], INHERITED)
    again = Grid([_row(1, ALAS, **patch)])
    assert write(again, home, ON).patched == 0 and not again.batches


# -- a list marked inherited is recomputed; any other is left ----------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_when_a_cve_gains_a_cwe_the_inherited_list_follows(home) -> None:
    hold_advisory(home)
    hold_cve(home, A, "CWE-787")
    node = _row(1, ALAS, cwes=["CWE-787"], cwes_source=INHERITED)
    hold_cve(home, B, "CWE-20")  # B's record now names one
    grid = Grid([node])
    write(grid, home, ON)
    assert grid.patches["eid-1"][CWES] == ["CWE-20", "CWE-787"] and CWES_SOURCE not in grid.patches["eid-1"], "the mark is already there"


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_when_a_cve_is_added_to_the_advisory_the_inherited_list_follows(home) -> None:
    hold_cve(home, A, "CWE-787")
    hold_cve(home, C, "CWE-416")
    hold_advisory(home, advisory(cves=(A, B, C)))
    grid = Grid([_row(1, ALAS, cwes=["CWE-787"], cwes_source=INHERITED)])
    write(grid, home, ON)
    assert grid.patches["eid-1"][CWES] == ["CWE-416", "CWE-787"]


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_when_the_cves_name_no_cwe_any_more_the_inherited_list_and_its_mark_are_cleared(home) -> None:
    hold_advisory(home)
    hold_cve(home, A)  # held, and names none now
    grid = Grid([_row(1, ALAS, cwes=["CWE-787"], cwes_source=INHERITED)])
    write(grid, home, ON)
    patch = grid.patches["eid-1"]
    assert CWES in patch and CWES_SOURCE in patch and patch[CWES] is None and patch[CWES_SOURCE] is None


@pytest.mark.spec("req-vuln-mosaic-alias-7")
@pytest.mark.parametrize("mark", [None, "scanner", "", "Inherited"])
def test_a_list_another_writer_wrote_is_left_alone(mark) -> None:  # type: ignore[no-untyped-def]
    ours = {CWES: ["CWE-20"], CWES_SOURCE: INHERITED}
    assert plan_patch(held(cwes=["CWE-79"], cwes_source=mark), ours) == {}, "a list with no mark, or another mark"
    assert plan_patch(held(cwes=["CWE-79"], cwes_source=mark), {CWES: [], CWES_SOURCE: INHERITED}) == {}, "and never cleared"
    if mark is not None:
        assert plan_patch(held(cwes_source=mark), ours) == {}, "a mark with no list is still another writer's"


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_an_inherited_list_fills_a_node_with_no_list_or_an_empty_one_and_reads_json_text() -> None:
    ours = {CWES: ["CWE-20"], CWES_SOURCE: INHERITED}
    assert plan_patch(held(), ours) == ours and plan_patch(held(cwes=[]), ours) == ours and plan_patch(held(cwes="[]"), ours) == ours
    assert plan_patch(held(cwes='["CWE-20"]', cwes_source=INHERITED), ours) == {}, "the same list, as Gryphon may hand it back"


@pytest.mark.spec("req-vuln-mosaic-alias-7")
def test_a_cve_node_is_never_marked_and_its_own_list_still_only_fills(home) -> None:
    hold_cve(home, A, "CWE-787")
    own = facts_for(A, home, precedence=ORDER).values
    assert own[CWES] == ["CWE-787"] and CWES_SOURCE not in own
    assert plan_patch(held(), own)[CWES] == ["CWE-787"] and CWES_SOURCE not in plan_patch(held(), own)
    assert CWES not in plan_patch(held(cwes=["CWE-1"]), own), "fill only"
    assert not {CWES, CWES_SOURCE} & plan_patch(held(cwes=["CWE-1"], cwes_source=INHERITED), own).keys(), "a mark on a CVE node is not ours to act on"


# -- the advisory's CVEs become wanted ---------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-8")
def test_a_held_advisorys_cves_become_wanted_by_cvelist_once(home) -> None:
    hold_advisory(home)
    hold_cve(home, A, "CWE-787")  # already held: not asked for again
    settings = ctx(home, None, FakeOpener({})).settings
    with store_of(home) as store, RecordStore.open_writer(home, "cvelist") as cvelist:
        assert source.want_advisory_aliases(settings, store, cvelist) == 1
        assert cvelist.wanted_ids() == {B} and cvelist.wanted_count("alas-alias") == 1
        assert source.want_advisory_aliases(settings, store, cvelist) == 0, "idempotent"


@pytest.mark.spec("req-vuln-mosaic-alias-8")
def test_a_feed_that_states_no_advisory_directory_makes_nothing_wanted(home) -> None:
    hold_advisory(home)
    settings = ctx(home, None, FakeOpener({}), feed=FEED).settings
    with store_of(home) as store, RecordStore.open_writer(home, "cvelist") as cvelist:
        assert source.want_advisory_aliases(settings, store, cvelist) == 0 and cvelist.wanted_ids() == set()


@pytest.mark.spec("req-vuln-mosaic-alias-7")
@pytest.mark.spec("req-vuln-mosaic-alias-8")
def test_a_cve_not_on_the_grid_becomes_wanted_in_the_run_that_reads_its_advisory_and_its_cwe_lands_once_held(home, clock) -> None:
    """The grid holds the advisory id and neither of its CVEs. The run that reads the advisory's document makes
    both CVEs wanted by cvelist; cvelist ran before csaf_vex in that run, so their records come with the next
    run, and the grid write after that one gives the node their CWEs."""
    outcome = refresh_mod._run_source("csaf_vex", ctx(home, clock, FakeOpener(routes()), ids=(ALAS,)), RunReport(), None)
    assert outcome.ok and outcome.counts["advisories_published"] == 1 and outcome.counts["aliases_wanted"] == 2
    with RecordStore.open_writer(home, "cvelist") as cvelist:
        assert cvelist.wanted_ids() == {A, B} and cvelist.wanted_count("alas-alias") == 2
    first = Grid([_row(1, ALAS)])
    write(first, home, ON)
    assert not {CWES, CWES_SOURCE} & first.patches["eid-1"].keys(), "this run: the records are wanted, not yet held"
    hold_cve(home, A, "CWE-787")  # what the next run's cvelist pass leaves
    hold_cve(home, B, "CWE-20")
    second = Grid([_row(1, ALAS, **first.patches["eid-1"])])
    write(second, home, ON)
    assert second.patches["eid-1"] == {CWES: ["CWE-20", "CWE-787"], CWES_SOURCE: INHERITED}
