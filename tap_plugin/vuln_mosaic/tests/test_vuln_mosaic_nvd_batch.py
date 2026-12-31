"""NVD by-id lookups ask for many CVEs per request, and NVD's CWE ids fill a node (req-vuln-mosaic-nvd-11 to -13).

Issue# 116 - vuln-mosaic-tap. No network. Every id here is invented.
"""

from __future__ import annotations

import json

import pytest

from tap_plugin.vuln_mosaic import refresh as refresh_mod
from tap_plugin.vuln_mosaic.enrich import FIELDS, facts_for, plan_patch
from tap_plugin.vuln_mosaic.panels.cve import NVD_NOTICE
from tap_plugin.vuln_mosaic.records import nvd_cwes
from tap_plugin.vuln_mosaic.sources import nvd
from tap_plugin.vuln_mosaic.store import RecordStore

from .test_vuln_mosaic_nvd_failures import NvdOpener, by_id_url, item, nvd_run, want
from .test_vuln_mosaic_panel import render, seed

ORDER = ("CNA", "CISA-ADP", "NVD")
CVE = "CVE-2099-0001"
CHECKED = "2099-01-01T00:00:00Z"
MANY = [f"CVE-2099-{n:04d}" for n in range(1, 251)]


@pytest.fixture
def home(data_home):
    return data_home


# --- batching ----------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
def test_the_batch_is_nvds_documented_maximum() -> None:
    assert nvd.IDS_PER_REQUEST == 100


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
def test_missing_ids_are_asked_a_hundred_per_request_in_order(home, clock) -> None:
    want(home, *MANY)
    opener = NvdOpener({c: item(c) for c in MANY})
    out, held, cursor, checked = nvd_run(home, clock, opener)
    assert opener.requests == [by_id_url(*MANY[:100]), by_id_url(*MANY[100:200]), by_id_url(*MANY[200:])]
    assert "," in opener.requests[0] and "%2C" not in opener.requests[0], "a comma separated list, as NVD documents it"
    assert held == set(MANY) and out.ok and not out.incomplete and out.counts["stored"] == 250
    assert cursor is not None and checked is not None


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
def test_an_id_nvd_does_not_return_is_absent_upstream_and_the_rest_are_stored(home, clock) -> None:
    want(home, *MANY[:5])
    opener = NvdOpener({c: item(c) for c in MANY[:3]})
    out, held, _, _ = nvd_run(home, clock, opener)
    assert len(opener.requests) == 1 and held == set(MANY[:3])
    assert out.ok and out.counts["absent_upstream"] == 2 and out.counts["stored"] == 3


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
def test_an_object_not_asked_for_is_quarantined_and_the_asked_ones_kept(home, clock) -> None:
    want(home, *MANY[:2])
    foreign = "CVE-2001-9999"
    opener = NvdOpener({MANY[0]: item(MANY[0]), MANY[1]: item(foreign)})
    out, held, cursor, _ = nvd_run(home, clock, opener)
    assert held == {MANY[0]} and not out.ok and out.counts["quarantined"] == 1
    assert out.counts["absent_upstream"] == 1 and cursor is None, "the id it stood in for is not held, and nothing advances"
    with RecordStore.open_writer(home, "nvd") as store:
        assert store.get(foreign) is None
        assert [key for key, _ in store.quarantined()] == [foreign], "a well-formed CVE id it claims is the key"


_ABSENT = object()


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
@pytest.mark.parametrize("total", [3, 0, "1", None, True, 1.0, _ABSENT])
def test_a_by_id_answer_whose_count_does_not_match_what_it_carries_ends_the_source(home, clock, total) -> None:
    """Three ids asked, one object returned: only a totalResults of exactly 1 would make that a whole answer."""
    want(home, *MANY[:3])

    class Short(NvdOpener):
        def open(self, request, timeout):  # type: ignore[no-untyped-def]
            response = super().open(request, timeout)
            body = json.loads(response.read())
            body["vulnerabilities"] = body["vulnerabilities"][:1]
            if total is _ABSENT:
                del body["totalResults"]
            else:
                body["totalResults"] = total
            return type(response)(json.dumps(body).encode(), {}, request.full_url)

    with pytest.raises(nvd.IntegrityError, match="never paged"):
        nvd_run(home, clock, Short({c: item(c) for c in MANY[:3]}))
    with RecordStore.open_writer(home, "nvd") as store:
        assert store.held_ids() == set() and store.get_meta("last_mod_end") is None, "nothing stored, nothing advanced"


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
@pytest.mark.parametrize("claimed", ["../../etc/passwd", "x" * 5000, "", None, 7])
def test_the_quarantine_key_is_never_free_text_from_the_answer(home, clock, claimed) -> None:
    want(home, *MANY[:2])
    bad = {"cve": {"id": claimed, "vulnStatus": "Analyzed", "lastModified": "2026-10-01T00:00:00.000"}}
    out, held, _, _ = nvd_run(home, clock, NvdOpener({MANY[0]: item(MANY[0]), MANY[1]: bad}))
    assert held == {MANY[0]} and not out.ok and out.counts["quarantined"] == 1
    with RecordStore.open_writer(home, "nvd") as store:
        (key, reason), = store.quarantined()
    assert key == MANY[0], "filed under the first id of its request"
    assert not isinstance(claimed, str) or claimed in reason or repr(claimed) in reason, "the reason is stored whole, uncut"


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
def test_one_request_failing_fails_its_ids_only_and_the_next_request_is_made(home, clock) -> None:
    want(home, *MANY)
    opener = NvdOpener({c: item(c) for c in MANY}, stall=lambda url: "open" if url == by_id_url(*MANY[100:200]) else None)
    out, held, cursor, checked = nvd_run(home, clock, opener)
    assert len(opener.requests) == 3 and held == set(MANY[:100]) | set(MANY[200:])
    assert out.ok and out.incomplete and out.items_failed == MANY[100:200] and out.counts["by_id_failed"] == 100
    assert cursor is None and checked is None, "unresolved ids hold the cursor and the freshness facts (nvd-7)"
    status, reason = refresh_mod.source_status(out)
    assert (status, reason) == ("partial", "items_failed")
    message = refresh_mod._scope_message(out, status)
    assert message.startswith("100 CVE(s) not fetched, their request failed; the rest completed: CVE-2099-0101, ")
    assert message.endswith(", and 80 more") and message.count("CVE-2099-") == 20


@pytest.mark.spec("req-vuln-mosaic-nvd-11")
def test_the_stop_rule_counts_requests_not_ids(home, clock) -> None:
    ids = [f"CVE-2098-{n:04d}" for n in range(1, 701)]
    want(home, *ids)
    opener = NvdOpener({}, stall=lambda url: "open")
    out, held, _, _ = nvd_run(home, clock, opener)
    assert len(opener.requests) == nvd.UNREACHABLE_AFTER == 5 and held == set()
    assert not out.ok and out.error.startswith("NVD unreachable: the first 5 request(s) failed")
    assert out.counts["by_id_failed"] == 500 and out.counts["by_id_not_attempted"] == 200


# --- CWE from NVD ------------------------------------------------------------------------------


def weakness(kind: str, *values: str, source: str = "nvd@nist.gov") -> dict:
    return {"source": source, "type": kind, "description": [{"lang": "en", "value": v} for v in values]}


def nvd_object(*weaknesses: dict, status: str = "Analyzed") -> dict:
    return {"cve": {"id": CVE, "vulnStatus": status, "lastModified": "2099-01-02T00:00:00.000", "weaknesses": list(weaknesses)}}


def hold(home, source: str, state: str, record: dict) -> None:
    with RecordStore.open_writer(home, source) as store:
        store.put(CVE, state, None, json.dumps(record).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)


def cve_record(*cwe_ids: str, problem_types: bool = True) -> dict:
    cna: dict = {"providerMetadata": {"orgId": "o"}, "descriptions": [{"lang": "en", "value": "A flaw."}]}
    if problem_types:
        cna["problemTypes"] = [{"descriptions": [{"lang": "en", "description": c, "cweId": c, "type": "CWE"} for c in cwe_ids]}]
    return {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED"}, "containers": {"cna": cna}}


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_primary_first_else_secondary_and_placeholders_dropped() -> None:
    both = nvd_object(weakness("Secondary", "CWE-364", source="cna@example.com"), weakness("Primary", "CWE-362", "CWE-362"))
    assert nvd_cwes(both) == ["CWE-362"], "NVD's own analysis wins, without repeats"
    assert nvd_cwes(nvd_object(weakness("Secondary", "CWE-20", "CWE-400"), weakness("Secondary", "CWE-917"))) == ["CWE-20", "CWE-400", "CWE-917"]
    assert nvd_cwes(nvd_object(weakness("Primary", "NVD-CWE-noinfo"), weakness("Secondary", "CWE-79"))) == ["CWE-79"]
    assert nvd_cwes(nvd_object(weakness("Primary", "NVD-CWE-Other", "NVD-CWE-noinfo"))) == []
    assert nvd_cwes(nvd_object(weakness("Tertiary", "CWE-1"), weakness("Primary", "cwe-79", "CWE-79 ", "CWE-", "<b>"))) == []
    for junk in ({}, {"cve": 7}, {"cve": {"weaknesses": "x"}}, {"cve": {"weaknesses": [1, {"type": "Primary", "description": [3, {"value": 9}]}]}}):
        assert nvd_cwes(junk) == []


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_nvd_fills_cwes_only_when_the_cve_record_states_none(home) -> None:
    hold(home, "nvd", "Analyzed", nvd_object(weakness("Primary", "CWE-362")))
    assert facts_for(CVE, home, precedence=ORDER).values["cwes"] == ["CWE-362"], "no CVE record held: NVD's still count"
    for record in (cve_record(problem_types=False), cve_record()):  # no problem types, or problem types naming no CWE
        hold(home, "cvelist", "PUBLISHED", record)
        assert facts_for(CVE, home, precedence=ORDER).values["cwes"] == ["CWE-362"]
    hold(home, "cvelist", "PUBLISHED", cve_record("CWE-79"))
    assert facts_for(CVE, home, precedence=ORDER).values["cwes"] == ["CWE-79"], "the CVE record's own CWEs win"


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_nothing_from_nvd_when_it_has_none_or_either_side_is_rejected(home) -> None:
    hold(home, "cvelist", "PUBLISHED", cve_record(problem_types=False))
    assert "cwes" not in facts_for(CVE, home, precedence=ORDER).values, "nvd not held"
    hold(home, "nvd", "Awaiting Analysis", nvd_object(weakness("Primary", "NVD-CWE-noinfo")))
    assert "cwes" not in facts_for(CVE, home, precedence=ORDER).values, "a placeholder is not a CWE; the list stays unobserved"
    hold(home, "nvd", "Rejected", nvd_object(weakness("Primary", "CWE-362"), status="Rejected"))
    assert "cwes" not in facts_for(CVE, home, precedence=ORDER).values
    hold(home, "nvd", "Analyzed", nvd_object(weakness("Primary", "CWE-362")))
    hold(home, "cvelist", "REJECTED", {})
    assert "cwes" not in facts_for(CVE, home, precedence=ORDER).values, "a rejected CVE record adds nothing, NVD's included"


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_the_fill_never_replaces_a_cwe_list_the_node_has(home) -> None:
    hold(home, "nvd", "Analyzed", nvd_object(weakness("Primary", "CWE-362")))
    facts = facts_for(CVE, home, precedence=ORDER).values
    empty = dict.fromkeys(FIELDS)
    assert plan_patch(empty, facts)["cwes"] == ["CWE-362"]
    assert "cwes" not in plan_patch({**empty, "cwes": ["CWE-1"]}, facts)
    assert plan_patch({**empty, "cwes": []}, facts)["cwes"] == ["CWE-362"], "an empty list names no CWE: unobserved (VM-24)"


# --- the notice --------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-nvd-13")
def test_the_panel_shows_nvds_notice_exactly_when_it_shows_nvd_data(home) -> None:
    assert NVD_NOTICE == "This product uses data from the NVD API but is not endorsed or certified by the NVD."
    seed(home, cve_id="CVE-2022-0001")
    context, html = render("vuln_id=CVE-2022-0001")
    assert "nvd" not in context and NVD_NOTICE not in html and "NVD analysis" not in html
    held = {"cve": {"id": "CVE-2022-0001", "vulnStatus": "Analyzed", "lastModified": "2099-01-02T00:00:00.000",
                    "weaknesses": [weakness("Primary", "CWE-362")]}}
    with RecordStore.open_writer(home, "nvd") as store:
        store.put("CVE-2022-0001", "Analyzed", None, json.dumps(held).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)
    context, html = render("vuln_id=CVE-2022-0001")
    assert context["nvd"]["cwes"] == ["CWE-362"] and context["nvd"]["notice"] == NVD_NOTICE
    assert "NVD analysis" in html and NVD_NOTICE in html and "CWE-362" in html
    assert any(row["label"] == "NVD" for row in context["datasets"])


# --- an empty cwes list is unobserved (VM-24, vuln-mosaic-tap#141) ------------------------------


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_a_record_naming_no_cwe_writes_no_cwe_list(home) -> None:
    """A problem-type block that names no CWE id is not a CWE list: nothing is written, so the node stays
    unobserved and a later source may fill it."""
    hold(home, "cvelist", "PUBLISHED", cve_record())  # problem types naming no CWE; no NVD object held
    facts = facts_for(CVE, home, precedence=ORDER).values
    assert "cwes" not in facts
    assert "cwes" not in plan_patch(dict.fromkeys(FIELDS), facts)


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_an_empty_cwe_list_on_a_node_is_filled_by_nvd(home) -> None:
    """The node an earlier run left with ``cwes: []`` (before NVD analysed the CVE, or before the source was on) is
    filled once NVD holds a CWE. The grid may hand a list back as its JSON text, so both forms are unobserved."""
    hold(home, "cvelist", "PUBLISHED", cve_record())
    hold(home, "nvd", "Analyzed", nvd_object(weakness("Primary", "CWE-287")))
    facts = facts_for(CVE, home, precedence=ORDER).values
    empty = dict.fromkeys(FIELDS)
    assert plan_patch({**empty, "cwes": []}, facts)["cwes"] == ["CWE-287"]
    assert plan_patch({**empty, "cwes": "[]"}, facts)["cwes"] == ["CWE-287"]
    assert "cwes" not in plan_patch({**empty, "cwes": ["CWE-1"]}, facts), "a list that names a CWE is kept"
    assert "cwes" not in plan_patch({**empty, "cwes": '["CWE-1"]'}, facts)


@pytest.mark.spec("req-vuln-mosaic-nvd-12")
def test_nvd_placeholders_alone_leave_an_empty_list_as_it_is(home) -> None:
    hold(home, "cvelist", "PUBLISHED", cve_record())
    hold(home, "nvd", "Analyzed", nvd_object(weakness("Primary", "NVD-CWE-noinfo"), weakness("Secondary", "NVD-CWE-Other")))
    facts = facts_for(CVE, home, precedence=ORDER).values
    assert "cwes" not in facts, "NVD-CWE-noinfo and NVD-CWE-Other are not CWE ids"
    assert "cwes" not in plan_patch({**dict.fromkeys(FIELDS), "cwes": []}, facts)
