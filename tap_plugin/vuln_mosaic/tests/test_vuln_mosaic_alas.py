"""Amazon Linux Security Center records, their statements and their VEX writing (req-vuln-mosaic-alas, -alas-vex).

The records here are invented (CVE-2099-*) in the shape Amazon serves, read from
https://explore.alas.aws.amazon.com/CVE-2024-1086.json, CVE-2023-4911.json and CVE-2025-21756.json on
2026-12-10: ``affected_packages`` rows of ``name``, ``platform``, ``advisories``, ``status`` and
``opt_in_repo``; ``scores`` holding Amazon's own CVSS (``source: AMAZON_LINUX``) beside a copy of NVD's;
a 404 answered as an S3 ``NoSuchKey`` XML body.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from tap_plugin.vuln_mosaic import alas as alas_mod
from tap_plugin.vuln_mosaic import vex
from tap_plugin.vuln_mosaic.alas import parse_record
from tap_plugin.vuln_mosaic.integrity import IntegrityError
from tap_plugin.vuln_mosaic.settings import parse_settings
from tap_plugin.vuln_mosaic.sources import alas as alas_source
from tap_plugin.vuln_mosaic.store import RecordStore

from .conftest import FakeOpener, fetcher_for, make_context

CVE = "CVE-2099-0006"
OTHER = "CVE-2099-0007"
URL = f"https://explore.alas.aws.amazon.com/{CVE}.json"
OTHER_URL = f"https://explore.alas.aws.amazon.com/{OTHER}.json"


def record(cve_id: str = CVE, rows: list[dict] | None = None, **extra: object) -> bytes:
    body = {
        "cve_id": cve_id,
        "public_date": "2099-01-02",
        "modified_date": "2099-01-05",
        "description": "An invented flaw.",
        "evaluation": "",
        "severity": "Medium",
        "scores": [
            {
                "type": "CVSSv3",
                "source": "AMAZON_LINUX",
                "score": "4.7",
                "vector": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H",
            },
            {
                "type": "CVSSv3",
                "source": "NVD",
                "score": "9.8",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
        ],
        "affected_packages": rows
        if rows is not None
        else [
            {
                "name": "examplekernel",
                "platform": "amzn2023",
                "advisories": [
                    {"id": "ALAS2023-2099-1", "url": "https://alas.aws.amazon.com/x", "release_date": "2099-01-03"}
                ],
                "status": "Fixed",
                "opt_in_repo": None,
            },
            {
                "name": "examplekernel",
                "platform": "amzn2",
                "advisories": [],
                "status": "NotAffected",
                "opt_in_repo": "kernel-6.12",
            },
            {
                "name": "examplelib",
                "platform": "amzn2023",
                "advisories": [],
                "status": "PendingFix",
                "opt_in_repo": None,
            },
            {
                "name": "examplelib",
                "platform": "amzn2",
                "advisories": [],
                "status": "NoFixPlanned",
                "opt_in_repo": None,
            },
        ],
    }
    body.update(extra)
    return json.dumps(body).encode()


# -- the record parser ----------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alas-3")
class TestParse:
    def test_statuses_map_to_openvex_and_keep_amazons_word(self) -> None:
        got = {(s.package, s.platform): (s.status, s.vendor_status) for s in parse_record(record(), CVE).statements}
        assert got == {
            ("examplekernel", "amzn2023"): ("fixed", "Fixed"),
            ("examplekernel", "amzn2"): ("not_affected", "NotAffected"),
            ("examplelib", "amzn2023"): ("affected", "PendingFix"),
            ("examplelib", "amzn2"): ("affected", "NoFixPlanned"),
        }

    def test_an_unknown_word_is_kept_as_the_status(self) -> None:
        rows = [
            {
                "name": "examplelib",
                "platform": "amzn2023",
                "advisories": [],
                "status": "UnderReview",
                "opt_in_repo": None,
            }
        ]
        (st,) = parse_record(record(rows=rows), CVE).statements
        assert st.status == "UnderReview" and st.vendor_status == "UnderReview"

    @pytest.mark.spec("req-vuln-mosaic-alas-6")
    def test_no_opt_in_repo_is_the_core_repository_never_empty(self) -> None:
        repos = {
            (s.platform, s.repository) for s in parse_record(record(), CVE).statements if s.package == "examplekernel"
        }
        assert repos == {("amzn2023", "core"), ("amzn2", "kernel-6.12")}

    def test_the_same_package_in_two_repositories_is_two_streams(self) -> None:
        rows = [
            {
                "name": "examplekernel",
                "platform": "amzn2",
                "advisories": [],
                "status": "NotAffected",
                "opt_in_repo": "kernel-5.4",
            },
            {
                "name": "examplekernel",
                "platform": "amzn2",
                "advisories": [],
                "status": "Fixed",
                "opt_in_repo": "kernel-5.10",
            },
        ]
        statements = parse_record(record(rows=rows), CVE).statements
        assert len({s.locator for s in statements}) == 2

    @pytest.mark.spec("req-vuln-mosaic-alas-4")
    def test_the_rating_is_amazons_own_score_never_nvds_copy(self) -> None:
        rating = parse_record(record(), CVE).rating
        assert rating is not None
        assert (rating.severity, rating.cvss_score, rating.cvss_version) == ("Medium", 4.7, "3.1")
        assert rating.cvss_vector == "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H"
        assert isinstance(rating.cvss_score, float)  # served as the string "4.7"

    def test_no_amazon_score_leaves_the_cvss_group_empty(self) -> None:
        scores = [
            {
                "type": "CVSSv3",
                "source": "NVD",
                "score": "9.8",
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            }
        ]
        rating = parse_record(record(scores=scores), CVE).rating
        assert rating is not None and rating.cvss_score is None and rating.cvss_vector is None

    def test_the_status_is_part_of_the_statement_key(self) -> None:
        fixed = parse_record(
            record(
                rows=[{"name": "p", "platform": "amzn2023", "advisories": [], "status": "Fixed", "opt_in_repo": None}]
            ),
            CVE,
        )
        pending = parse_record(
            record(
                rows=[
                    {"name": "p", "platform": "amzn2023", "advisories": [], "status": "PendingFix", "opt_in_repo": None}
                ]
            ),
            CVE,
        )
        assert fixed.statements[0].source_key != pending.statements[0].source_key
        assert fixed.statements[0].locator == pending.statements[0].locator

    @pytest.mark.spec("req-vuln-mosaic-alas-5")
    @pytest.mark.parametrize(
        "raw",
        [
            b"not json",
            b"[]",
            json.dumps({"cve_id": OTHER, "affected_packages": []}).encode(),
            json.dumps({"cve_id": CVE}).encode(),
        ],
    )
    def test_a_malformed_or_foreign_record_is_refused(self, raw: bytes) -> None:
        with pytest.raises(IntegrityError):
            parse_record(raw, CVE)


# -- the source -----------------------------------------------------------------------------------


def _settings(**alas: object) -> object:
    return parse_settings({"sources": {"alas": {"enabled": True, **alas}}})


def _ctx(home, clock, opener, ids=(CVE,)):
    ctx = make_context(home, None, clock, _settings(), fetcher_for(opener))
    ctx.grid_ids = tuple(ids)
    return ctx


def _store(home):
    return RecordStore.open_writer(home, "alas")


@pytest.mark.spec("req-vuln-mosaic-alas-1")
class TestSource:
    def test_reads_only_grid_held_cves_one_request_each(self, home, clock) -> None:
        opener = FakeOpener({URL: (record(), {}), OTHER_URL: 404})
        with _store(home) as store:
            out = alas_source.refresh(_ctx(home, clock, opener, ids=(CVE, OTHER, "GHSA-2222-3333-4444")), store)
            assert store.get(CVE).state == alas_source.PUBLISHED
            assert store.get(OTHER).state == alas_source.ABSENT
        assert out.ok and out.counts["published"] == 1 and out.counts["absent"] == 1
        assert sorted(url for url, _ in opener.requests) == sorted([URL, OTHER_URL])  # the GHSA id is never asked for

    @pytest.mark.spec("req-vuln-mosaic-alas-2")
    def test_not_read_again_until_its_check_ages(self, home, clock) -> None:
        opener = FakeOpener({URL: (record(), {})})
        with _store(home) as store:
            alas_source.refresh(_ctx(home, clock, opener), store)
            out = alas_source.refresh(_ctx(home, clock, opener), store)
            assert out.counts["not_due"] == 1 and len(opener.requests) == 1
            later = lambda: clock() + timedelta(days=4)  # noqa: E731
            out = alas_source.refresh(_ctx(home, later, opener), store)
        assert out.counts["unchanged"] == 1 and len(opener.requests) == 2

    @pytest.mark.spec("req-vuln-mosaic-alas-2")
    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refusal_stops_the_source_for_the_run(self, home, clock, status) -> None:
        opener = FakeOpener({URL: status, OTHER_URL: (record(OTHER), {})})
        with _store(home) as store:
            out = alas_source.refresh(_ctx(home, clock, opener, ids=(CVE, OTHER)), store)
        assert not out.ok and f"HTTP {status}" in (out.error or "")
        assert len(opener.requests) == 1  # stopped at the refusal; the next id was not asked

    @pytest.mark.spec("req-vuln-mosaic-alas-5")
    def test_a_record_for_another_cve_is_quarantined_not_stored(self, home, clock) -> None:
        opener = FakeOpener({URL: (record(OTHER), {})})
        with _store(home) as store:
            out = alas_source.refresh(_ctx(home, clock, opener), store)
            assert store.get(CVE) is None and store.quarantined()
        assert not out.ok and out.counts["quarantined"] == 1

    def test_a_server_error_fails_the_source_and_keeps_the_held_record(self, home, clock) -> None:
        with _store(home) as store:
            alas_source.refresh(_ctx(home, clock, FakeOpener({URL: (record(), {})})), store)
            later = lambda: clock() + timedelta(days=4)  # noqa: E731
            out = alas_source.refresh(_ctx(home, later, FakeOpener({URL: 500})), store)
            assert store.get(CVE).state == alas_source.PUBLISHED
        assert not out.ok and out.counts["failed"] == 1

    def test_off_by_default(self) -> None:
        assert parse_settings({}).sources["alas"].enabled is False


# -- the VEX plan ---------------------------------------------------------------------------------


def _nodes(p: vex.Plan, entity_type: str) -> list[dict]:
    return [e for e in p.envelopes if e["entity"]["entity_type"] == entity_type]


def _edges(p: vex.Plan, slug: str) -> list[dict]:
    return [e["edge"] for e in p.envelopes if e["entity"]["entity_type"] == "edge" and e["edge"]["edge_type"] == slug]


@pytest.mark.spec("req-vuln-mosaic-alas-vex-1")
class TestPlan:
    def test_one_statement_per_row_assessing_the_cve_scoped_to_its_stream(self) -> None:
        p = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        statements = _nodes(p, vex.STATEMENT_TYPE)
        assert len(statements) == 4 and p.written == 4
        assert {s["node"]["state"] for s in statements} == {"current"}
        assert all(s["node"]["source"] == "vuln_mosaic" and s["node"]["author"] == "Amazon Linux" for s in statements)
        assesses = _edges(p, vex.ASSESSES)
        assert len(assesses) == 4
        assert all(e["to_key"] == {"entity_type": vex.VULNERABILITY_TYPE, "key": {"vuln_id": CVE}} for e in assesses)
        scoped = _edges(p, vex.SCOPED_TO)
        assert {e["properties"]["role"] for e in scoped} == {"product"}
        assert "rpm:amzn2/kernel-6.12/examplekernel" in {e["properties"]["locator"] for e in scoped}

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-2")
    def test_streams_are_keyed_by_ecosystem_distro_repository_and_name_once_each(self) -> None:
        p = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        keys = [s["node"] for s in _nodes(p, vex.STREAM_TYPE)]
        assert {"ecosystem": "rpm", "distro": "amzn2", "repository": "kernel-6.12", "name": "examplekernel"} in keys
        assert len(keys) == len({json.dumps(k, sort_keys=True) for k in keys}) == 4

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-3")
    def test_justification_is_never_guessed_and_amazons_word_is_kept(self) -> None:
        p = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        by_word = {s["node"]["status_notes"]: s["node"] for s in _nodes(p, vex.STATEMENT_TYPE)}
        assert all(n["justification"] is None for n in by_word.values())
        not_affected = by_word["Amazon Linux status: NotAffected"]
        assert not_affected["status"] == "not_affected" and "not shipped" in not_affected["impact_statement"]
        fixed = by_word["Amazon Linux status: Fixed"]
        assert "ALAS2023-2099-1" in fixed["action_statement"] and fixed["stated_at"] == "2099-01-03"
        assert by_word["Amazon Linux status: PendingFix"]["action_statement"] == alas_mod.PENDING_FIX_ACTION

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-4")
    def test_a_status_change_withdraws_the_old_claim_and_writes_the_new(self) -> None:
        before = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        current = [s["node"] for s in _nodes(before, vex.STATEMENT_TYPE)]
        rows = json.loads(record())["affected_packages"]
        rows[1]["status"] = "Fixed"  # examplekernel on amzn2 / kernel-6.12: NotAffected -> Fixed
        after = vex.plan([parse_record(record(rows=rows), CVE)], [CVE], current, [CVE])
        withdrawn = [s["node"] for s in _nodes(after, vex.STATEMENT_TYPE) if s["node"]["state"] == "withdrawn"]
        assert after.withdrawn == 1 and len(withdrawn) == 1
        assert withdrawn[0]["status"] == "not_affected"
        assert set(withdrawn[0]) == set(vex.STATEMENT_FIELDS)  # re-sent whole: a GRIFT node replaces the row
        written = {
            s["node"]["source_key"] for s in _nodes(after, vex.STATEMENT_TYPE) if s["node"]["state"] == "current"
        }
        assert withdrawn[0]["source_key"] not in written

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-4")
    def test_an_absent_record_withdraws_every_claim_for_its_cve(self) -> None:
        before = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        current = [s["node"] for s in _nodes(before, vex.STATEMENT_TYPE)]
        after = vex.plan([], [CVE], current, [CVE])
        assert after.withdrawn == 4 and after.written == 0

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-5")
    def test_a_cve_not_read_keeps_its_statements(self) -> None:
        before = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        current = [s["node"] for s in _nodes(before, vex.STATEMENT_TYPE)]
        after = vex.plan([], [], current, [CVE])
        assert after.withdrawn == 0 and after.envelopes == []

    def test_other_producers_and_other_keys_are_never_withdrawn(self) -> None:
        foreign = {name: None for name in vex.STATEMENT_FIELDS} | {
            "source": "vuln_mosaic",
            "source_key": "cna:x:CVE-2099-0006",
            "state": "current",
        }
        after = vex.plan([], [CVE], [foreign], [CVE])
        assert after.withdrawn == 0

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-6")
    def test_no_statement_for_a_cve_no_vulnerability_node_holds_and_none_created(self) -> None:
        p = vex.plan([parse_record(record(), CVE)], [CVE], [], [])
        assert p.envelopes == [] and p.skipped_no_vulnerability == 4
        assert not _nodes(vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE]), vex.VULNERABILITY_TYPE)

    @pytest.mark.spec("req-vuln-mosaic-alas-vex-6")
    def test_no_addresses_edge_is_ever_written(self) -> None:
        p = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        assert not _edges(p, "ADDRESSES_COMPLIANCE_FINDING__compliance_core")


class TestReadCurrent:
    def test_pages_by_key_and_keeps_only_amazon_linux_statements(self) -> None:
        keys = [json.dumps(["alas", CVE, "amzn2", "core", f"p{i}", "Fixed"]) for i in range(3)] + ["cna:x:" + CVE]
        calls = []

        def execute(query, params):
            calls.append(params["after"])
            rows = sorted((k for k in keys if k > params["after"]))[:2]
            return {"rows": [{"source_key": k} for k in rows]}

        got = vex.read_current(execute, page=2)
        assert [r["source_key"] for r in got] == sorted(k for k in keys if k.startswith('["alas"'))
        assert len(calls) >= 2

    def test_a_read_failure_raises(self) -> None:
        def execute(query, params):
            raise RuntimeError("grid down")

        with pytest.raises(RuntimeError):
            vex.read_current(execute)
