"""Amazon Linux Security Center records, their statements and their VEX writing (req-vuln-mosaic-alas, -alas-vex).

The records here are invented (CVE-2099-*) in the shape Amazon serves, read from
https://explore.alas.aws.amazon.com/CVE-2024-1086.json, CVE-2023-4911.json and CVE-2025-21756.json on
2026-12-10: ``affected_packages`` rows of ``name``, ``platform``, ``advisories``, ``status`` and
``opt_in_repo``; ``scores`` holding Amazon's own CVSS (``source: AMAZON_LINUX``) beside a copy of NVD's;
a 404 answered as an S3 ``NoSuchKey`` XML body.
"""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from tap_plugin.vuln_mosaic import alas as alas_mod
from tap_plugin.vuln_mosaic import ratings, vex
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

    @pytest.mark.spec("req-vuln-mosaic-alas-5")
    @pytest.mark.parametrize(
        "bad_row",
        [
            "not an object",
            {"name": "p", "platform": "amzn2023", "advisories": [], "opt_in_repo": None},  # no status
            {"name": "p", "platform": "", "advisories": [], "status": "Fixed", "opt_in_repo": None},
            {"platform": "amzn2023", "advisories": [], "status": "Fixed", "opt_in_repo": None},  # no name
            {"name": "p", "platform": "amzn2023", "advisories": [{"url": "x"}], "status": "Fixed", "opt_in_repo": None},
            {"name": "p", "platform": "amzn2023", "advisories": [], "status": "Fixed", "opt_in_repo": 5},
        ],
    )
    def test_one_malformed_row_refuses_the_whole_record(self, bad_row) -> None:
        """Skipping a bad row would read as Amazon withdrawing that claim (review round 2): refuse it whole."""
        rows = json.loads(record())["affected_packages"] + [bad_row]
        with pytest.raises(IntegrityError):
            parse_record(record(rows=rows), CVE)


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

    @pytest.mark.spec("req-vuln-mosaic-alas-5")
    def test_a_record_with_a_malformed_row_is_quarantined_and_the_held_one_kept(self, home, clock) -> None:
        rows = json.loads(record())["affected_packages"] + [{"name": "p", "platform": "amzn2023", "advisories": []}]
        with _store(home) as store:
            alas_source.refresh(_ctx(home, clock, FakeOpener({URL: (record(), {})})), store)
            later = lambda: clock() + timedelta(days=4)  # noqa: E731
            out = alas_source.refresh(_ctx(home, later, FakeOpener({URL: (record(rows=rows), {})})), store)
            assert store.get(CVE).raw == record() and store.quarantined()
        assert not out.ok and out.counts["quarantined"] == 1

    def test_a_non_string_modified_date_is_stored_without_it(self, home, clock) -> None:
        opener = FakeOpener({URL: (record(modified_date={"not": "a date"}), {})})
        with _store(home) as store:
            out = alas_source.refresh(_ctx(home, clock, opener), store)
            assert store.get(CVE).date_updated is None
        assert out.ok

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
        by_word = {s["node"]["status_notes"].split(";")[0]: s["node"] for s in _nodes(p, vex.STATEMENT_TYPE)}
        assert all(n["justification"] is None for n in by_word.values())
        not_affected = by_word["Amazon Linux status: NotAffected"]
        assert not_affected["status"] == "not_affected" and "not shipped" in not_affected["impact_statement"]
        fixed = by_word["Amazon Linux status: Fixed"]
        assert "ALAS2023-2099-1" in fixed["action_statement"]
        # Amazon gives dates, not instants: kept in the notes, never stretched into a time of day.
        assert (
            "first advisory released 2099-01-03" in fixed["status_notes"]
            and "record modified 2099-01-05" in fixed["status_notes"]
        )
        assert all(n["stated_at"] is None and n["revised_at"] is None for n in by_word.values())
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

    def test_a_cve_the_vulnerability_read_left_out_is_never_withdrawn(self) -> None:
        """A partial grid read returns some ids; a stored CVE it left out keeps its statements (review round 1)."""
        before = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
        current = [s["node"] for s in _nodes(before, vex.STATEMENT_TYPE)]
        after = vex.plan([parse_record(record(), CVE)], [CVE], current, [OTHER])  # the read returned OTHER only
        assert after.withdrawn == 0 and after.envelopes == []

    def test_streams_whose_joined_names_collide_are_still_two(self) -> None:
        """Review round 3: ("a/b", "c") and ("a", "b/c") must not share one stream."""
        rows = [
            {"name": "pkg", "platform": "a/b", "advisories": [], "status": "Fixed", "opt_in_repo": "c"},
            {"name": "pkg", "platform": "a", "advisories": [], "status": "Fixed", "opt_in_repo": "b/c"},
        ]
        p = vex.plan([parse_record(record(rows=rows), CVE)], [CVE], [], [CVE])
        streams = _nodes(p, vex.STREAM_TYPE)
        assert len(streams) == 2
        assert len({e["to_ref"] for e in _edges(p, vex.SCOPED_TO)}) == 2

    @pytest.mark.parametrize("field,value", [("name", "p" * 256), ("status", "S" * 65)])
    def test_a_claim_past_the_types_bounds_is_skipped_named_and_never_withdrawn(self, field, value) -> None:
        """One unstorable envelope would refuse the whole shared batch every run (review round 3)."""
        row = {
            "name": "p",
            "platform": "amzn2023",
            "advisories": [],
            "status": "Fixed",
            "opt_in_repo": None,
            field: value,
        }
        rec = parse_record(record(rows=[row]), CVE)
        held_claim = dict.fromkeys(vex.STATEMENT_FIELDS) | {
            "source_key": rec.statements[0].source_key,
            "state": "current",
        }
        p = vex.plan([rec], [CVE], [held_claim], [CVE])
        assert p.envelopes == [] and p.skipped_unwritable == 1 and p.withdrawn == 0

    def test_other_producers_and_other_keys_are_never_withdrawn(self) -> None:
        foreign = dict.fromkeys(vex.STATEMENT_FIELDS) | {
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
            rows = sorted(k for k in keys if k > params["after"])[:2]
            return {"rows": [{"source_key": k} for k in rows]}

        got = vex.read_current(execute, page=2)
        assert [r["source_key"] for r in got] == sorted(k for k in keys if k.startswith('["alas"'))
        assert len(calls) >= 2

    def test_a_read_failure_raises(self) -> None:
        def execute(query, params):
            raise RuntimeError("grid down")

        with pytest.raises(RuntimeError):
            vex.read_current(execute)


# -- Amazon's rating, through the shared builder --------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alas-4")
class TestRatings:
    def test_amazons_rating_is_one_current_rating_node_with_its_rates_edge(self) -> None:
        out = vex.Plan()
        vex.add_ratings(out, [parse_record(record(), CVE)], [CVE], {}, [CVE])
        nodes = _nodes(out, ratings.RATING_TYPE)
        assert out.ratings_current == 1 and len(nodes) == 1
        node = nodes[0]["node"]
        assert (node["source_key"], node["issuer"], node["rating"], node["scale"]) == (
            f"alas:{CVE}", "Amazon Linux", "Medium", "https://alas.aws.amazon.com/faqs.html",
        )  # fmt: skip
        assert node["cvss_score"] == 4.7 and node["cvss_version"] == "3.1"
        assert _edges(out, ratings.RATES)[0]["to_key"] == {
            "entity_type": ratings.VULNERABILITY_TYPE,
            "key": {"vuln_id": CVE},
        }

    def test_an_absent_record_withdraws_the_held_rating_whole(self) -> None:
        held = {
            f"alas:{CVE}": {
                "source_key": f"alas:{CVE}",
                "issuer": "Amazon Linux",
                "rating": "Medium",
                "scale": alas_mod.SCALE,
                "cvss_score": "4.7",
                "cvss_vector": "v",
                "cvss_version": "3.1",
            }
        }
        out = vex.Plan()
        vex.add_ratings(out, [], [CVE], held, [CVE])
        (node,) = [n["node"] for n in _nodes(out, ratings.RATING_TYPE)]
        assert out.ratings_withdrawn == 1 and node["state"] == "withdrawn"
        assert (node["rating"], node["cvss_score"], node["cvss_vector"]) == ("Medium", 4.7, "v")

    def test_a_held_rating_is_not_withdrawn_when_the_vulnerability_read_left_its_cve_out(self) -> None:
        held = {f"alas:{CVE}": {"source_key": f"alas:{CVE}", "rating": "Medium"}}
        out = vex.Plan()
        vex.add_ratings(out, [], [CVE], held, [OTHER])
        assert out.envelopes == [] and out.ratings_withdrawn == 0

    def test_a_cve_not_read_keeps_its_rating_and_none_for_unheld_cves(self) -> None:
        held = {f"alas:{CVE}": {"source_key": f"alas:{CVE}", "rating": "Medium"}}
        out = vex.Plan()
        vex.add_ratings(out, [parse_record(record(OTHER), OTHER)], [OTHER], held, [CVE])
        assert out.envelopes == []


# -- the hook in the grid write -------------------------------------------------------------------


class AlasGrid:
    """The grid reads the Amazon Linux plan makes, routed by the type each query names."""

    def __init__(self, held_vulns=(CVE,), statements=(), rated=(), fail_on: str | None = None):
        self.held_vulns, self.statements, self.rated, self.fail_on = (
            list(held_vulns),
            list(statements),
            list(rated),
            fail_on,
        )

    def execute(self, query, inputs):
        if self.fail_on and self.fail_on in query:
            raise RuntimeError("grid down")
        after = inputs.get("after", "")
        if vex.STATEMENT_TYPE in query:
            return {"rows": [r for r in self.statements if r["source_key"] > after]}
        if ratings.RATING_TYPE in query:
            return {"rows": [r for r in self.rated if r["source_key"] > after]}
        if "AS id" in query:  # the held-ids read
            return {"rows": [{"id": v} for v in sorted(self.held_vulns) if v > after]}
        return {"rows": []}  # the enrichment's own node read: nothing to patch here

    def batch(self, ops, **kw):
        raise AssertionError("no patch expected")


def _seeded(home):
    with _store(home) as store, store.transaction():
        store.put(CVE, alas_source.PUBLISHED, "2099-01-05", record())
    return home


def _enrich(home, grid, enabled=True):
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

    settings = parse_settings({"sources": {"alas": {"enabled": enabled}}})
    return gridwrite.enrich_grid(
        settings, home, execute=grid.execute, batch=grid.batch, overwrite_sources=(), precedence=("CNA",)
    )


@pytest.mark.spec("req-vuln-mosaic-alas-vex-7")
class TestHook:
    def test_statements_streams_and_rating_join_the_one_batch(self, home) -> None:
        out = _enrich(_seeded(home), AlasGrid())
        types = [n["entity"]["entity_type"] for n in out.grift_nodes]
        assert (
            types.count(vex.STATEMENT_TYPE) == 4
            and types.count(vex.STREAM_TYPE) == 4
            and types.count(ratings.RATING_TYPE) == 1
        )
        assert all(e["entity"]["entity_type"] == "edge" for e in out.grift_edges) and len(out.grift_edges) == 9
        assert (out.vex_current, out.ratings_current, out.alas_not_planned) == (4, 1, False)
        refs = [e["entity"]["ref"] for e in out.grift_nodes + out.grift_edges]
        assert len(refs) == len(set(refs)) and all(r.startswith("alas-") for r in refs)

    def test_a_failed_read_plans_nothing_and_is_named(self, home) -> None:
        out = _enrich(_seeded(home), AlasGrid(fail_on=vex.STATEMENT_TYPE))
        assert out.grift_nodes == [] and out.alas_not_planned
        assert any(p.startswith("alas: no statement or rating was written") for p in out.problems)

    def test_off_means_nothing_is_read_or_written(self, home) -> None:
        out = _enrich(_seeded(home), AlasGrid(fail_on=vex.STATEMENT_TYPE), enabled=False)
        assert out.grift_nodes == [] and not out.alas_not_planned and not out.problems


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-alas-vex-8")
def test_the_plan_lands_on_a_real_grid_and_a_status_change_withdraws() -> None:
    """End to end through grift_import with compliance_core >= 0.9.5 and computing_core >= 0.14.1 installed."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class
    from tap_grid.services import create_node

    assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": CVE}).success

    def land(p: vex.Plan) -> None:
        nodes = [e for e in p.envelopes if e["entity"]["entity_type"] != "edge"]
        edges = [e for e in p.envelopes if e["entity"]["entity_type"] == "edge"]
        result = grift_import(statements_document(nodes, edges))
        assert result.success, result.errors

    first = vex.plan([parse_record(record(), CVE)], [CVE], [], [CVE])
    vex.add_ratings(first, [parse_record(record(), CVE)], [CVE], {}, [CVE])
    land(first)
    land(first)  # a rerun of the same claims keeps one node each
    statement = get_model_class(vex.STATEMENT_TYPE)
    assert statement.objects.live().filter(state="current").count() == 4
    assert get_model_class(vex.STREAM_TYPE).objects.live().count() == 4
    assert get_model_class(ratings.RATING_TYPE).objects.live().count() == 1

    na = statement.objects.live().get(status="not_affected")
    stream = Edge.objects.live().get(from_entity=na.entity, edge_type=vex.SCOPED_TO).to_entity
    assert stream.entity_type == vex.STREAM_TYPE
    vuln = get_model_class(vex.VULNERABILITY_TYPE).objects.get(vuln_id=CVE)
    assert Edge.objects.live().get(from_entity=na.entity, edge_type=vex.ASSESSES).to_entity_id == vuln.entity_id

    current = [
        {name: getattr(row, name) for name in vex.STATEMENT_FIELDS}
        for row in statement.objects.live().filter(state="current")
    ]
    for row in current:
        for name in ("stated_at", "revised_at"):
            row[name] = row[name].isoformat() if row[name] is not None else None
    rows = json.loads(record())["affected_packages"]
    rows[1]["status"] = "Fixed"
    rows.append(
        {"name": "examplenew", "platform": "amzn2023", "advisories": [], "status": "UnderReview", "opt_in_repo": None}
    )
    second = vex.plan([parse_record(record(rows=rows), CVE)], [CVE], current, [CVE])
    land(second)
    assert statement.objects.live().get(pk=na.pk).state == "withdrawn"
    fixed_now = statement.objects.live().filter(state="current", status="fixed")
    assert fixed_now.count() == 2  # the earlier Fixed row and the changed one
    # an Amazon word with no OpenVEX equivalent lands as written: the statement's status is open
    # (req-compliance-core-vex-statement-3), so one new word never refuses the shared batch (review round 1)
    assert statement.objects.live().get(status="UnderReview").state == "current"
    assert statement.objects.live().filter(state="current").count() == 5
