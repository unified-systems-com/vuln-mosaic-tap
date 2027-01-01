"""The publisher's own advisory documents, read for the advisory ids on the grid (req-vuln-mosaic-alias-6;
vuln-mosaic-tap#177; George, Q486a, via atc2, 2026-12-31).

The documents here are built in the shape the publisher's advisory directory serves: a ``csaf_security_advisory``
whose tracking id is the advisory id, with one description note, its CVE ids as vulnerability entries, and no CWE
or CVSS. No real document is held in the corpus.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tap_plugin.vuln_mosaic import csaf, enrich
from tap_plugin.vuln_mosaic.advisory_index import AdvisoryIndex
from tap_plugin.vuln_mosaic.enrich import facts_for
from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError
from tap_plugin.vuln_mosaic.progress import Progress
from tap_plugin.vuln_mosaic.settings import SettingsError
from tap_plugin.vuln_mosaic.sources import csaf_vex as source
from tap_plugin.vuln_mosaic.store import RecordStore

from tap_cares.run_report import RunReport

from .conftest import FakeOpener, fetcher_for, make_context, run_settings
from .test_vuln_mosaic_alias import ORDER, Grid, _row, csaf_doc, hold_csaf, hold_epss, hold_kev, write
from .test_vuln_mosaic_csaf import AMAZON, CORPUS, FEED, METADATA_URL, VEX_DIR, _changes, sha

ADVISORY_DIR = "https://alas.aws.amazon.com/data/csaf/v2/advisories/"
WITH_ADVISORIES = {**FEED, "advisory_directory_url": ADVISORY_DIR}
ALAS = "ALAS2023-2026-3611"
PATH = "2026/alas2023-2026-3611.json"
URL = ADVISORY_DIR + PATH
LISTED = "2026-12-31T23:01:33Z"
CVES = ("CVE-2026-0002", "CVE-2026-0001")  # in the document's order, which is not sorted


def advisory(advisory_id: str = ALAS, cves: tuple[str, ...] = CVES, **document: Any) -> bytes:
    doc = {
        "category": "csaf_security_advisory",
        "csaf_version": "2.0",
        "title": advisory_id,
        "publisher": {"category": "vendor", "name": "Amazon Linux", "namespace": csaf.AMAZON_LINUX_NAMESPACE},
        "notes": [{"category": "description", "title": "Issue Overview", "text": "  Two flaws in the example package.  "}],
        "references": [{"category": "self", "summary": "Canonical URL", "url": f"https://alas.aws.amazon.com/AL2023/{advisory_id}.html"}],
        "tracking": {"id": advisory_id, "initial_release_date": "2026-12-01T00:00:00Z", "current_release_date": LISTED},
        "aggregate_severity": {"text": "Important"},
    }
    doc.update(document)
    return json.dumps({"document": doc, "product_tree": {}, "vulnerabilities": [{"cve": c, "product_status": {"fixed": ["x"]}} for c in cves]}).encode()


@pytest.fixture
def home(data_home):  # type: ignore[no-untyped-def]
    return data_home


def settings(feed: dict[str, Any] | None = None):  # type: ignore[no-untyped-def]
    return run_settings({"sources": {"csaf_vex": {"enabled": True, "feeds": [WITH_ADVISORIES if feed is None else feed]}}})


def routes(body: bytes | None = None, changed: str = LISTED, **override: Any) -> dict[str, Any]:
    body = advisory() if body is None else body
    out: dict[str, Any] = {
        METADATA_URL: ((CORPUS / "provider-metadata.json").read_bytes(), {}),
        VEX_DIR + "changes.csv": (_changes(("2024/cve-2024-6387.json", "2024-07-04T00:00:00Z")), {}),
        ADVISORY_DIR + "changes.csv": (_changes((PATH, changed), ("2026/alas2kernel-5.10-2026-123.json", "2026-01-01T00:00:00Z")), {}),
        URL: (body, {}),
        URL + ".sha512": (sha(body), {}),
    }
    out.update(override)
    return out


def ctx(home, clock, opener, ids=(ALAS,), feed=None):  # type: ignore[no-untyped-def]
    made = make_context(home, None, clock, settings(feed), fetcher_for(opener))
    made.grid_ids = tuple(ids)
    made.csaf_max_concurrent_requests = 2
    return made


def store_of(home):  # type: ignore[no-untyped-def]
    return RecordStore.open_writer(home, source.SOURCE)


def urls(opener: FakeOpener) -> list[str]:
    return [url for url, _ in opener.requests]


def hold_advisory(home, raw: bytes | None = None, advisory_id: str = ALAS) -> None:  # type: ignore[no-untyped-def]
    hold_csaf(home)  # records the feed's publisher, as a refresh does
    feed = settings().sources["csaf_vex"].feeds[0]
    with store_of(home) as store:
        store.put(source.advisory_record_id(feed, advisory_id), source.PUBLISHED, LISTED, advisory() if raw is None else raw)


def index(home) -> AdvisoryIndex:  # type: ignore[no-untyped-def]
    return AdvisoryIndex(home, settings())


# -- the setting -----------------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-6")
class TestSetting:
    def test_the_advisory_directory_is_optional_and_nothing_defaults_it(self) -> None:
        assert settings(FEED).sources["csaf_vex"].feeds[0].advisory_directory_url is None
        feed = settings().sources["csaf_vex"].feeds[0]
        assert feed.advisory_directory_url == ADVISORY_DIR and feed.hosts == {"alas.aws.amazon.com"}

    @pytest.mark.parametrize("bad", ["http://alas.aws.amazon.com/a/", "https://alas.aws.amazon.com/a", "", 7])
    def test_a_url_of_another_shape_is_refused(self, bad) -> None:  # type: ignore[no-untyped-def]
        with pytest.raises(SettingsError):
            settings({**FEED, "advisory_directory_url": bad})

    def test_the_provider_metadata_must_list_it_and_it_must_be_the_publishers_host(self) -> None:
        metadata = (CORPUS / "provider-metadata.json").read_bytes()
        assert csaf.check_provider_metadata(metadata, settings().sources["csaf_vex"].feeds[0]) == AMAZON
        for other in ("https://alas.aws.amazon.com/data/csaf/v2/other/", "https://example.test/data/csaf/v2/advisories/"):
            with pytest.raises(IntegrityError):
                csaf.check_provider_metadata(metadata, settings({**FEED, "advisory_directory_url": other}).sources["csaf_vex"].feeds[0])


# -- the list and the document ---------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-6")
class TestParse:
    def test_the_list_gives_each_advisory_its_path_by_the_id_in_its_file_name(self) -> None:
        listed = csaf.parse_advisory_changes(_changes((PATH, LISTED), ("2026/alas2kernel-5.10-2026-123.json", "2026-01-01T00:00:00Z"), ("2018/alas2-2018-996.json", "2018-04-20T00:00:00Z")))
        assert listed[ALAS] == csaf.Change(PATH, LISTED)
        assert set(listed) == {ALAS, "ALAS2KERNEL-5.10-2026-123", "ALAS2-2018-996"}

    @pytest.mark.parametrize("rows", [
        [("2026/cve-2026-0001.json", LISTED)], [("alas2-2026-1.json", LISTED)], [("2026/alas2-2026-1.json", "yesterday")],
        [("2026/ALAS2-2026-1.json", LISTED)], [("2026/alas2-2026-1.json", LISTED), ("2025/alas2-2026-1.json", LISTED)],
        [("2026/alas2.json", LISTED)], [("../2026/alas2-2026-1.json", LISTED)],
    ])
    def test_one_bad_row_refuses_the_whole_list(self, rows) -> None:  # type: ignore[no-untyped-def]
        with pytest.raises(IntegrityError):
            csaf.parse_advisory_changes(_changes(*rows))

    def test_the_document_gives_the_advisorys_cves_description_dates_and_address(self) -> None:
        record = csaf.parse_advisory(advisory(), ALAS, AMAZON)
        assert record.cve_ids == CVES and record.description == "  Two flaws in the example package.  "
        assert (record.published, record.updated) == ("2026-12-01T00:00:00Z", LISTED)
        assert record.url == f"https://alas.aws.amazon.com/AL2023/{ALAS}.html"
        bare = csaf.parse_advisory(advisory(cves=(), notes=[], references=[]), ALAS, AMAZON)
        assert (bare.cve_ids, bare.description, bare.url) == ((), None, None)
        assert csaf.parse_advisory(advisory(cves=("CVE-2026-0001", "CVE-2026-0001")), ALAS, AMAZON).cve_ids == ("CVE-2026-0001",)

    @pytest.mark.parametrize("raw", [
        advisory("ALAS2-2026-1"),  # another advisory's document served at this one's path
        advisory(publisher={"namespace": "https://example.test", "name": "Someone"}),
        advisory(category="csaf_vex"),
        advisory(cves=("RHSA-2026:1",)),
        advisory(tracking="x"),
        b"[]", b"not json", json.dumps({"document": 7}).encode(),
        json.dumps({"document": json.loads(advisory())["document"], "vulnerabilities": {"cve": "CVE-2026-0001"}}).encode(),
    ])
    def test_a_document_that_is_not_this_advisorys_or_not_the_shape_is_refused(self, raw) -> None:  # type: ignore[no-untyped-def]
        with pytest.raises(IntegrityError):
            csaf.parse_advisory(raw, ALAS, AMAZON)


# -- the source ------------------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-6")
class TestSource:
    def test_an_advisory_id_on_the_grid_has_its_document_fetched_checked_and_held(self, home, clock) -> None:
        opener = FakeOpener(routes())
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, opener, ids=(ALAS, "CVE-2099-0001")), store)
            assert out.ok, out.error
            assert urls(opener) == [METADATA_URL, VEX_DIR + "changes.csv", ADVISORY_DIR + "changes.csv", URL, URL + ".sha512"]
            assert (out.counts["advisories_published"], out.counts["grid_advisory_ids"]) == (1, 1)
            held = store.get(f"advisory:amazon/{ALAS}")
            assert held.state == source.PUBLISHED and held.date_updated == LISTED and held.raw == advisory()

    def test_an_unchanged_document_is_not_fetched_again_and_a_changed_one_is(self, home, clock) -> None:
        with store_of(home) as store:
            source.refresh(ctx(home, clock, FakeOpener(routes())), store)
            again = FakeOpener(routes())
            out = source.refresh(ctx(home, clock, again), store)
            assert URL not in urls(again) and out.counts["advisories_unchanged"] == 1 and out.ok
            newer = FakeOpener(routes(changed="2027-01-01T00:00:00Z"))
            assert source.refresh(ctx(home, clock, newer), store).counts["advisories_published"] == 1

    def test_a_feed_that_states_no_advisory_directory_asks_for_nothing_more(self, home, clock) -> None:
        opener = FakeOpener(routes())
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, opener, feed=FEED), store)
            assert out.ok and urls(opener) == [METADATA_URL, VEX_DIR + "changes.csv"] and store.held_ids() == set()

    def test_a_feed_whose_own_list_cannot_be_read_is_skipped_whole_advisories_included(self, home, clock) -> None:
        opener = FakeOpener(routes(**{VEX_DIR + "changes.csv": 500}))
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, opener), store)
            assert not out.ok and out.counts["feeds_failed"] == 1 and ADVISORY_DIR + "changes.csv" not in urls(opener)
            again = FakeOpener(routes())
            assert source.refresh(ctx(home, clock, again), store).counts["advisories_published"] == 1, "read the next run"

    def test_with_no_advisory_id_on_the_grid_the_list_is_not_asked_for(self, home, clock) -> None:
        opener = FakeOpener(routes())
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, opener, ids=("CVE-2099-0001",)), store)
        assert out.ok and ADVISORY_DIR + "changes.csv" not in urls(opener)

    def test_an_id_the_list_does_not_name_is_counted_and_its_held_copy_is_kept(self, home, clock) -> None:
        with store_of(home) as store:
            source.refresh(ctx(home, clock, FakeOpener(routes())), store)
            gone = FakeOpener(routes(**{ADVISORY_DIR + "changes.csv": (_changes(("2018/alas2-2018-996.json", "2018-04-20T00:00:00Z")), {})}))
            out = source.refresh(ctx(home, clock, gone, ids=(ALAS, "ALAS2-2099-1")), store)
            assert out.ok and out.counts["advisories_unlisted"] == 2 and URL not in urls(gone)
            assert store.get(f"advisory:amazon/{ALAS}").state == source.PUBLISHED, "nothing here withdraws"

    def test_a_list_that_cannot_be_read_leaves_the_source_incomplete_and_keeps_what_is_held(self, home, clock) -> None:
        with store_of(home) as store:
            source.refresh(ctx(home, clock, FakeOpener(routes())), store)
            for bad in (500, (b'"2026/cve-2026-0001.json","2026-01-01T00:00:00Z"\n', {})):
                out = source.refresh(ctx(home, clock, FakeOpener(routes(**{ADVISORY_DIR + "changes.csv": bad}))), store)
                assert out.ok and out.incomplete and out.counts["advisory_lists_failed"] == 1
                assert store.get(f"advisory:amazon/{ALAS}").raw == advisory() and out.items_failed == [ALAS], "each advisory asked for is named"

    def test_a_listed_document_not_served_leaves_the_source_incomplete_and_the_held_copy_is_kept(self, home, clock) -> None:
        with store_of(home) as store:
            source.refresh(ctx(home, clock, FakeOpener(routes())), store)
            out = source.refresh(ctx(home, clock, FakeOpener(routes(changed="2027-01-01T00:00:00Z", **{URL: 404}))), store)
            assert out.ok and out.incomplete and out.counts["advisories_failed"] == 1 and store.get(f"advisory:amazon/{ALAS}").date_updated == LISTED

    @pytest.mark.parametrize("body", [advisory("ALAS2-2026-1"), b"{", advisory(category="csaf_vex")])
    def test_a_document_that_is_not_the_advisorys_is_quarantined_and_the_held_copy_is_kept(self, home, clock, body) -> None:  # type: ignore[no-untyped-def]
        with store_of(home) as store:
            source.refresh(ctx(home, clock, FakeOpener(routes())), store)
            report = RunReport()
            context = ctx(home, clock, FakeOpener(routes(body, changed="2027-01-01T00:00:00Z")))
            context.progress = Progress(report)
            out = source.refresh(context, store)
            assert out.ok and out.incomplete and out.counts["advisories_quarantined"] == 1 and store.get(f"advisory:amazon/{ALAS}").raw == advisory()
            assert [key for key, _ in store.quarantined()] == [f"advisory:amazon/{ALAS}"]
            (warned,) = report.entries("warn")
            assert warned["message_code"] == "CSAF_ADVISORY_QUARANTINED", "named, with its size"
            assert (warned["message_data"]["advisory"], warned["message_data"]["bytes"]) == (ALAS, len(body))

    def test_a_digest_that_does_not_match_is_quarantined(self, home, clock) -> None:
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, FakeOpener(routes(**{URL + ".sha512": (sha(b"other"), {})}))), store)
            assert out.ok and out.incomplete and out.counts["advisories_quarantined"] == 1 and store.get(f"advisory:amazon/{ALAS}") is None

    def test_a_document_over_the_record_limit_is_quarantined_named_with_the_limit_and_stays_unresolved(self, home, clock) -> None:
        big = advisory(notes=[{"category": "description", "text": "x" * MAX_RECORD_BYTES}])
        report = RunReport()
        with store_of(home) as store:
            context = ctx(home, clock, FakeOpener(routes(big)))
            context.progress = Progress(report)
            out = source.refresh(context, store)
            assert out.ok and out.incomplete and out.counts["advisories_quarantined"] == 1 and store.get(f"advisory:amazon/{ALAS}") is None
            assert [key for key, _ in store.quarantined()] == [f"advisory:amazon/{ALAS}"]
        (warned,) = report.entries("warn")
        data = warned["message_data"]
        assert (warned["message_code"], data["advisory"], data["limit_bytes"]) == ("CSAF_ADVISORY_QUARANTINED", ALAS, MAX_RECORD_BYTES)
        assert facts_for(ALAS, home, precedence=ORDER, advisories=index(home)).unresolved

    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refusal_stops_the_source_for_the_run(self, home, clock, status) -> None:  # type: ignore[no-untyped-def]
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, FakeOpener(routes(**{URL: status}))), store)
        assert not out.ok and f"HTTP {status}" in out.error


# -- resolving and the node's facts ----------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-alias-6")
class TestResolution:
    def test_an_advisory_resolves_from_its_own_document_with_none_of_its_cves_on_the_grid(self, home) -> None:
        hold_advisory(home)
        found = index(home)
        assert found.cves(ALAS) == ("CVE-2026-0001", "CVE-2026-0002") and found.unreadable == 0
        assert enrich.alias_cves(ALAS, home, advisories=found) == ("CVE-2026-0001", "CVE-2026-0002")

    def test_the_node_gets_the_advisorys_description_dates_address_and_aliases_and_nothing_else(self, home) -> None:
        hold_advisory(home)
        hold_kev(home, {"CVE-2026-0001": "2026-12-02"})
        hold_epss(home, {"CVE-2026-0002": (0.4, 0.9)})
        facts = facts_for(ALAS, home, precedence=ORDER, advisories=index(home))
        v = facts.values
        assert not facts.unresolved
        assert v["description"] == "Two flaws in the example package." and v["record_url"] == f"https://alas.aws.amazon.com/AL2023/{ALAS}.html"
        assert (v["published_at"], v["record_updated_at"]) == ("2026-12-01T00:00:00Z", LISTED)
        assert v["aliases"] == ["CVE-2026-0001", "CVE-2026-0002"] and v["kev"] is True and v["epss_score"] == 0.4
        assert not {"title", "cvss_score", "cvss_vector", "cvss_source"} & v.keys(), "no title and no CVSS: the document has none"
        assert (v["cwes"], v["cwes_source"]) == ([], "inherited"), "no CVE record is held: an empty inherited list, never written (alias-7)"

    def test_an_advisory_that_names_no_cve_is_resolved_by_its_document_alone(self, home) -> None:
        hold_advisory(home, advisory(cves=()))
        facts = facts_for(ALAS, home, precedence=ORDER, advisories=index(home))
        assert not facts.unresolved and "aliases" not in facts.values and facts.values["description"]

    def test_an_own_document_that_names_no_cve_is_the_whole_answer(self, home) -> None:
        held = csaf_doc("CVE-2024-6387").replace(b"ALAS2023-2024-649", ALAS.encode())
        hold_csaf(home, "CVE-2024-6387", raw={"CVE-2024-6387": held})
        assert index(home).cves(ALAS) == ("CVE-2024-6387",), "with no own document, the CVE document that names it answers"
        hold_advisory(home, advisory(cves=()))
        found = index(home)
        assert found.cves(ALAS) == () and enrich.alias_cves(ALAS, home, advisories=found) == ()
        facts = facts_for(ALAS, home, precedence=ORDER, advisories=found)
        assert not facts.unresolved and "aliases" not in facts.values

    def test_without_its_own_document_an_advisory_resolves_as_before(self, home) -> None:
        hold_csaf(home, "CVE-2024-6387")
        found = index(home)
        assert found.cves("ALAS2023-2024-649") == ("CVE-2024-6387",) and found.record("ALAS2023-2024-649") is None
        facts = facts_for("ALAS2-2099-1", home, precedence=ORDER, advisories=found)
        assert facts.unresolved and facts.values == {}

    def test_a_held_advisory_document_is_not_taken_for_a_cve_document(self, home) -> None:
        hold_csaf(home, "CVE-2024-6387")
        hold_advisory(home)
        found = index(home)
        assert found.cves("ALAS2023-2024-649") == ("CVE-2024-6387",)
        assert (found.documents, found.unreadable) == (1, 0), "the scan of CVE documents does not meet the advisory's"

    def test_a_held_document_that_can_no_longer_be_read_is_counted_and_not_used(self, home) -> None:
        hold_advisory(home, b"{")
        found = index(home)
        assert found.record(ALAS) is None and found.cves(ALAS) == () and found.unreadable >= 1
        assert facts_for(ALAS, home, precedence=ORDER, advisories=found).unresolved

    def test_a_feed_that_no_longer_states_the_directory_does_not_use_a_copy_held_from_when_it_did(self, home) -> None:
        hold_advisory(home)
        without = AdvisoryIndex(home, settings(FEED))
        assert without.record(ALAS) is None and without.cves(ALAS) == ()
        assert facts_for(ALAS, home, precedence=ORDER, advisories=without).unresolved, "as before the setting existed"
        assert index(home).record(ALAS) is not None, "stated again, the held copy answers again"

    def test_a_source_that_is_off_is_not_read(self, home) -> None:
        hold_advisory(home)
        off = AdvisoryIndex(home, run_settings({}))
        assert off.record(ALAS) is None and off.cves(ALAS) == ()


@pytest.mark.spec("req-vuln-mosaic-alias-6")
def test_the_grid_write_gives_an_advisory_node_its_own_documents_facts(home) -> None:
    hold_advisory(home)
    hold_kev(home, {"CVE-2026-0001": "2026-12-02"})
    hold_epss(home, {"CVE-2026-0002": (0.4, 0.9)})
    on = {"sources": {"csaf_vex": {"enabled": True, "feeds": [WITH_ADVISORIES]}}}
    grid = Grid([_row(1, ALAS), _row(2, "ALAS2-2099-1")])
    out = write(grid, home, on)
    patch = grid.patches["eid-1"]
    assert patch["description"] == "Two flaws in the example package." and patch["aliases"] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert patch["record_url"] == f"https://alas.aws.amazon.com/AL2023/{ALAS}.html" and patch["kev"] is True and patch["epss_score"] == 0.4
    assert {"published_at", "record_updated_at"} <= patch.keys() and not {"title", "cwes", "cvss_score"} & patch.keys()
    assert "eid-2" not in grid.patches and (out.patched, out.failed, out.unresolved) == (1, 0, 1), "an id the publisher's list never gave stays reported"
    again = Grid([_row(1, ALAS, **patch)])
    assert write(again, home, on).patched == 0 and not again.batches, "a second run writes nothing"


@pytest.mark.spec("req-vuln-mosaic-alias-6")
def test_a_refresh_then_a_grid_write_resolve_an_advisory_none_of_whose_cves_is_on_the_grid(home, clock) -> None:
    """The whole path for the ids a grid write reported run after run: the grid holds the advisory id and neither
    of its CVEs, and no CVE document held names the advisory."""
    on = {"sources": {"csaf_vex": {"enabled": True, "feeds": [WITH_ADVISORIES]}}}
    before = Grid([_row(1, ALAS)])
    assert write(before, home, on).unresolved == 1 and not before.batches, "before the refresh the id is in nothing held"
    with store_of(home) as store:
        out = source.refresh(ctx(home, clock, FakeOpener(routes()), ids=(ALAS,)), store)
        assert out.ok and not out.incomplete and out.counts["advisories_published"] == 1
        assert sorted(store.held_ids()) == [f"advisory:amazon/{ALAS}"], "no CVE document is held: neither CVE was asked for"
    grid = Grid([_row(1, ALAS)])
    written = write(grid, home, on)
    assert (written.patched, written.unresolved, written.failed) == (1, 0, 0)
    patch = grid.patches["eid-1"]
    assert patch["aliases"] == ["CVE-2026-0001", "CVE-2026-0002"] and patch["description"] == "Two flaws in the example package."
    assert "title" not in patch, "the publisher's title is the advisory id again, so none is written"


@pytest.mark.spec("req-vuln-mosaic-alias-6")
def test_a_failed_advisory_pass_does_not_cost_the_cve_documents_their_run(home, clock) -> None:
    from .test_vuln_mosaic_csaf import CVE, DOC_URL, doc
    from .test_vuln_mosaic_csaf import PATH as CVE_PATH

    served = routes(**{VEX_DIR + "changes.csv": (_changes((CVE_PATH, "2026-12-11T10:00:00Z")), {}), DOC_URL: (doc(), {}), DOC_URL + ".sha512": (sha(doc()), {})})
    for broken in ({ADVISORY_DIR + "changes.csv": 500}, {URL: 404}, {URL + ".sha512": (sha(b"other"), {})}):
        with store_of(home) as store:
            out = source.refresh(ctx(home, clock, FakeOpener({**served, **broken}), ids=(CVE, ALAS)), store)
            assert out.ok and out.incomplete and out.error is None, "incomplete, never failed"
            assert store.get(f"amazon/{CVE}").raw == doc(), "the CVE document read earlier in the run is held"
            assert store.facts().checked_at is not None, "and the source's check time moved"
            assert store.get(f"advisory:amazon/{ALAS}") is None


@pytest.mark.spec("req-vuln-mosaic-alias-6")
@pytest.mark.parametrize("broken", [{URL: 404}, {URL + ".sha512": (sha(b"other"), {})}, {ADVISORY_DIR + "changes.csv": 500}])
def test_an_advisory_that_failed_one_run_is_fetched_again_the_next(home, clock, broken) -> None:  # type: ignore[no-untyped-def]
    """The fetch goes by the held copy against the listed change, never by the source's check time, which an
    incomplete run moves."""
    with store_of(home) as store:
        failed = source.refresh(ctx(home, clock, FakeOpener(routes(**broken))), store)
        assert failed.incomplete and store.facts().checked_at is not None and store.get(f"advisory:amazon/{ALAS}") is None
        opener = FakeOpener(routes())
        out = source.refresh(ctx(home, clock, opener), store)
        assert URL in urls(opener) and out.ok and not out.incomplete and out.counts["advisories_published"] == 1
        assert store.get(f"advisory:amazon/{ALAS}").raw == advisory()


@pytest.mark.spec("req-vuln-mosaic-alias-6")
def test_each_feeds_list_read_message_counts_that_feed_alone(home, clock) -> None:
    """Two feeds that both state an advisory directory, neither listing the id asked for: each says 0 of 1 listed.
    The count on the outcome runs across feeds and must not be what a feed's own message subtracts."""
    second_url = METADATA_URL.replace("/.well-known/", "/second/")
    second_metadata = json.loads((CORPUS / "provider-metadata.json").read_bytes())
    second_metadata["canonical_url"] = second_url
    feeds = [WITH_ADVISORIES, {**WITH_ADVISORIES, "name": "amazon2", "provider_metadata_url": second_url}]
    served = routes(**{
        second_url: (json.dumps(second_metadata).encode(), {}),
        ADVISORY_DIR + "changes.csv": (_changes(("2018/alas2-2018-996.json", "2018-04-20T00:00:00Z")), {}),
    })  # fmt: skip
    report = RunReport()
    made = make_context(home, None, clock, run_settings({"sources": {"csaf_vex": {"enabled": True, "feeds": feeds}}}), fetcher_for(FakeOpener(served)))
    made.grid_ids, made.csaf_max_concurrent_requests, made.progress = (ALAS,), 2, Progress(report)
    with store_of(home) as store:
        out = source.refresh(made, store)
    assert out.ok, out.error
    read = [e["message_data"] for e in report.entries("info") if e["message_code"] == "CSAF_ADVISORY_LIST_READ"]
    assert [(d["feed"], d["grid_listed"], d["to_fetch"]) for d in read] == [("amazon", 0, 0), ("amazon2", 0, 0)]
    assert all("0 of the grid's 1 advisory id(s)" in e["message"] for e in report.entries("info") if e["message_code"] == "CSAF_ADVISORY_LIST_READ")
    assert out.counts["advisories_unlisted"] == 2, "the outcome's count is across feeds"
