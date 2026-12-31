"""One NVD request failing never ends the NVD source (vuln-mosaic-tap#106; req-vuln-mosaic-nvd-4 to -10). No network."""

from __future__ import annotations

import json
from collections.abc import Callable
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from tap_plugin.vuln_mosaic import refresh as refresh_mod
from tap_plugin.vuln_mosaic.fetch import Fetcher, TransportError
from tap_plugin.vuln_mosaic.settings import parse_settings
from tap_plugin.vuln_mosaic.sources import nvd
from tap_plugin.vuln_mosaic.store import RecordStore

from .conftest import FakeResponse, make_context

FIRST, MIDDLE, LAST = "CVE-2021-44228", "CVE-2022-22965", "CVE-2023-4863"
HELD = "CVE-2014-0160"
CURSOR = "2026-10-18T12:00:00Z"
ONLY_NVD = {
    "sources": {
        "cvelist": {"enabled": False}, "kev": {"enabled": False}, "epss": {"enabled": False}, "nvd": {"enabled": True},
    },
    "grid": {"enabled": False},
}


@pytest.fixture
def home(data_home):
    return data_home


def item(cve_id: str, status: str = "Analyzed") -> dict:
    return {"cve": {"id": cve_id, "vulnStatus": status, "lastModified": "2026-10-01T00:00:00.000"}}


def by_id_url(*cve_ids: str) -> str:
    return f"{nvd.BASE}?{urlencode({'cveIds': ','.join(cve_ids)}, safe=',')}"


@pytest.fixture(autouse=True)
def one_id_per_request(monkeypatch) -> None:
    """These tests are about what one request failing does, so each asks for one CVE per request. What a request
    of many ids does is ``test_vuln_mosaic_nvd_batch.py``."""
    monkeypatch.setattr(nvd, "IDS_PER_REQUEST", 1)


class Timeout(TimeoutError):
    """What a socket timeout raises (``socket.timeout`` is ``TimeoutError``)."""


class StalledBody(FakeResponse):
    def read(self, *_a, **_k):  # type: ignore[no-untyped-def]
        raise TimeoutError("timed out")


class NvdOpener:
    """Answers by-id requests from ``records`` and changes queries with ``changed``; ``stall`` names the requests
    that time out, either before the answer (``"open"``) or while the body is read (``"body"``)."""

    def __init__(self, records: dict[str, dict], changed: list[dict] | None = None,
                 stall: Callable[[str], str | None] = lambda url: None) -> None:
        self.records, self.changed, self.stall, self.requests = records, changed or [], stall, []

    def open(self, request, timeout):  # type: ignore[no-untyped-def]
        url = request.full_url
        self.requests.append(url)
        how = self.stall(url)
        if how == "open":
            raise Timeout("timed out")
        query = parse_qs(urlsplit(url).query)
        if "cveIds" in query:
            found = [self.records[c] for c in query["cveIds"][0].split(",") if c in self.records]
            body = {"vulnerabilities": found, "totalResults": len(found), "resultsPerPage": len(found)}
        else:
            body = {"vulnerabilities": self.changed, "totalResults": len(self.changed), "resultsPerPage": 2000}
        if how == "body":
            return StalledBody(b"", {}, url)
        return FakeResponse(json.dumps(body).encode(), {}, url)


def want(home, *ids: str) -> None:
    (home / "wanted").mkdir(parents=True, exist_ok=True)
    (home / "wanted" / "t.json").write_text(json.dumps({"ids": list(ids)}))


def hold(home, cve_id: str) -> None:
    """A record already held, and a cursor, so the run has a changes pass to make."""
    with RecordStore.open_writer(home, "nvd") as store, store.transaction():
        store.put(cve_id, "Received", None, json.dumps(item(cve_id, "Received")).encode())
        store.set_meta("last_mod_end", CURSOR)


def nvd_run(home, clock, opener):
    ctx = make_context(home, None, clock, parse_settings({"sources": {"nvd": {"enabled": True}}}),
                       lambda hosts: Fetcher(hosts, opener))
    with RecordStore.open_writer(home, "nvd") as store:
        out = nvd.refresh(ctx, store, sleep=lambda s: None)
        return out, store.held_ids(), store.get_meta("last_mod_end"), store.facts().checked_at


def stall_middle(how: str) -> Callable[[str], str | None]:
    return lambda url: how if url == by_id_url(MIDDLE) else None


@pytest.mark.parametrize("how", ["open", "body"])
def test_one_cve_timing_out_mid_loop_leaves_the_rest_fetched(home, clock, how) -> None:  # nvd-4
    want(home, FIRST, MIDDLE, LAST)
    opener = NvdOpener({c: item(c) for c in (FIRST, MIDDLE, LAST)}, stall=stall_middle(how))
    out, held, cursor, checked = nvd_run(home, clock, opener)
    assert by_id_url(LAST) in opener.requests  # the loop went on past the timeout
    assert held == {FIRST, LAST}  # the failed one stays missing, so the next run asks again
    assert out.ok and out.incomplete and out.items_failed == [MIDDLE]
    assert out.counts["by_id_failed"] == 1 and out.counts["stored"] == 2
    # A by-id failure is unresolved: the cursor and the freshness facts stay where they were (nvd-7).
    assert cursor is None and checked is None


def test_the_changes_pass_runs_even_when_a_cve_failed(home, clock) -> None:  # nvd-5
    hold(home, HELD)
    want(home, HELD, FIRST, MIDDLE)
    opener = NvdOpener({c: item(c) for c in (FIRST, MIDDLE)}, changed=[item(HELD)], stall=stall_middle("open"))
    out, held, cursor, _ = nvd_run(home, clock, opener)
    changes = [u for u in opener.requests if "lastModStartDate" in u]
    assert changes and opener.requests.index(changes[0]) < opener.requests.index(by_id_url(FIRST))
    with RecordStore.open_writer(home, "nvd") as store:
        assert store.get(HELD).state == "Analyzed"  # the held record was brought current
    assert out.ok and out.incomplete and out.items_failed == [MIDDLE] and held == {HELD, FIRST}
    assert cursor == CURSOR


def test_a_cve_the_changes_pass_stored_is_not_asked_for_by_id(home, clock) -> None:  # nvd-5 (review round 1)
    hold(home, HELD)
    want(home, HELD, FIRST)
    opener = NvdOpener({}, changed=[item(HELD), item(FIRST)], stall=lambda url: "open" if "cveIds" in url else None)
    out, held, _, _ = nvd_run(home, clock, opener)
    assert by_id_url(FIRST) not in opener.requests and held == {HELD, FIRST}
    assert out.ok and not out.incomplete and out.items_failed == []


def test_the_counts_and_ids_are_in_the_run_report(home, clock, monkeypatch) -> None:  # nvd-6
    from tap_plugin.vuln_mosaic.collectors.refresh import collector as mod

    from .test_vuln_mosaic_refresh import collector_run

    want(home, FIRST, MIDDLE, LAST)
    opener = NvdOpener({c: item(c) for c in (FIRST, MIDDLE, LAST)}, stall=stall_middle("open"))
    report = refresh_mod.run_refresh(
        home, settings=parse_settings(ONLY_NVD), now=clock, fetcher_factory=lambda hosts: Fetcher(hosts, opener),
        sleep=lambda s: None,
    )
    assert report.incomplete_sources == ["nvd"] and report.failed_sources == [] and not report.clean
    assert report.summary() == "incomplete: nvd (1 failed)"
    ctx, sealed, _ = collector_run(mod, monkeypatch, home, report, settings=ONLY_NVD)
    scope = next(s for s in sealed.report["scopes"] if (s["kind"], s["key"]) == ("source", "nvd"))
    assert (scope["status"], scope["reason"]) == ("partial", "items_failed")
    assert MIDDLE in scope["message"] and scope["message"].startswith("1 CVE(s) not fetched, their request failed")
    assert (sealed.conclusion, sealed.conclusion_reason) == ("partial", "scope_partial")  # never complete
    warned = [e for e in ctx.report.entries("warn") if e["message_code"] == "SOURCE_INCOMPLETE"]
    assert warned and warned[0]["message_data"]["items_failed"] == [MIDDLE]
    assert warned[0]["message_data"]["counts"]["by_id_failed"] == 1
    assert sealed.report["counts"]["component"]["nvd.by_id_failed"] == 1
    assert not any(e["message_code"] == "SOURCE_FAILED" for e in ctx.report.entries("error"))


def test_every_request_failing_reads_as_unreachable(home, clock) -> None:  # nvd-8
    want(home, FIRST, MIDDLE, LAST)
    opener = NvdOpener({}, stall=lambda url: "open")
    out, held, _, _ = nvd_run(home, clock, opener)
    assert len(opener.requests) == 3 and held == set()
    assert not out.ok and out.error.startswith("NVD unreachable: all 3 request(s) failed (3 CVE(s))")
    assert out.items_failed == [FIRST, MIDDLE, LAST] and out.counts["by_id_failed"] == 3
    assert refresh_mod.source_status(out) == ("failed", "source_failed")


def test_the_changes_query_failing_reads_as_unreachable(home, clock) -> None:  # nvd-8
    hold(home, HELD)
    want(home, HELD, FIRST)
    opener = NvdOpener({FIRST: item(FIRST)}, stall=lambda url: "open" if "lastModStartDate" in url else None)
    out, held, cursor, _ = nvd_run(home, clock, opener)
    assert not out.ok and out.error.startswith("NVD unreachable: the changes query failed")
    assert by_id_url(FIRST) not in opener.requests and held == {HELD} and cursor == CURSOR
    assert refresh_mod.source_status(out) == ("failed", "source_failed")


def test_a_changes_pass_that_made_no_request_proves_nothing(home, clock) -> None:  # nvd-8 (review round 2)
    hold(home, HELD)
    with RecordStore.open_writer(home, "nvd") as store, store.transaction():
        store.set_meta("last_mod_end", "2026-10-19T12:00:00Z")  # the clock's own now: no window to read
    want(home, HELD, FIRST)
    opener = NvdOpener({}, stall=lambda url: "open")
    out, _, _, _ = nvd_run(home, clock, opener)
    assert opener.requests == [by_id_url(FIRST)]
    assert not out.ok and out.error.startswith("NVD unreachable: all 1 request(s) failed (1 CVE(s))")


def test_by_id_all_failing_is_not_unreachable_when_the_changes_query_answered(home, clock) -> None:  # nvd-8
    hold(home, HELD)
    want(home, HELD, FIRST)
    opener = NvdOpener({FIRST: item(FIRST)}, changed=[item(HELD)], stall=lambda url: "open" if "cveIds" in url else None)
    out, _, _, _ = nvd_run(home, clock, opener)
    assert out.ok and out.incomplete and out.items_failed == [FIRST]
    assert refresh_mod.source_status(out) == ("partial", "items_failed")


def test_a_refusal_still_ends_the_source(home, clock) -> None:  # nvd-4: only a transport failure is per-CVE
    import urllib.error

    class Refusing(NvdOpener):
        def open(self, request, timeout):  # type: ignore[no-untyped-def]
            if request.full_url == by_id_url(MIDDLE):
                raise urllib.error.HTTPError(request.full_url, 404, "no", {}, None)  # type: ignore[arg-type]
            return super().open(request, timeout)

    want(home, FIRST, MIDDLE, LAST)
    opener = Refusing({c: item(c) for c in (FIRST, MIDDLE, LAST)})
    report = refresh_mod.run_refresh(
        home, settings=parse_settings(ONLY_NVD), now=clock, fetcher_factory=lambda hosts: Fetcher(hosts, opener),
        sleep=lambda s: None,
    )
    assert report.failed_sources == ["nvd"] and "HTTP 404" in report.outcomes[0].error


@pytest.mark.parametrize("raised", [TimeoutError("timed out"), ConnectionResetError("reset")])
def test_a_body_read_failure_is_the_same_transport_error(raised) -> None:  # nvd-9
    class Body(FakeResponse):
        def read(self, *_a, **_k):  # type: ignore[no-untyped-def]
            raise raised

    class Opener:
        def __init__(self, fail_open: bool) -> None:
            self.fail_open = fail_open

        def open(self, request, timeout):  # type: ignore[no-untyped-def]
            if self.fail_open:
                raise type(raised)(*raised.args)
            return Body(b"", {}, request.full_url)

    url = "https://example.com/x"
    with pytest.raises(TransportError) as before:
        Fetcher(frozenset({"example.com"}), Opener(True)).get_bytes(url, max_bytes=10)
    with pytest.raises(TransportError) as during:
        Fetcher(frozenset({"example.com"}), Opener(False)).get_bytes(url, max_bytes=10)
    assert before.value.status is None and during.value.status is None
    assert str(during.value) == f"{str(before.value)} (reading the body)"


# -- the stop rule (George, Q212b and Q214): UNREACHABLE_AFTER consecutive failures before any answer --------------

TEN = [f"CVE-2099-{n:04d}" for n in range(1, 11)]


def test_the_stop_rule_is_five() -> None:  # nvd-10: the ruled number, named once
    assert nvd.UNREACHABLE_AFTER == 5


def test_five_consecutive_failures_before_any_answer_stop_the_pass(home, clock) -> None:  # nvd-10
    want(home, *TEN)
    opener = NvdOpener({c: item(c) for c in TEN}, stall=lambda url: "open")
    out, held, _, _ = nvd_run(home, clock, opener)
    assert opener.requests == [by_id_url(c) for c in TEN[:5]] and held == set()
    assert not out.ok and out.error.startswith("NVD unreachable: the first 5 request(s) failed")
    assert out.items_failed == TEN[:5]
    assert out.counts["by_id_failed"] == 5 and out.counts["by_id_not_attempted"] == 5
    assert refresh_mod.source_status(out) == ("failed", "source_failed")


def test_four_failures_then_an_answer_carry_on(home, clock) -> None:  # nvd-10
    want(home, *TEN)
    first_four = {by_id_url(c) for c in TEN[:4]}
    opener = NvdOpener({c: item(c) for c in TEN}, stall=lambda url: "open" if url in first_four else None)
    out, held, _, _ = nvd_run(home, clock, opener)
    assert len(opener.requests) == 10 and held == set(TEN[4:])
    assert out.ok and out.incomplete and out.items_failed == TEN[:4]
    assert refresh_mod.source_status(out) == ("partial", "items_failed")


def test_failures_after_an_answer_never_stop_the_pass(home, clock) -> None:  # nvd-10
    want(home, *TEN)
    after_first = {by_id_url(c) for c in TEN[1:]}
    opener = NvdOpener({c: item(c) for c in TEN}, stall=lambda url: "open" if url in after_first else None)
    out, held, _, _ = nvd_run(home, clock, opener)
    assert len(opener.requests) == 10 and held == {TEN[0]}  # nine consecutive failures, every CVE still asked
    assert out.ok and out.incomplete and out.items_failed == TEN[1:]
    assert "by_id_not_attempted" not in out.counts
    assert refresh_mod.source_status(out) == ("partial", "items_failed")
