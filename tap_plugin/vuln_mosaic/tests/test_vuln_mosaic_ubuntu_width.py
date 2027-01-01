"""The Ubuntu CVE Tracker's files fetched several at once (req-vuln-mosaic-distro-tracker-16; George, Q485)."""

from __future__ import annotations

import threading
from dataclasses import replace
from typing import Any

import pytest
from tap_plugin.vuln_mosaic.fetch import FetchError
from tap_plugin.vuln_mosaic.sources import ubuntu_cve_tracker as source
from tap_plugin.vuln_mosaic.store import RecordStore

from .conftest import make_context
from .test_vuln_mosaic_distro_tracker import OPENSSL, both, uct

pytestmark = pytest.mark.spec("req-vuln-mosaic-distro-tracker-16")

IDS = tuple(f"CVE-2026-{n}" for n in range(95690, 95698))  # eight, in CVE order
WAIT = 10.0  # seconds a test waits for the other workers before it fails, so a wrong width never hangs


def body(cve_id: str) -> bytes:
    return uct(f"uct-active-{OPENSSL}").replace(OPENSSL.encode(), cve_id.encode())


class Tracker:
    """A fetcher double every worker shares: the listings are down (so every file is asked for), each file answers
    from ``answers`` (a status, or the file), and ``on_file`` runs inside each file request."""

    def __init__(self, answers: dict[str, int] | None = None, on_file: Any = None) -> None:
        self.answers, self.on_file = answers or {}, on_file
        self.files: list[str] = []
        self.lock = threading.Lock()
        self.progress: Any = None

    def factory(self, _hosts: frozenset[str]) -> "Tracker":
        return self

    def get_bytes(self, url: str, max_bytes: int = 0) -> tuple[bytes, dict[str, str]]:
        if "/tree/" in url and not url.rsplit("/", 1)[1].startswith("CVE-"):
            raise FetchError("listing down", 500)
        cve_id = url.rsplit("/", 1)[1]
        with self.lock:
            self.files.append(cve_id)
        if self.on_file is not None:
            self.on_file(cve_id)
        status = self.answers.get(cve_id)
        if status is not None:
            raise FetchError(f"HTTP {status}", status)
        return body(cve_id), {}


def run(home: Any, clock: Any, tracker: Tracker, width: int | None, ids: tuple[str, ...] = IDS) -> Any:
    ctx = replace(make_context(home, None, clock, settings=both(), fetcher=tracker.factory), grid_ids=ids, ubuntu_max_concurrent_requests=width)
    with RecordStore.open_writer(home, source.SOURCE) as store:
        return source.refresh(ctx, store), ctx


def test_the_stated_number_of_files_are_in_flight_at_once(home, clock) -> None:  # type: ignore[no-untyped-def]
    together = threading.Barrier(4)  # passes only when four requests are inside the tracker at the same moment

    tracker = Tracker(on_file=lambda _cve: together.wait(WAIT))
    out, ctx = run(home, clock, tracker, 4)
    assert out.ok and out.counts["published"] == 8
    assert ctx.progress.counts[f"{source.SOURCE}.http.requests"] == 8, "one request a file, counted on the run's thread"


def test_one_at_a_time_never_has_two_in_flight(home, clock) -> None:  # type: ignore[no-untyped-def]
    inside, most = [0], [0]
    lock = threading.Lock()

    def on_file(_cve: str) -> None:
        with lock:
            inside[0] += 1
            most[0] = max(most[0], inside[0])
        threading.Event().wait(0.005)
        with lock:
            inside[0] -= 1

    out, _ = run(home, clock, Tracker(on_file=on_file), 1)
    assert out.ok and out.counts["published"] == 8 and most[0] == 1


def test_results_are_applied_in_cve_order_whatever_finishes_first(home, clock, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    others_done = threading.Event()
    seen: list[str] = []
    lock = threading.Lock()

    def on_file(cve_id: str) -> None:
        if cve_id == IDS[0]:
            assert others_done.wait(WAIT), "the first CVE's file is held until three later ones have answered"
            return
        with lock:
            seen.append(cve_id)
            if len(seen) >= 3:
                others_done.set()

    applied: list[str] = []
    real = source._apply
    monkeypatch.setattr(source, "_apply", lambda ctx, store, got, *rest: (applied.append(got.cve_id), real(ctx, store, got, *rest))[1])
    out, _ = run(home, clock, Tracker(on_file=on_file), 4)
    assert out.ok and applied == list(IDS)


@pytest.mark.parametrize("status", [403, 429])
def test_a_refusal_starts_no_further_file_and_applies_nothing_after_it(home, clock, status: int) -> None:  # type: ignore[no-untyped-def]
    second_asked = threading.Event()

    def on_file(cve_id: str) -> None:
        # The refusal is held until the file before it is on the wire. Two at once does not promise that: a
        # refusal that comes first leaves that file unsent, which the next test pins.
        if cve_id == IDS[1]:
            second_asked.set()
        elif cve_id == IDS[2]:
            assert second_asked.wait(WAIT), "the refused file is held until the one before it has been asked for"

    tracker = Tracker(answers={IDS[2]: status}, on_file=on_file)
    out, _ = run(home, clock, tracker, 2)
    assert not out.ok and f"HTTP {status}" in (out.error or "")
    assert out.counts["published"] == 2, "the two files before the refused one, in CVE order, and none after it"
    assert set(tracker.files) <= set(IDS[:4]), "at most the one file already in flight beside the refused one was asked for"
    with RecordStore.open_writer(home, source.SOURCE) as store:
        assert store.get(IDS[0]) is not None and store.get(IDS[1]) is not None
        assert all(store.get(cve_id) is None for cve_id in IDS[2:]), "a file in flight at the refusal is counted, never applied"


def test_a_file_queued_before_a_refusal_and_not_yet_sent_is_not_asked_for(home, clock, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """The other order two at once allows: the second CVE's worker has not sent its request when the third CVE's
    is refused. No request is sent for it, it is not applied and not marked absent, and it is asked for next run."""
    refusal_in = threading.Event()
    real = source._fetch_file

    def fetch(ctx: Any, cve_id: str, order: list[str], stop: threading.Event) -> Any:
        if cve_id == IDS[1]:
            assert refusal_in.wait(WAIT), "the second CVE's worker is held before it starts until the third is refused"
        got = real(ctx, cve_id, order, stop)
        if cve_id == IDS[2]:
            refusal_in.set()
        return got

    monkeypatch.setattr(source, "_fetch_file", fetch)
    tracker = Tracker(answers={IDS[2]: 403})
    out, _ = run(home, clock, tracker, 2)
    assert not out.ok and "HTTP 403" in (out.error or "")
    assert tracker.files == [IDS[0], IDS[2]], "no request was sent for the file still queued at the refusal"
    assert out.counts["published"] == 1 and out.counts["absent"] == 0 and out.counts["failed"] == 0
    with RecordStore.open_writer(home, source.SOURCE) as store:
        assert store.get(IDS[0]) is not None and all(store.get(cve_id) is None for cve_id in IDS[1:])
        assert store.get_meta(source.checked_key(IDS[1])) is None, "never checked, so the next run asks for it"
        assert store.facts().checked_at is None, "the source did not finish its check"
    tracker.answers.clear()  # the next run, with the tracker answering again
    again, _ = run(home, clock, tracker, 2)
    assert again.ok and IDS[1] in tracker.files[2:], "the file left unsent is asked for on the next run"
    assert (again.counts["unchanged"], again.counts["published"]) == (1, 7), "only the file already held is not asked for again"
    with RecordStore.open_writer(home, source.SOURCE) as store:
        assert store.get(IDS[1]) is not None


def test_a_run_with_files_to_ask_for_and_no_number_fails_the_source_and_asks_nothing(home, clock) -> None:  # type: ignore[no-untyped-def]
    tracker = Tracker()
    out, _ = run(home, clock, tracker, None)
    assert not out.ok and "ubuntu_cve_tracker_max_concurrent_requests is not set" in (out.error or "")
    assert tracker.files == [] and out.counts["published"] == 0
    nothing_to_ask, _ = run(home, clock, tracker, None, ids=())
    assert nothing_to_ask.ok, "with no grid CVE there is nothing to fetch, so nothing to refuse"


def test_a_run_in_which_no_file_is_due_needs_no_number(home, clock) -> None:  # type: ignore[no-untyped-def]
    tracker = Tracker()
    first, _ = run(home, clock, tracker, 2, ids=IDS[:2])
    assert first.ok and first.counts["published"] == 2
    asked = list(tracker.files)
    fresh, _ = run(home, clock, tracker, None, ids=IDS[:2])
    assert fresh.ok and fresh.counts["unchanged"] == 2 and tracker.files == asked, "both held files are fresh: nothing is asked, nothing refused"


def test_an_earlier_cves_answer_is_applied_even_when_it_arrives_after_a_later_refusal(home, clock) -> None:  # type: ignore[no-untyped-def]
    refused = threading.Event()

    def on_file(cve_id: str) -> None:
        if cve_id == IDS[0]:
            assert refused.wait(WAIT), "the first CVE's file is held until the second has been refused"
        elif cve_id == IDS[1]:
            refused.set()

    tracker = Tracker(answers={IDS[1]: 429}, on_file=on_file)
    out, _ = run(home, clock, tracker, 2)
    assert not out.ok and out.counts["published"] == 1, "what is applied goes by CVE order, never by which answer came first"
    with RecordStore.open_writer(home, source.SOURCE) as store:
        assert store.get(IDS[0]) is not None and all(store.get(cve_id) is None for cve_id in IDS[1:])


def test_the_run_configuration_may_state_it_and_need_not(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector as cls

    from tap_cares.run_configuration import check_declaration, validation_errors

    declaration = check_declaration(cls)
    from tap_plugin.vuln_mosaic.tests.conftest import GRID_ON

    base = {"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], "csaf_vex_max_concurrent_requests": 1, **GRID_ON}
    name = "ubuntu_cve_tracker_max_concurrent_requests"
    assert validation_errors(declaration, base) == [], "a saved configuration without it is still valid: no version step"
    assert name not in cls.CONFIG_SCHEMA["required"] and "default" not in cls.CONFIG_SCHEMA["properties"][name]
    assert validation_errors(declaration, {**base, name: 0})
    assert validation_errors(declaration, {**base, name: 10}) == []
    assert validation_errors(declaration, {**base, name: 64}) == [], "no ceiling of our own"


def test_the_run_hands_the_sources_the_number_it_was_given(home, clock, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic import refresh as refresh_mod
    from tap_plugin.vuln_mosaic.outcome import SourceOutcome

    given: list[int | None] = []

    def capture(name: str, ctx: Any, report: Any, sleep: Any) -> SourceOutcome:
        given.append(ctx.ubuntu_max_concurrent_requests)
        return SourceOutcome(name)

    monkeypatch.setattr(refresh_mod, "_run_source", capture)
    refresh_mod.run_refresh(home, settings=both(), now=clock, ubuntu_max_concurrent_requests=10)
    refresh_mod.run_refresh(home, settings=both(), now=clock)
    assert set(given) == {10, None} and given[0] == 10, "passed on as given; an absent one stays absent"
