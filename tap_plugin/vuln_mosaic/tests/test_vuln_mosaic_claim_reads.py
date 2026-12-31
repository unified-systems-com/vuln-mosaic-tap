"""The reads of vuln_mosaic's current statements and ratings, which every withdrawal is made against, when the
grid returns a page that does not move the read forward (vuln-mosaic-tap#129)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tap_plugin.vuln_mosaic import vex
from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
from tap_plugin.vuln_mosaic.outcome import EnrichResult
from tap_plugin.vuln_mosaic.progress import Progress

CVES = [f"CVE-2099-{n:04d}" for n in range(1, 6)]


def _statement_key(cve_id: str) -> str:
    return json.dumps(["alas", cve_id, "AL2023", "core", "examplelib", "Fixed"])


def _statements() -> list[dict[str, Any]]:
    return [{"source_key": _statement_key(c), "name": c, "state": vex.CURRENT} for c in CVES]


def _ratings() -> list[dict[str, Any]]:
    return [{"source_key": f"alas:{c}", "issuer": "Amazon Linux", "rating": "Important", "scale": "x"} for c in CVES]


class StuckGrid:
    """A grid that orders and pages as asked, unless told to return one full page whatever is asked."""

    def __init__(self, statements, ratings, stuck: str = "") -> None:  # type: ignore[no-untyped-def]
        self.statements, self.ratings, self.stuck = statements, ratings, stuck
        self.asked: list[tuple[str, str]] = []

    def execute(self, query: str, inputs: dict[str, Any]) -> dict[str, Any]:
        kind = "ratings" if vex.rating_nodes.RATING_TYPE in query else "statements"
        rows = sorted(self.ratings if kind == "ratings" else self.statements, key=lambda r: r["source_key"])
        limit = int(query.rsplit("LIMIT ", 1)[1])
        self.asked.append((kind, inputs["after"]))
        if self.stuck == kind:
            return {"rows": rows[:limit]}
        return {"rows": [r for r in rows if r["source_key"] > inputs["after"]][:limit]}


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
def test_a_statement_read_that_does_not_advance_ends_is_told_and_hands_nothing_on_twice() -> None:
    grid = StuckGrid(_statements(), [], stuck="statements")
    told: list[str] = []
    rows = vex.read_current(grid.execute, keep=lambda key: True, page=2, stalled=told.append)
    assert [r["name"] for r in rows] == CVES[:2], "the part read is returned once; the repeated page adds nothing"
    assert len(grid.asked) == 2, "the page after the first is the same: the read ends there"
    assert len(told) == 1 and "the read of the current statements stopped advancing after 2 " in told[0]
    whole: list[str] = []
    assert [r["name"] for r in vex.read_current(StuckGrid(_statements(), []).execute, keep=lambda key: True, page=2, stalled=whole.append)] == CVES
    assert whole == [], "a read that reaches a short page is whole, and says nothing"


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
def test_a_rating_read_that_does_not_advance_ends_and_is_told() -> None:
    grid = StuckGrid([], _ratings(), stuck="ratings")
    told: list[str] = []
    held = vex.read_current_ratings(grid.execute, prefixes=("alas:",), page=2, stalled=told.append)
    assert sorted(held) == [f"alas:{c}" for c in CVES[:2]] and len(grid.asked) == 2
    assert len(told) == 1 and "the read of the current ratings stopped advancing after 2 " in told[0]
    assert vex.read_current_ratings(grid.execute, prefixes=("alas:",), page=2) == held, "with nobody to tell, it still ends"


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
@pytest.mark.parametrize(("stuck", "code", "withdrawn"), [("statements", "STATEMENTS_READ_STALLED", (2, 5)), ("ratings", "RATINGS_READ_STALLED", (5, 2))])
def test_the_grid_write_names_a_stalled_read_and_withdraws_what_was_read(monkeypatch, stuck, code, withdrawn) -> None:  # type: ignore[no-untyped-def]
    """A part read withdraws less and writes no wrong claim: the plan is used, and the run is told it was a part."""
    grid = StuckGrid(_statements(), _ratings(), stuck=stuck)
    paged = {"statements": vex.read_current, "ratings": vex.read_current_ratings}
    monkeypatch.setattr(vex, "read_current", lambda *a, **k: paged["statements"](*a, page=2, **k))
    monkeypatch.setattr(vex, "read_current_ratings", lambda *a, **k: paged["ratings"](*a, page=2, **k))
    warned: list[tuple[str, str]] = []
    progress = Progress()
    monkeypatch.setattr(progress, "warn", lambda site, c, text, data=None: warned.append((c, text)))
    out = EnrichResult()
    gridwrite._retire_alas(grid.execute, out, progress)
    assert (out.vex_withdrawn, out.ratings_withdrawn) == withdrawn
    assert [c for c, _ in warned] == [code]
    assert "alas retirement: the read of the current" in warned[0][1] and "a claim not read is not withdrawn this run" in warned[0][1]
    assert out.problems == [warned[0][1]], "kept for the run's summary, so a part read is never a clean run"
    assert not out.alas_retirement_not_planned, "the part read is used, not thrown away"
