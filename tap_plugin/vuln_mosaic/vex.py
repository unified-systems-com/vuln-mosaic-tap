"""The VEX statement shapes vuln_mosaic writes, and the retirement of the removed ``alas`` source's claims.

A statement is one ``compliance_vex_statement`` that ASSESSES a CVE's ``compliance_vulnerability`` and is
SCOPED_TO the ``computing_core__package_stream`` it is about (George via atc2, Q23a, 2026-12-10). The CSAF
reader (``vex_csaf.py``, req-vuln-mosaic-csaf-vex) builds them from these shapes; nothing here creates or
changes a vulnerability node, and no ADDRESSES edge is ever written.

Amazon Linux's per-CVE JSON source (``alas``) was removed (George via atc2, Q51b, 2026-12-11: "nobody's using
this right now, so b just to be safe"). Its claims have no source left to restate or withdraw them, so every
``alas`` statement and rating still current is re-sent withdrawn, with every field as stored
(req-vuln-mosaic-csaf-vex-9). A claim a CSAF document replaced is already stated again under its own ``csaf``
key; one no CSAF document replaced is withdrawn the same way. Once withdrawn, a claim is no longer read, so the
retirement is a no-op on every later run.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes

PRODUCER = "vuln_mosaic"
STATEMENT_TYPE = "compliance_core__compliance_vex_statement"
VULNERABILITY_TYPE = "compliance_core__compliance_vulnerability"
STREAM_TYPE = "computing_core__package_stream"
ASSESSES = "ASSESSES_COMPLIANCE_VULNERABILITY__compliance_core"
SCOPED_TO = "SCOPED_TO_COMPLIANCE_VEX_PRODUCT__compliance_core"
CURRENT = "current"
WITHDRAWN = "withdrawn"
#: Every field this producer owns on a statement. A GRIFT node under an existing key replaces the row
#: (Issue# 1071 - tap), so a withdrawal re-sends all of them, as stored, with only the state changed.
STATEMENT_FIELDS = (
    "source",
    "source_key",
    "name",
    "state",
    "status",
    "justification",
    "status_notes",
    "impact_statement",
    "action_statement",
    "author",
    "stated_at",
    "revised_at",
    "binary_packages",  # compliance_core >= 0.9.9 (#101): a withdrawal keeps the names the statement carried
)
STATEMENT_DIMENSIONS = {"compliance": "vex-statement"}
#: The target types' own bounds, read from them (computing_core package_stream.name, compliance_core
#: vex_statement.status): a value past one cannot be stored, and would refuse the shared batch.
PACKAGE_NAME_BOUND = 255
STATUS_BOUND = 64
STREAM_DIMENSIONS = {"tap.computing": "runtime"}
#: The removed ``alas`` source's statement key prefix: ``["alas", CVE, platform, repository, package, status]``.
_PREFIX = '["alas",'
#: The removed ``alas`` source's rating key prefix: ``alas:<CVE>``.
RATING_PREFIX = "alas:"

Execute = Callable[..., dict[str, Any]]


@dataclass
class Plan:
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    written: int = 0
    withdrawn: int = 0
    skipped_no_vulnerability: int = 0
    skipped_unwritable: int = 0  # a claim the target types' own bounds cannot hold (review round 3)
    skipped_dne: int = 0  # an Ubuntu tracker row for a package that does not exist in that release (DNE)
    ratings_current: int = 0
    ratings_withdrawn: int = 0
    #: ``(code, why)`` for each read of the current claims that stopped advancing before its end: the claims after
    #: it were not read, so they are not withdrawn this run, and the grid write names it (vuln-mosaic-tap#129).
    stalled: list[tuple[str, str]] = field(default_factory=list)
    #: This producer's current statements and ratings of the source as the grid held them when the plan was made,
    #: by source_key: what ``vex_delta`` compares the plan with, so an unchanged claim is not sent again (VM-22).
    held_statements: dict[str, Mapping[str, Any]] = field(default_factory=dict)
    held_ratings: dict[str, Mapping[str, Any]] = field(default_factory=dict)


def _node(
    ref: str, entity_type: str, name: str, fields: dict[str, Any], dimensions: Mapping[str, str]
) -> dict[str, Any]:
    return {
        "entity": {"ref": ref, "entity_type": entity_type, "name": name[:255], "dimensions": dict(dimensions)},
        "node": fields,
    }


def _edge(
    ref: str, slug: str, from_ref: str, to: dict[str, Any], properties: dict[str, Any] | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {"from_ref": from_ref, "edge_type": slug, "properties": dict(properties or {})}
    if "ref" in to:
        body["to_ref"] = to["ref"]
    else:
        body["to_key"] = to
    return {"entity": {"ref": ref, "entity_type": "edge", "name": slug, "dimensions": {}}, "edge": body}


def _cve_of(source_key: Any) -> str | None:
    """The CVE a removed-``alas`` statement key names, or None for any other key."""
    if not isinstance(source_key, str) or not source_key.startswith(_PREFIX):
        return None
    try:
        parts = json.loads(source_key)
    except ValueError:
        return None
    return parts[1] if isinstance(parts, list) and len(parts) == 6 and isinstance(parts[1], str) else None


def _statements_query(limit: int) -> str:
    columns = ", ".join(f"s.data.{name} AS {name}" for name in STATEMENT_FIELDS)
    return (
        f"MATCH (s:{STATEMENT_TYPE}) WHERE s.data.source = $source AND s.data.state = $state "
        f"AND s.data.source_key > $after RETURN {columns} ORDER BY source_key ASC LIMIT {limit}"
    )


Stalled = Callable[[str], None]
STATEMENTS_STALLED = "STATEMENTS_READ_STALLED"
RATINGS_STALLED = "RATINGS_READ_STALLED"


def _past(got: list[Any], after: str) -> list[dict[str, Any]]:
    """The rows with a text key past the one asked for: a row not past it was already read, and is never handed on
    twice."""
    return [r for r in got if isinstance(r, dict) and isinstance(r.get("source_key"), str) and r["source_key"] > after]


def _stall(got: list[Any], after: str, read: int, what: str) -> str:
    last = got[-1].get("source_key") if got and isinstance(got[-1], dict) else None
    return f"the read of the current {what} stopped advancing after {read} (a full page ended at {str(last)[:120]!r}, not past {after[:120]!r})"


def _as_sent(row: dict[str, Any]) -> dict[str, Any]:
    """The row with each time as text. The grid hands a time back as the instant it holds, and a row is sent again
    as it was read when its claim is withdrawn: an instant that is not text is refused (VM-26)."""
    return {name: value.isoformat() if isinstance(value, datetime) else value for name, value in row.items()}


def read_current(
    execute: Execute | None, keep: Callable[[str], bool], page: int = 500, stalled: Stalled | None = None
) -> list[dict[str, Any]]:
    """vuln_mosaic's current statements whose key ``keep`` accepts, every owned field, paged by key. A read failure
    raises: with no read there is nothing to withdraw against, and the caller must not write as if there were.

    A full page that does not advance past the last one ends the read, and ``stalled`` is told how far it got: the
    statements after it were not read. The part read is returned, since a part read withdraws less and never
    writes a wrong claim (ruled 2026-12-30, vuln-mosaic-tap#129)."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # late: the refresh core stays Django-free
    rows: list[dict[str, Any]] = []
    after, read = "", 0
    while True:
        got = execute(_statements_query(page), {"source": PRODUCER, "state": CURRENT, "after": after}).get("rows") or []
        batch = _past(got, after)
        read += len(batch)  # rows past the cursor: a repeated page is not counted as read again
        rows.extend(_as_sent(r) for r in batch if keep(r["source_key"]))
        if len(got) < page:
            return rows  # a short page is the end
        if not batch or not isinstance(got[-1], dict) or got[-1].get("source_key") != batch[-1]["source_key"]:
            # A key that does not advance would be asked for again for ever. It ends the read, and is said.
            if stalled is not None:
                stalled(_stall(got, after, read, "statements"))
            return rows
        after = batch[-1]["source_key"]


def _rating_query(limit: int) -> str:
    columns = ", ".join(
        f"r.data.{name} AS {name}"
        for name in ("source_key", "issuer", "rating", "scale", "cvss_score", "cvss_vector", "cvss_version")
    )
    return (
        f"MATCH (r:{rating_nodes.RATING_TYPE}) WHERE r.data.source = $source AND r.data.state = $state "
        f"AND r.data.source_key > $after RETURN {columns} ORDER BY source_key ASC LIMIT {limit}"
    )


def read_current_ratings(
    execute: Execute | None, prefixes: tuple[str, ...], page: int = 500, stalled: Stalled | None = None
) -> dict[str, dict[str, Any]]:
    """vuln_mosaic's current ratings whose key starts with one of ``prefixes``, by source_key. Raises when the grid
    cannot be read. A read that stops advancing ends, tells ``stalled``, and returns the part read, as
    ``read_current`` does."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute
    held: dict[str, dict[str, Any]] = {}
    after, read = "", 0
    while True:
        got = (
            execute(
                _rating_query(page), {"source": rating_nodes.SOURCE, "state": rating_nodes.CURRENT, "after": after}
            ).get("rows")
            or []
        )
        batch = _past(got, after)
        read += len(batch)
        held.update((r["source_key"], r) for r in batch if r["source_key"].startswith(prefixes))
        if len(got) < page:
            return held  # a short page is the end
        if not batch or not isinstance(got[-1], dict) or got[-1].get("source_key") != batch[-1]["source_key"]:
            if stalled is not None:
                stalled(_stall(got, after, read, "ratings"))
            return held
        after = batch[-1]["source_key"]


# -- retiring the removed alas source's claims (req-vuln-mosaic-csaf-vex-9) --------------------------------------

#: The issuer the ``alas`` source wrote, used only when a stored rating somehow lacks one.
ALAS_ISSUER = "Amazon Linux"


def retire_alas(current: Iterable[Mapping[str, Any]], current_ratings: Mapping[str, Mapping[str, Any]]) -> Plan:
    """Every current ``alas`` statement and rating, re-sent withdrawn with every owned field as stored.

    No source restates these claims any more (Q51b), so each is withdrawn whatever the CSAF feeds say: a claim a
    CSAF document replaced is already current under its ``csaf`` key, and one none replaced is taken back. Only
    the node is re-sent. Its edges already exist, and a rating's ``RATES`` edge, which needs its vulnerability
    node, is not re-sent, so a vulnerability that has left the grid cannot refuse the batch."""
    out = Plan()
    for row in current:
        key = row.get("source_key")
        if _cve_of(key) is None:
            continue
        fields = {name: row.get(name) for name in STATEMENT_FIELDS}
        fields["state"] = WITHDRAWN
        name = str(fields.get("name") or key)[:255]
        out.envelopes.append(
            _node(f"alas-withdrawn-{out.withdrawn}", STATEMENT_TYPE, name, fields, STATEMENT_DIMENSIONS)
        )
        out.withdrawn += 1
    for key, row in sorted(current_ratings.items()):
        cve_id = key[len(RATING_PREFIX) :]
        if not key.startswith(RATING_PREFIX) or not cve_id:
            continue
        score = row.get("cvss_score")
        rating = rating_nodes.Rating(
            key,
            cve_id,
            str(row.get("issuer") or ALAS_ISSUER),
            str(row.get("rating") or ""),
            row.get("scale"),
            state=rating_nodes.WITHDRAWN,
            cvss_score=float(score) if isinstance(score, int | float | str) and str(score).strip() else None,
            cvss_vector=row.get("cvss_vector"),
            cvss_version=row.get("cvss_version"),
        )
        node, _edge_not_resent = rating_nodes.envelopes(rating, f"alas-rating-{out.ratings_withdrawn}")
        out.envelopes.append(node)
        out.ratings_withdrawn += 1
    return out


def retire_alas_from_grid(execute: Execute | None = None) -> Plan:
    """The retirement plan from what the grid holds. A read failure raises, and nothing is withdrawn on a guess."""
    stalls: list[tuple[str, str]] = []
    statements = read_current(
        execute, keep=lambda key: _cve_of(key) is not None, stalled=lambda why: stalls.append((STATEMENTS_STALLED, why))
    )
    ratings = read_current_ratings(
        execute, prefixes=(RATING_PREFIX,), stalled=lambda why: stalls.append((RATINGS_STALLED, why))
    )
    out = retire_alas(statements, ratings)
    out.stalled = stalls
    return out


__all__ = ["Plan", "read_current", "read_current_ratings", "retire_alas", "retire_alas_from_grid"]
