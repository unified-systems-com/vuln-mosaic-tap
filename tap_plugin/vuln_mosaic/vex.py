"""Amazon Linux's per-stream statuses as compliance_core VEX statements (req-vuln-mosaic-alas-vex).

One ``compliance_vex_statement`` per (CVE, platform, repository, package, Amazon status). It ASSESSES the
CVE's ``compliance_vulnerability`` and is SCOPED_TO the ``computing_core__package_stream`` it is about
(George via atc2, Q23a, 2026-12-10). The status is part of the key (Q23c; req-compliance-core-vex-statement-11),
so when Amazon changes a status the old statement is re-sent withdrawn and a new one is written: an
exception that cited the old claim then shows it withdrawn.

Withdrawal reads only what this run observed. A statement is withdrawn only for a CVE whose Amazon record
was read whole this run (published, or answered 404 as absent) and no longer carries that claim. A CVE not
read this run (not due, failed, refused) keeps its statements as they are: not having looked is not Amazon
taking the claim back.

Statements are written only for CVEs a ``compliance_vulnerability`` node already holds, referenced by its
``vuln_id``; nothing here creates or changes a vulnerability node. No ADDRESSES edge is ever written: which
host finding a stream statement applies to is a VDR's judgement.

The builders are pure and return GRIFT envelopes; ``read_current`` is the one grid read.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes
from tap_plugin.vuln_mosaic.alas import (
    ECOSYSTEM,
    ISSUER,
    NOT_AFFECTED_MEANING,
    PENDING_FIX_ACTION,
    SCALE,
    AlasRecord,
    Statement,
)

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
)
STATEMENT_DIMENSIONS = {"compliance": "vex-statement"}
#: The target types' own bounds, read from them (computing_core package_stream.name, compliance_core
#: vex_statement.status): a value past one cannot be stored, and would refuse the shared batch.
PACKAGE_NAME_BOUND = 255
STATUS_BOUND = 64
STREAM_DIMENSIONS = {"tap.computing": "runtime"}
_PREFIX = '["alas",'

Execute = Callable[..., dict[str, Any]]


@dataclass
class Plan:
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    written: int = 0
    withdrawn: int = 0
    skipped_no_vulnerability: int = 0
    skipped_unwritable: int = 0  # a claim the target types' own bounds cannot hold (review round 3)
    ratings_current: int = 0
    ratings_withdrawn: int = 0


def _name(st: Statement) -> str:
    return f"{st.cve_id} · {st.package} on {st.platform}/{st.repository}: {st.vendor_status}"[:255]


def _action(st: Statement, record: AlasRecord) -> str | None:
    if st.vendor_status == "Fixed":
        if st.advisories:
            return f"Update {st.package} on {st.platform} to the release in {', '.join(st.advisories)}."
        return None
    if st.vendor_status == "PendingFix":
        return PENDING_FIX_ACTION
    if st.vendor_status == "NoFixPlanned":
        return record.evaluation
    return None


def _notes(st: Statement, record: AlasRecord) -> str:
    parts = [f"Amazon Linux status: {st.vendor_status}"]
    if st.stated_at:
        parts.append(f"first advisory released {st.stated_at}")
    if record.modified:
        parts.append(f"record modified {record.modified}")
    return "; ".join(parts)


def statement_fields(st: Statement, record: AlasRecord) -> dict[str, Any]:
    return {
        "source": PRODUCER,
        "source_key": st.source_key,
        "name": _name(st),
        "state": CURRENT,
        "status": st.status,
        "justification": None,
        "status_notes": _notes(st, record),
        "impact_statement": NOT_AFFECTED_MEANING if st.vendor_status == "NotAffected" else None,
        "action_statement": _action(st, record),
        "author": ISSUER,
        # Amazon gives dates, not instants, and the statement's time fields hold instants only: writing midnight
        # would invent a time of day. The dates are kept in status_notes and these stay unobserved
        # (req-vuln-mosaic-alas-vex-3).
        "stated_at": None,
        "revised_at": None,
    }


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


def plan(
    records: Iterable[AlasRecord],
    observed: Iterable[str],
    current: Iterable[Mapping[str, Any]],
    held_vulnerabilities: Iterable[str],
) -> Plan:
    """The envelopes for this run.

    ``records``: the parsed records read this run. ``observed``: every CVE whose record was read whole this
    run, published or absent. ``current``: vuln_mosaic's current Amazon Linux statements on the grid (each
    a mapping of ``STATEMENT_FIELDS``). ``held_vulnerabilities``: CVE ids a ``compliance_vulnerability`` holds.
    """
    held = set(held_vulnerabilities)
    seen_cves = set(observed)
    out = Plan()
    stated: set[str] = set()
    streams: dict[str, str] = {}
    for record in records:
        if record.cve_id not in held:
            out.skipped_no_vulnerability += len(record.statements)
            continue
        for st in record.statements:
            stated.add(st.source_key)  # Amazon makes this claim, so it is never withdrawn, written or not
            if len(st.package) > PACKAGE_NAME_BOUND or len(st.status) > STATUS_BOUND:
                # One envelope the types refuse would refuse the whole shared batch, every run: skip it, named.
                out.skipped_unwritable += 1
                continue
            n = len(out.envelopes)
            # Streams are told apart by their whole key, never a joined string: "a/b" + "c" and "a" + "b/c" differ.
            stream_id = json.dumps([st.platform, st.repository, st.package])
            if stream_id not in streams:
                streams[stream_id] = f"alas-stream-{len(streams)}"
                key = st.stream_key
                out.envelopes.append(
                    _node(
                        streams[stream_id],
                        STREAM_TYPE,
                        st.package,
                        key,
                        STREAM_DIMENSIONS,
                    )
                )
            ref = f"alas-statement-{n}"
            out.envelopes.append(
                _node(ref, STATEMENT_TYPE, _name(st), statement_fields(st, record), STATEMENT_DIMENSIONS)
            )
            out.envelopes.append(
                _edge(
                    f"{ref}-assesses", ASSESSES, ref, {"entity_type": VULNERABILITY_TYPE, "key": {"vuln_id": st.cve_id}}
                )
            )
            out.envelopes.append(
                _edge(
                    f"{ref}-product",
                    SCOPED_TO,
                    ref,
                    {"ref": streams[stream_id]},
                    {"role": "product", "locator": f"{ECOSYSTEM}:{st.locator}"},
                )
            )
            out.written += 1
    for row in current:
        key = row.get("source_key")
        cve = _cve_of(key)
        # Withdrawn only for a CVE both read whole AND returned by this run's vulnerability read: a partial grid
        # read leaves out CVEs whose statements were then never planned, and not planned is not taken back.
        if cve is None or cve not in seen_cves or cve not in held or key in stated:
            continue
        fields = {name: row.get(name) for name in STATEMENT_FIELDS}
        fields["state"] = WITHDRAWN
        out.envelopes.append(
            _node(
                f"alas-withdrawn-{out.withdrawn}",
                STATEMENT_TYPE,
                str(fields.get("name") or key)[:255],
                fields,
                STATEMENT_DIMENSIONS,
            )
        )
        out.withdrawn += 1
    return out


def _cve_of(source_key: Any) -> str | None:
    """The CVE an Amazon Linux statement key names, or None for any other key."""
    import json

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


def read_current(
    execute: Execute | None = None, page: int = 500, keep: Callable[[str], bool] | None = None
) -> list[dict[str, Any]]:
    """vuln_mosaic's current statements whose key ``keep`` accepts (Amazon Linux's ``alas`` keys by default), every
    owned field, paged by key. A read failure raises: with no read there is nothing to withdraw against, and the
    caller must not write as if there were."""
    keep = keep or (lambda key: _cve_of(key) is not None)
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # late: the refresh core stays Django-free
    rows: list[dict[str, Any]] = []
    after = ""
    while True:
        got = execute(_statements_query(page), {"source": PRODUCER, "state": CURRENT, "after": after}).get("rows") or []
        batch = [r for r in got if isinstance(r, dict) and isinstance(r.get("source_key"), str)]
        rows.extend(r for r in batch if keep(r["source_key"]))
        if len(got) < page or not batch or batch[-1]["source_key"] <= after:
            return rows
        after = batch[-1]["source_key"]


def plan_from_store(
    home: Any,
    settings: Any,
    execute: Execute | None = None,
) -> Plan:
    """The whole plan from what the Amazon Linux store holds and what the grid holds.

    The store keeps each CVE's last whole read (published, or absent after a 404), so every CVE in it counts
    as observed and its statements are re-sent every run: writing the same claim again is idempotent, and a
    run whose submit failed is healed by the next one. A CVE never read is not in the store and nothing of
    its statements is touched."""
    from dataclasses import replace

    from tap_plugin.vuln_mosaic.alas import parse_record
    from tap_plugin.vuln_mosaic.collectors.refresh.gridread import read_grid_ids
    from tap_plugin.vuln_mosaic.sources.alas import PUBLISHED
    from tap_plugin.vuln_mosaic.store import RecordStore

    reader = RecordStore.open_reader(home, "alas")
    records: list[AlasRecord] = []
    observed: list[str] = []
    if reader is not None:
        try:
            for cve_id in sorted(reader.held_ids()):
                stored = reader.get(cve_id)
                if stored is None:
                    continue
                observed.append(cve_id)
                if stored.state == PUBLISHED:
                    records.append(parse_record(stored.raw, cve_id))
        finally:
            reader.close()
    held = read_grid_ids(
        replace(settings, grid=replace(settings.grid, vulnerability_types=(VULNERABILITY_TYPE,))), execute
    )
    if held.problems and not held.ids:
        raise RuntimeError("could not read the held vulnerabilities: " + "; ".join(held.problems)[:300])
    out = plan(records, observed, read_current(execute), held.ids)
    add_ratings(out, records, observed, read_current_ratings(execute), held.ids)
    return out


__all__ = ["Plan", "add_ratings", "plan", "plan_from_store", "read_current", "read_current_ratings", "statement_fields"]


# -- Amazon's own rating, through the shared rating builder (req-vuln-mosaic-alas-4) ----------------------------

RATING_PREFIX = "alas:"


def rating_key(cve_id: str) -> str:
    return f"{RATING_PREFIX}{cve_id}"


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
    execute: Execute | None = None, page: int = 500, prefixes: tuple[str, ...] = (RATING_PREFIX,)
) -> dict[str, dict[str, Any]]:
    """vuln_mosaic's current ratings whose key starts with one of ``prefixes`` (Amazon Linux's ``alas:`` by
    default), by source_key. Raises when the grid cannot be read."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute
    held: dict[str, dict[str, Any]] = {}
    after = ""
    while True:
        got = (
            execute(
                _rating_query(page), {"source": rating_nodes.SOURCE, "state": rating_nodes.CURRENT, "after": after}
            ).get("rows")
            or []
        )
        batch = [r for r in got if isinstance(r, dict) and isinstance(r.get("source_key"), str)]
        held.update((r["source_key"], r) for r in batch if r["source_key"].startswith(prefixes))
        if len(got) < page or not batch or batch[-1]["source_key"] <= after:
            return held
        after = batch[-1]["source_key"]


def add_ratings(
    out: Plan,
    records: Iterable[AlasRecord],
    observed: Iterable[str],
    current: Mapping[str, Mapping[str, Any]],
    held_vulnerabilities: Iterable[str],
) -> None:
    """Amazon's rating of each held CVE read, current; and, for a CVE read whole that no longer carries one, the
    held rating re-sent withdrawn with every field as stored. A CVE not read keeps its rating."""
    held = set(held_vulnerabilities)
    emitted: set[str] = set()

    def add(rating: rating_nodes.Rating) -> None:
        node, edge = rating_nodes.envelopes(rating, f"alas-rating-{len(emitted)}")
        emitted.add(rating.source_key)
        out.envelopes.extend((node, edge))

    for record in records:
        if record.cve_id not in held or record.rating is None:
            continue
        r = record.rating
        add(
            rating_nodes.Rating(
                rating_key(r.cve_id),
                r.cve_id,
                ISSUER,
                r.severity,
                SCALE,
                cvss_score=r.cvss_score,
                cvss_vector=r.cvss_vector,
                cvss_version=r.cvss_version,
            )
        )
        out.ratings_current += 1
    seen = set(observed)
    for key, row in sorted(current.items()):
        cve_id = key[len(RATING_PREFIX) :]
        if key in emitted or cve_id not in seen or cve_id not in held:  # as for statements: never on a partial read
            continue
        score = row.get("cvss_score")
        add(
            rating_nodes.Rating(
                key,
                cve_id,
                str(row.get("issuer") or ISSUER),
                str(row.get("rating") or ""),
                row.get("scale"),
                state=rating_nodes.WITHDRAWN,
                cvss_score=float(score) if isinstance(score, int | float | str) and str(score).strip() else None,
                cvss_vector=row.get("cvss_vector"),
                cvss_version=row.get("cvss_version"),
            )
        )
        out.ratings_withdrawn += 1
