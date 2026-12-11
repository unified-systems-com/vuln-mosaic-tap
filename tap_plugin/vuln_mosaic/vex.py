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

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from tap_plugin.vuln_mosaic.alas import (
    ECOSYSTEM,
    ISSUER,
    NOT_AFFECTED_MEANING,
    PENDING_FIX_ACTION,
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
STREAM_DIMENSIONS = {"tap.computing": "runtime"}
_PREFIX = '["alas",'

Execute = Callable[..., dict[str, Any]]


@dataclass
class Plan:
    envelopes: list[dict[str, Any]] = field(default_factory=list)
    written: int = 0
    withdrawn: int = 0
    skipped_no_vulnerability: int = 0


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


def statement_fields(st: Statement, record: AlasRecord) -> dict[str, Any]:
    return {
        "source": PRODUCER,
        "source_key": st.source_key,
        "name": _name(st),
        "state": CURRENT,
        "status": st.status,
        "justification": None,
        "status_notes": f"Amazon Linux status: {st.vendor_status}",
        "impact_statement": NOT_AFFECTED_MEANING if st.vendor_status == "NotAffected" else None,
        "action_statement": _action(st, record),
        "author": ISSUER,
        "stated_at": st.stated_at,
        "revised_at": record.modified,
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
            stated.add(st.source_key)
            n = len(out.envelopes)
            stream_id = st.locator
            if stream_id not in streams:
                streams[stream_id] = f"alas-stream-{len(streams)}"
                key = st.stream_key
                out.envelopes.append(
                    _node(
                        streams[stream_id],
                        STREAM_TYPE,
                        f"{st.package} ({st.platform}, {st.repository})",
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
        if cve is None or cve not in seen_cves or key in stated:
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


def read_current(execute: Execute | None = None, page: int = 500) -> list[dict[str, Any]]:
    """vuln_mosaic's current Amazon Linux statements, every owned field, paged by key. A read failure raises:
    with no read there is nothing to withdraw against, and the caller must not write as if there were."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # late: the refresh core stays Django-free
    rows: list[dict[str, Any]] = []
    after = ""
    while True:
        got = execute(_statements_query(page), {"source": PRODUCER, "state": CURRENT, "after": after}).get("rows") or []
        batch = [r for r in got if isinstance(r, dict) and isinstance(r.get("source_key"), str)]
        rows.extend(r for r in batch if _cve_of(r["source_key"]) is not None)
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
    return plan(records, observed, read_current(execute), held.ids)


__all__ = ["Plan", "plan", "plan_from_store", "read_current", "statement_fields"]
