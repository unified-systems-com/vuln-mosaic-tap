"""CSAF VEX claims as compliance_core VEX statements and ratings (req-vuln-mosaic-csaf-vex).

The same shapes the Amazon Linux per-CVE source writes (``vex.py``, req-vuln-mosaic-alas-vex): one
``compliance_vex_statement`` per (CVE, platform, repository, package, claim), ASSESSING the CVE's
``compliance_vulnerability`` and SCOPED_TO its ``computing_core__package_stream``; and the publisher's CVSS as one
``compliance_vulnerability_rating``. Statement keys are ``["csaf", namespace, CVE, platform, repository,
package, claim]`` and rating keys ``csaf:<namespace>:<CVE>``.

Withdrawal reads only what this run observed, per publisher: a current statement or rating is withdrawn only for
a (publisher, CVE) whose document was read whole or is listed as absent, for a CVE this run's vulnerability read
returned, and only when the claim is no longer made. The cut-over from the per-CVE JSON source (George via atc2,
Q35f: withdraw and rewrite) is that rule applied to Amazon Linux: an ``alas`` statement or rating is Amazon
Linux's claim, so once Amazon's CSAF document for its CVE is observed it is withdrawn, and the CSAF claims are
written under their own keys. The package streams are the same nodes, keyed the same way.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes
from tap_plugin.vuln_mosaic import vex
from tap_plugin.vuln_mosaic.csaf import AMAZON_LINUX_NAMESPACE, ECOSYSTEM, CsafRecord, Statement

STATEMENT_PREFIX = '["csaf",'
RATING_PREFIX = "csaf:"
Owner = tuple[str, str]  # (publisher namespace, CVE id)


def owner_of_statement(source_key: Any) -> Owner | None:
    """Whose claim a vuln_mosaic statement key is: a CSAF one, or an ``alas`` one (Amazon Linux's)."""
    if not isinstance(source_key, str):
        return None
    if source_key.startswith(vex._PREFIX):
        cve = vex._cve_of(source_key)
        return (AMAZON_LINUX_NAMESPACE, cve) if cve else None
    if not source_key.startswith(STATEMENT_PREFIX):
        return None
    try:
        parts = json.loads(source_key)
    except ValueError:
        return None
    if isinstance(parts, list) and len(parts) == 7 and all(isinstance(p, str) for p in parts):
        return parts[1], parts[2]
    return None


def rating_key(record: CsafRecord) -> str:
    return f"{RATING_PREFIX}{record.namespace}:{record.cve_id}"


def owner_of_rating(source_key: str) -> Owner | None:
    if source_key.startswith(vex.RATING_PREFIX):
        return AMAZON_LINUX_NAMESPACE, source_key[len(vex.RATING_PREFIX) :]
    if source_key.startswith(RATING_PREFIX):
        namespace, _, cve = source_key[len(RATING_PREFIX) :].rpartition(":")
        return (namespace, cve) if namespace and cve else None
    return None


def _name(st: Statement) -> str:
    return f"{st.cve_id} · {st.package} on {st.platform}/{st.repository}: {st.claim}"[:255]


def _notes(st: Statement) -> str:
    parts = [f"{st.author} CSAF status: {st.claim}"]
    if st.advisories:
        parts.append(f"advisories {', '.join(st.advisories)}")
    if st.revised_at:
        parts.append(f"document revised {st.revised_at}")
    return "; ".join(parts)


def statement_fields(st: Statement) -> dict[str, Any]:
    return {
        "source": vex.PRODUCER,
        "source_key": st.source_key,
        "name": _name(st),
        "state": vex.CURRENT,
        "status": st.status,
        "justification": st.justification,
        "status_notes": _notes(st),
        "impact_statement": st.impact_statement,
        "action_statement": st.action_statement,
        "author": st.author,
        "stated_at": st.stated_at,  # CSAF times are instants, so they are kept (unlike the per-CVE JSON's dates)
        "revised_at": st.revised_at,
    }


def plan(
    records: Iterable[CsafRecord],
    observed: Iterable[Owner],
    current: Iterable[Mapping[str, Any]],
    held_vulnerabilities: Iterable[str],
) -> vex.Plan:
    """The statement envelopes. ``observed``: every (publisher, CVE) read whole this run or listed absent.
    ``current``: vuln_mosaic's current CSAF and ``alas`` statements, every owned field."""
    held = set(held_vulnerabilities)
    seen = set(observed)
    out = vex.Plan()
    stated: set[str] = set()
    streams: dict[str, str] = {}
    for record in records:
        if record.cve_id not in held:
            out.skipped_no_vulnerability += len(record.statements)
            continue
        for st in record.statements:
            if st.source_key in stated:  # two feeds of one publisher: one claim is written once (review round 2)
                continue
            stated.add(st.source_key)
            if len(st.package) > vex.PACKAGE_NAME_BOUND or len(st.status) > vex.STATUS_BOUND:
                out.skipped_unwritable += 1
                continue
            n = len(out.envelopes)
            stream_id = json.dumps([st.platform, st.repository, st.package])
            if stream_id not in streams:
                streams[stream_id] = f"csaf-stream-{len(streams)}"
                out.envelopes.append(
                    vex._node(streams[stream_id], vex.STREAM_TYPE, st.package, st.stream_key, vex.STREAM_DIMENSIONS)
                )
            ref = f"csaf-statement-{n}"
            out.envelopes.append(
                vex._node(ref, vex.STATEMENT_TYPE, _name(st), statement_fields(st), vex.STATEMENT_DIMENSIONS)
            )
            out.envelopes.append(
                vex._edge(
                    f"{ref}-assesses",
                    vex.ASSESSES,
                    ref,
                    {"entity_type": vex.VULNERABILITY_TYPE, "key": {"vuln_id": st.cve_id}},
                )
            )
            out.envelopes.append(
                vex._edge(
                    f"{ref}-product",
                    vex.SCOPED_TO,
                    ref,
                    {"ref": streams[stream_id]},
                    {"role": "product", "locator": f"{ECOSYSTEM}:{st.locator}"},
                )
            )
            out.written += 1
    for row in current:
        key = row.get("source_key")
        owner = owner_of_statement(key)
        # Withdrawn only for a (publisher, CVE) read whole AND a CVE this run's vulnerability read returned.
        if owner is None or owner not in seen or owner[1] not in held or key in stated:
            continue
        fields = {name: row.get(name) for name in vex.STATEMENT_FIELDS}
        fields["state"] = vex.WITHDRAWN
        out.envelopes.append(
            vex._node(
                f"csaf-withdrawn-{out.withdrawn}",
                vex.STATEMENT_TYPE,
                str(fields.get("name") or key)[:255],
                fields,
                vex.STATEMENT_DIMENSIONS,
            )
        )
        out.withdrawn += 1
    return out


def add_ratings(
    out: vex.Plan,
    records: Iterable[CsafRecord],
    observed: Iterable[Owner],
    current: Mapping[str, Mapping[str, Any]],
    held_vulnerabilities: Iterable[str],
) -> None:
    """The publisher's CVSS of each held CVE read, current; and a held CSAF or ``alas`` rating of an observed
    (publisher, CVE) that is not re-stated, re-sent withdrawn with every field as stored."""
    held = set(held_vulnerabilities)
    emitted: set[str] = set()

    def add(rating: rating_nodes.Rating) -> None:
        node, edge = rating_nodes.envelopes(rating, f"csaf-rating-{len(emitted)}")
        emitted.add(rating.source_key)
        out.envelopes.extend((node, edge))

    for record in records:
        if record.cve_id not in held or record.rating is None or rating_key(record) in emitted:
            continue
        r = record.rating
        add(
            rating_nodes.Rating(
                rating_key(record),
                record.cve_id,
                record.author,
                r.rating,
                r.scale,
                cvss_score=r.cvss_score,
                cvss_vector=r.cvss_vector,
                cvss_version=r.cvss_version,
            )
        )
        out.ratings_current += 1
    seen = set(observed)
    for key, row in sorted(current.items()):
        owner = owner_of_rating(key)
        if key in emitted or owner is None or owner not in seen or owner[1] not in held:
            continue
        score = row.get("cvss_score")
        add(
            rating_nodes.Rating(
                key,
                owner[1],
                str(row.get("issuer") or ""),
                str(row.get("rating") or ""),
                row.get("scale"),
                state=rating_nodes.WITHDRAWN,
                cvss_score=float(score) if isinstance(score, int | float | str) and str(score).strip() else None,
                cvss_vector=row.get("cvss_vector"),
                cvss_version=row.get("cvss_version"),
            )
        )
        out.ratings_withdrawn += 1


def plan_from_store(home: Any, settings: Any, execute: vex.Execute | None = None) -> vex.Plan:
    """The whole plan from what the CSAF store holds for the configured feeds and what the grid holds. Every
    (publisher, CVE) the store holds counts as observed, since it keeps each one's last whole read."""
    from dataclasses import replace

    from tap_plugin.vuln_mosaic.collectors.refresh.gridread import read_grid_ids
    from tap_plugin.vuln_mosaic.csaf import parse_document
    from tap_plugin.vuln_mosaic.sources.csaf_vex import PUBLISHED, SOURCE, stored_publisher
    from tap_plugin.vuln_mosaic.store import RecordStore

    records: list[CsafRecord] = []
    observed: list[Owner] = []
    reader = RecordStore.open_reader(home, SOURCE)
    if reader is not None:
        try:
            held_ids = sorted(reader.held_ids())
            for feed in settings.sources[SOURCE].feeds:
                publisher = stored_publisher(reader, feed)
                if publisher is None:  # the feed's metadata was never read: nothing of it is observed
                    continue
                prefix = f"{feed.name}/"
                for key in held_ids:
                    if not key.startswith(prefix):
                        continue
                    stored = reader.get(key)
                    if stored is None:
                        continue
                    cve_id = key[len(prefix) :]
                    observed.append((publisher.namespace, cve_id))
                    if stored.state == PUBLISHED:
                        records.append(parse_document(stored.raw, cve_id, publisher, feed.product_mapper))
        finally:
            reader.close()
    held = read_grid_ids(
        replace(settings, grid=replace(settings.grid, vulnerability_types=(vex.VULNERABILITY_TYPE,))), execute
    )
    if held.problems and not held.ids:
        raise RuntimeError("could not read the held vulnerabilities: " + "; ".join(held.problems)[:300])
    current = vex.read_current(execute, keep=lambda key: owner_of_statement(key) is not None)
    out = plan(records, observed, current, held.ids)
    ratings = vex.read_current_ratings(execute, prefixes=(RATING_PREFIX, vex.RATING_PREFIX))
    add_ratings(out, records, observed, ratings, held.ids)
    return out


__all__ = ["add_ratings", "owner_of_rating", "owner_of_statement", "plan", "plan_from_store", "statement_fields"]
