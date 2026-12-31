"""CSAF VEX claims as compliance_core VEX statements and ratings (req-vuln-mosaic-csaf-vex).

The shapes in ``vex.py``: one ``compliance_vex_statement`` per (CVE, platform, repository, package, claim),
ASSESSING the CVE's ``compliance_vulnerability`` and SCOPED_TO its ``computing_core__package_stream``; and the
publisher's CVSS as one ``compliance_vulnerability_rating``. Statement keys are ``["csaf", namespace, CVE,
platform, repository, package, claim]`` and rating keys ``csaf:<namespace>:<CVE>``.

Withdrawal reads only what this run observed, per publisher: a current statement or rating is withdrawn only for
a (publisher, CVE) whose document was read whole or is shown absent, for a CVE this run's vulnerability read
returned, and only when the claim is no longer made. The removed per-CVE ``alas`` source's claims are not this
reader's: ``vex.retire_alas`` withdraws every one still current (Q51b, req-vuln-mosaic-csaf-vex-9), and the CSAF
claims that replace them are written under their own keys on the same package streams.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes
from tap_plugin.vuln_mosaic import vex
from tap_plugin.vuln_mosaic.csaf import ECOSYSTEM, CsafRecord, Statement
from tap_plugin.vuln_mosaic.progress import Progress
from tap_plugin.vuln_mosaic.settings import run_grid

STATEMENT_PREFIX = '["csaf",'
RATING_PREFIX = "csaf:"
Owner = tuple[str, str]  # (publisher namespace, CVE id)

# Call-site tokens for this module's messages (unique within the file).
_SITE_PLAN_DOCUMENTS = "480f"
_SITE_PLAN_WITHDRAWALS = "ffd0"
_SITE_PLAN_BUILT = "6ef1"


def owner_of_statement(source_key: Any) -> Owner | None:
    """The (publisher, CVE) a CSAF statement key names, or None for any other key."""
    if not isinstance(source_key, str) or not source_key.startswith(STATEMENT_PREFIX):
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
    """The (publisher, CVE) a CSAF rating key names, or None for any other key."""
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
        # Fixed: the binary names the document pairs with this source ([] for none). Other statuses: null (#101).
        "binary_packages": list(st.binary_packages) if st.binary_packages is not None else None,
    }


def plan(
    records: Iterable[CsafRecord],
    observed: Iterable[Owner],
    current: Iterable[Mapping[str, Any]],
    held_vulnerabilities: Iterable[str],
) -> vex.Plan:
    """The statement envelopes. ``observed``: every (publisher, CVE) read whole this run or listed absent.
    ``current``: vuln_mosaic's current CSAF statements, every owned field."""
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
    """The publisher's CVSS of each held CVE read, current; and a held CSAF rating of an observed (publisher, CVE)
    that is not re-stated, re-sent withdrawn with every field as stored."""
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


def plan_from_store(
    home: Any, settings: Any, execute: vex.Execute | None = None, progress: Progress | None = None
) -> vex.Plan:
    """The whole plan from what the CSAF store holds for the configured feeds and what the grid holds. Every
    (publisher, CVE) the store holds counts as observed, since it keeps each one's last whole read."""
    from dataclasses import replace

    from tap_plugin.vuln_mosaic.collectors.refresh.gridread import read_grid_ids
    from tap_plugin.vuln_mosaic.csaf import parse_document
    from tap_plugin.vuln_mosaic.sources.csaf_vex import PUBLISHED, SOURCE, stored_publisher
    from tap_plugin.vuln_mosaic.store import RecordStore

    progress = progress or Progress()
    progress.info(_SITE_PLAN_DOCUMENTS, "CSAF_PLAN_READING_DOCUMENTS", "csaf_vex plan: reading the held documents.")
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
                    progress.add("csaf_vex_plan.observed")
                    if stored.state == PUBLISHED:
                        records.append(parse_document(stored.raw, cve_id, publisher, feed.product_mapper))
                        progress.add("csaf_vex_plan.documents_read")
        finally:
            reader.close()
    held = read_grid_ids(
        replace(settings, grid=replace(run_grid(settings), vulnerability_types=(vex.VULNERABILITY_TYPE,))), execute
    )
    if held.problems and not held.ids:
        raise RuntimeError("could not read the held vulnerabilities: " + "; ".join(held.problems)[:300])
    progress.info(
        _SITE_PLAN_WITHDRAWALS, "CSAF_PLAN_READING_CURRENT",
        "csaf_vex plan: reading the current CSAF statements and ratings, for the withdrawal pass.",
        {"documents": len(records), "observed": len(observed), "held_vulnerabilities": len(held.ids)},
    )
    stalls: list[tuple[str, str]] = []
    current = vex.read_current(
        execute, keep=lambda key: owner_of_statement(key) is not None, stalled=lambda why: stalls.append((vex.STATEMENTS_STALLED, why))
    )
    out = plan(records, observed, current, held.ids)
    ratings = vex.read_current_ratings(
        execute, prefixes=(RATING_PREFIX,), stalled=lambda why: stalls.append((vex.RATINGS_STALLED, why))
    )
    add_ratings(out, records, observed, ratings, held.ids)
    out.held_statements = {row["source_key"]: row for row in current}
    out.held_ratings = dict(ratings)
    out.stalled = stalls  # named by the grid write: the claims not read are not withdrawn this run
    built = {
        "statements_built": out.written,
        "statements_withdrawn": out.withdrawn,
        "ratings_built": out.ratings_current,
        "ratings_withdrawn": out.ratings_withdrawn,
        "skipped_no_vulnerability": out.skipped_no_vulnerability,
        "skipped_unwritable": out.skipped_unwritable,
    }
    for label, value in built.items():
        progress.set(f"csaf_vex_plan.{label}", value)
    progress.info(
        _SITE_PLAN_BUILT, "CSAF_PLAN_BUILT",
        f"csaf_vex plan: {out.written} statement(s) and {out.ratings_current} rating(s) current; "
        f"{out.withdrawn} statement(s) and {out.ratings_withdrawn} rating(s) withdrawn",
        built,
    )
    return out


__all__ = ["add_ratings", "owner_of_rating", "owner_of_statement", "plan", "plan_from_store", "statement_fields"]
