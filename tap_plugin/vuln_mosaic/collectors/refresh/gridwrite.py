"""Write the facts the local datasets hold onto vulnerability nodes already on the grid (req-vuln-mosaic-enrich).

Patches only: a vulnerability node is never created or deleted here. Issuer ratings are different: they are
nodes of their own (req-vuln-mosaic-ratings), so this module gathers them, and the withdrawals of ratings an
issuer no longer publishes, as GRIFT objects on the result; the collector lands them in one batch. Each patch carries the node's version as it was
read (optimistic concurrency), so a node someone else changed in between is left for the next run
instead of being overwritten. What may be written is decided by ``enrich.plan_patch``; this module reads
the nodes, calls it, and writes the result in small atomic batches.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes
from tap_plugin.vuln_mosaic import vex, vex_delta
from tap_plugin.vuln_mosaic.csaf_cvss import CsafCvss, CsafSourceError, open_csaf_cvss, ranked
from tap_plugin.vuln_mosaic.advisory_index import AdvisoryIndex
from tap_plugin.vuln_mosaic.enrich import FIELDS, Facts, alias_cves, facts_for, plan_patch
from tap_plugin.vuln_mosaic.ids import CVE_ID_RE, validate_grid_id
from tap_plugin.vuln_mosaic.lookup import FOUND, REJECTED, run_cache
from tap_plugin.vuln_mosaic.outcome import EnrichResult
from tap_plugin.vuln_mosaic.progress import COMPLETE, CSAF_PLAN, FAILED, GRID_ENRICH, MALICIOUS_PACKAGES, PARTIAL, RETIRE_ALAS, SOURCE_LINKS, TRACKER_PLANS, Progress
from tap_plugin.vuln_mosaic.settings import Settings, run_grid

PAGE = 500  # nodes per read: each carries every enrichable field
CHUNK = 50  # patches per GRIFT document: one batch, landed or refused whole
NIL_ID = "00000000-0000-0000-0000-000000000000"  # where a read ordered by (vuln_id, entity_id) starts
BATCH_NAME = "vuln_mosaic enrichment"
BATCH_DESCRIPTION = "Filled unobserved vulnerability facts from the local copies of public vulnerability data."
BATCH_SOURCE = "tap_plugin.vuln_mosaic"
# The `updates` section's knobs, both required by GRIFT (req-vuln-mosaic-enrich-24). A node deleted since it was read
# is skipped and reported, never created: the refresh creates no vulnerability node. `overwrite` writes the fields a
# record carries; which fields those are is this plugin's fill rule (`plan_patch`), decided on what was read.
ON_MISSING = "warn"
ON_OTHER_SOURCE = "overwrite"
TARGET_MISSING = "update_target_missing_warned"  # core's warning for a record `on_missing: warn` skipped

Execute = Callable[..., dict[str, Any]]
#: Lands one GRIFT document as the run's results and returns core's import result: ``ctx.submit_grift`` with
#: ``on_rejection="return"`` in a run, ``grift_import`` in a test on a real grid.
Submit = Callable[[dict[str, Any]], Any]

# Call-site tokens for this module's messages (unique within the file).
_SITE_TYPE_UNREADABLE = "24e3"
_SITE_BATCH_RETRIED = "7d00"
_SITE_NODE_REFUSED = "c195"
_SITE_RATING_DUPLICATE = "4d1d"
_SITE_HELD_RATINGS_UNREAD = "1d50"
_SITE_ALAS_UNPLANNED = "bf5b"
_SITE_CSAF_UNPLANNED = "c252"
_SITE_CSAF_SKIPPED_UNWRITABLE = "df3d"
_SITE_CSAF_SKIPPED_NO_VULN = "fbad"
_SITE_BUDGET_REACHED = "efb6"
_SITE_NO_TYPE_READABLE = "a66a"
_SITE_CSAF_SOURCE_UNRESOLVED = "8e52"
_SITE_TRACKER_UNPLANNED = "2f61"
_SITE_TRACKER_SKIPPED_UNWRITABLE = "8a3b"
_SITE_NODE_GONE = "37ed"
_SITE_READ_STALLED = "f239"
_SITE_RATINGS_READ_STALLED = "2817"
_SITE_CLAIMS_READ_STALLED = "81ef"
_SITE_IDS_UNRESOLVED = "008b"
_SITE_ADVISORY_DOCUMENTS_UNREAD = "b3c0"
_SITE_LINKS_UNREAD = "6e1a"
_SITE_SOURCE_LINKS_UNPLANNED = "5b7e"
_SITE_SOURCE_LINKS_AMBIGUOUS = "9c2d"
_SITE_SOURCE_LINKS_NO_RELEASE = "7e3a"
_SITE_MAL_UNPLANNED = "3e41"
_SITE_MAL_UNREAD = "a7f0"
_SITE_MAL_NOT_HELD = "0b9e"
_SITE_MAL_EMPTY = "c5d4"
_SITE_MAL_NOT_EVALUATED = "d2b6"
_SITE_MAL_KEY_TOO_LONG = "61c8"
CNA_RATINGS = "cna_ratings"  # the label of the CNA ratings' document
ALAS = "alas"  # the label of the removed alas source's withdrawals
UNRESOLVED_NAMED = 20  # ids named in the one unresolved-ids warning, as the id read names its refused values


def _problem(
    out: EnrichResult, progress: Progress, site: str, code: str, text: str, *, keep: bool = True, capped: bool = False
) -> None:
    """A problem is warned as it happens, with its reason, and kept on the result for the run's summary; a per-node
    problem (``capped``) is kept only while the result holds fewer than 20, as before. Every one is warned."""
    if keep and not (capped and len(out.problems) >= 20):
        out.problems.append(text)
    progress.warn(site, code, text)


def _query(entity_type: str, limit: int) -> str:
    # The slug is schema-checked in the run configuration; it is query text, not a command.
    # Paged on (vuln_id, entity_id): several nodes may carry one vuln_id (the same id under different dimensions), and
    # a page that ends among them must go on with the rest of them, not skip to the next id.
    columns = ", ".join(f"v.data.{name} AS {name}" for name in FIELDS)
    return (
        f"MATCH (v:{entity_type}) WHERE v.data.vuln_id > $after OR (v.data.vuln_id = $after AND v.entity_id > $eid) "
        f"RETURN v.entity_id AS eid, v.version AS ver, v.data.vuln_id AS vuln_id, {columns} "
        f"ORDER BY vuln_id ASC, eid ASC LIMIT {limit}"
    )


def iter_nodes(settings: Settings, execute: Execute, out: EnrichResult, progress: Progress | None = None) -> Iterator[dict[str, Any]]:
    """Every node of the configured types, one page in memory at a time, with no bound of its own: the read goes on
    until a page comes back short (req-vuln-mosaic-enrich-25). A type that cannot be read is named, and so is a type
    whose read stopped advancing (``GRID_WRITE_READ_STALLED``): its later nodes were not read this run.

    When no configured type can be read at all, the write phase has nothing to work on and is marked ``raised``."""
    progress = progress or Progress()
    scanned = 0
    unreadable = 0
    types = run_grid(settings).vulnerability_types
    for entity_type in types:
        after, eid = "", NIL_ID
        try:
            while True:
                rows = execute(_query(entity_type, PAGE), {"after": after, "eid": eid}).get("rows") or []
                for row in rows:
                    if not (isinstance(row, dict) and isinstance(row.get("eid"), str) and isinstance(row.get("vuln_id"), str)):
                        scanned += 1
                        continue
                    if (row["vuln_id"], row["eid"]) <= (after, eid):
                        continue  # not past what was asked for: already read, never handed on or counted twice
                    scanned += 1
                    progress.set("grid_write.nodes_read", scanned)
                    row["type"] = entity_type
                    yield row
                progress.set("grid_write.nodes_read", scanned)
                last = rows[-1] if rows and isinstance(rows[-1], dict) else {}
                key = (last.get("vuln_id"), last.get("eid"))
                if len(rows) < PAGE:
                    break  # a short page is the end
                # A full page whose last key is not a later one would be asked for again for ever, so it ends the
                # type: not a bound, the pager's own guard against a read that is not ordered as asked. It is said,
                # because the nodes after it were not read and the run must not look whole.
                if not isinstance(key[0], str) or not isinstance(key[1], str) or key <= (after, eid):
                    _problem(
                        out, progress, _SITE_READ_STALLED, "GRID_WRITE_READ_STALLED",
                        f"grid write: {entity_type}: the read stopped advancing after {scanned} nodes (a full page ended at "
                        f"{key[0]!r}, not past {after!r}); later nodes were not read or enriched this run",
                    )
                    break
                after, eid = key
        except Exception as exc:
            unreadable += 1
            _problem(out, progress, _SITE_TYPE_UNREADABLE, "GRID_TYPE_UNREADABLE", f"grid write: {entity_type}: {type(exc).__name__}: {str(exc)[:160]}")
    if types and unreadable == len(types):
        out.raised = True


def _error_text(result: Any) -> str:
    errors = list(getattr(result, "errors", None) or [])
    return "; ".join(str(getattr(e, "message", e)) for e in errors)[:200] or "refused"


def updates_document(chunk: list[tuple[str, str, int, dict[str, Any]]]) -> dict[str, Any]:
    """One GRIFT batch whose `updates` section carries each node's patch (req-vuln-mosaic-enrich-24).

    A record names its node by ``entity_id`` and carries the version it was read at and only the fields being written,
    so nothing the patch does not name is touched, and a node changed since the read refuses the document."""
    records = [
        {
            "entity": {"entity_id": eid, "entity_type": entity_type, "dimensions": {}, "entity_expected_version": version},
            "node": patch,
        }
        for eid, entity_type, version, patch in chunk
    ]
    doc: dict[str, Any] = {
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": BATCH_NAME, "dimensions": {}},
                "batch_node": {"source": BATCH_SOURCE, "name": BATCH_NAME, "description": BATCH_DESCRIPTION},
                "nodes": [],
                "edges": [],
                "updates": {"on_missing": ON_MISSING, "on_other_source": ON_OTHER_SOURCE, "nodes": records, "edges": []},
            }
        ],
    }
    return {"metadata": _header(doc), **doc}


def _header(doc: dict[str, Any]) -> dict[str, Any]:
    """The GRIFT header for a document, from core: the format and the version of every type it carries."""
    # Imported late: the refresh core stays Django-free.
    from tap_grid.grift.upgrade import build_header

    return build_header(doc)


def _gone(result: Any) -> set[str]:
    """The entity ids core skipped because the node is no longer on the grid (`on_missing: warn`)."""
    return {
        str(getattr(issue, "entity_id", ""))
        for issue in (getattr(result, "warnings", None) or [])
        if getattr(issue, "code", None) == TARGET_MISSING
    }


def _write(chunk: list[tuple[str, str, int, dict[str, Any]]], submit: Submit, out: EnrichResult, progress: Progress) -> None:
    """Land one chunk of patches as one GRIFT document. A refused document wrote nothing, so its patches are sent
    again one document each, and the one the grid refuses is named."""
    result = submit(updates_document(chunk))
    if not list(getattr(result, "errors", None) or []):
        gone = _gone(result)
        landed = [(eid, patch) for eid, _, _, patch in chunk if eid not in gone]
        out.patched += len(landed)
        out.fields += sum(len(patch) for _, patch in landed)
        progress.set("nodes_patched", out.patched)
        progress.set("fields_written", out.fields)
        for eid in sorted(gone):
            out.failed += 1
            progress.set("nodes_refused", out.failed)
            _problem(
                out, progress, _SITE_NODE_GONE, "GRID_NODE_GONE",
                f"grid write: node {eid}: no longer on the grid, nothing was written to it", capped=True,
            )
        return
    if len(chunk) > 1:  # one refused record refuses its document: send the nodes again one document each
        progress.add("grid_write.batches_retried")
        _problem(
            out, progress, _SITE_BATCH_RETRIED, "GRID_BATCH_RETRIED",
            f"grid write: a batch of {len(chunk)} patches was refused ({_error_text(result)}); retrying them one at a time",
            keep=False,
        )
        for single in chunk:
            _write([single], submit, out, progress)
        return
    out.failed += 1
    progress.set("nodes_refused", out.failed)
    _problem(out, progress, _SITE_NODE_REFUSED, "GRID_NODE_REFUSED", f"grid write: node {chunk[0][0]}: {_error_text(result)}", capped=True)


_RATING_FIELDS = ("source_key", "issuer", "rating", "scale", "cvss_score", "cvss_vector", "cvss_version")


def _rating_query(limit: int) -> str:
    columns = ", ".join(f"r.data.{name} AS {name}" for name in _RATING_FIELDS)
    return (
        f"MATCH (r:{rating_nodes.RATING_TYPE}) WHERE r.data.source = $source AND r.data.state = $state "
        f"AND r.data.source_key > $after RETURN {columns} ORDER BY source_key ASC LIMIT {limit}"
    )


def held_cna_ratings(execute: Execute, stalled: Callable[[str], None] | None = None) -> Iterator[dict[str, dict[str, Any]]]:
    """This plugin's current CNA ratings on the grid, by source_key, a page at a time and with no bound of its own:
    the read goes on until a page comes back short (req-vuln-mosaic-enrich-25). Raises when the grid cannot be read.
    A read that stops advancing ends, and ``stalled`` is told why: the ratings after it were not read."""
    after, scanned = "", 0
    while True:
        rows = execute(_rating_query(PAGE), {"source": rating_nodes.SOURCE, "state": rating_nodes.CURRENT, "after": after}).get("rows") or []
        held = {}
        for row in rows:
            key = row.get("source_key") if isinstance(row, dict) else None
            # A key not past what was asked for was already read: it is never handed on, or counted, twice.
            if isinstance(key, str) and key <= after:
                continue
            scanned += 1
            if isinstance(key, str) and key.startswith("cna:"):
                held[key] = row
        if held:
            yield held
        last = rows[-1].get("source_key") if rows and isinstance(rows[-1], dict) else None
        if len(rows) < PAGE:
            break  # a short page is the end
        if not isinstance(last, str) or last <= after:
            # A key that does not advance would be asked for again for ever. It ends the read, and is said.
            if stalled is not None:
                stalled(f"the read stopped advancing after {scanned} ratings (a full page ended at {last!r}, not past {after!r})")
            break
        after = last


def _add_rating(rating: rating_nodes.Rating, plan: vex.Plan) -> None:
    """Gather one CNA rating into the CNA ratings' plan; what of it is sent is decided once the held ones are read."""
    plan.envelopes.extend(rating_nodes.envelopes(rating, f"rating{len(plan.envelopes)}"))
    if rating.state == rating_nodes.CURRENT:
        plan.ratings_current += 1
    else:
        plan.ratings_withdrawn += 1


def _take(label: str, plan: vex.Plan, execute: Execute, out: EnrichResult, progress: Progress) -> vex_delta.Delta:
    """Add a source's plan to the result, less the claims the grid already holds as planned (VM-22): they are
    counted unchanged and not sent. What is left is the source's own document. When the edges cannot be read,
    nothing is skipped and every claim is sent, as before there was anything to skip."""
    delta = vex_delta.changed_only(plan.envelopes, plan.held_statements, plan.held_ratings, execute)
    if delta.unread is not None:
        _problem(
            out, progress, _SITE_LINKS_UNREAD, "CLAIM_LINKS_UNREAD",
            f"{label}: the edges of the current claims could not be read, so every claim is sent again: {delta.unread}",
            keep=False,
        )
    if delta.claims:
        out.batches.extend(_by_publisher(label, delta.claims) if label == "csaf_vex" else [(label, delta.claims)])
        nodes, edges = vex_delta.envelopes_of(delta.claims)
        out.grift_nodes.extend(nodes)
        out.grift_edges.extend(edges)
    out.vex_current += delta.count(vex_delta.STATEMENT, withdrawn=False)
    out.vex_withdrawn += delta.count(vex_delta.STATEMENT, withdrawn=True)
    out.ratings_current += delta.count(vex_delta.RATING, withdrawn=False)
    out.ratings_withdrawn += delta.count(vex_delta.RATING, withdrawn=True)
    out.vex_unchanged += delta.statements_unchanged
    out.ratings_unchanged += delta.ratings_unchanged
    for name, value in (
        ("vex_current", out.vex_current), ("vex_withdrawn", out.vex_withdrawn), ("vex_unchanged", out.vex_unchanged),
        ("ratings_current", out.ratings_current), ("ratings_withdrawn", out.ratings_withdrawn), ("ratings_unchanged", out.ratings_unchanged),
    ):  # fmt: skip
        progress.set(name, value)
    progress.set(f"{label}.statements_unchanged", delta.statements_unchanged)
    progress.set(f"{label}.ratings_unchanged", delta.ratings_unchanged)
    return delta


def _by_publisher(label: str, claims: list[vex_delta.Claim]) -> list[tuple[str, list[vex_delta.Claim]]]:
    """The CSAF claims, a document per feed. A CSAF claim's key names its publisher, and two feeds of one
    publisher state a claim once (``vex_csaf.plan``), so the publisher is what a claim can be told apart by: a
    refusal of one publisher's document never costs another's."""
    from tap_plugin.vuln_mosaic import vex_csaf

    grouped: dict[str, list[vex_delta.Claim]] = {}
    for claim in claims:
        owner = vex_csaf.owner_of_statement(claim.key) or vex_csaf.owner_of_rating(claim.key)
        grouped.setdefault(f"{label}:{owner[0]}" if owner else label, []).append(claim)
    return [(name, grouped[name]) for name in sorted(grouped)]


def _cna_ratings(cve_id: str, found: Facts, out: EnrichResult, emitted: set[str], progress: Progress, plan: vex.Plan) -> None:
    for cna in found.ratings or ():
        rating = rating_nodes.Rating(rating_nodes.cna_key(cna.org_id, cve_id, cna.scale), cve_id, cna.issuer, cna.rating, cna.scale)
        if rating.source_key in emitted:
            # Two different words on one scale for one CVE: one node per key, so the first is kept, and said.
            _problem(
                out, progress, _SITE_RATING_DUPLICATE, "RATING_SKIPPED_DUPLICATE",
                f"ratings: {cve_id}: the CNA gives more than one rating on scale {cna.scale!r}; the first is kept, {cna.rating!r} is not",
                capped=True,
            )
            continue
        emitted.add(rating.source_key)
        _add_rating(rating, plan)


def _withdraw(held: dict[str, dict[str, Any]], read: set[str], emitted: set[str], plan: vex.Plan) -> None:
    """Re-send, withdrawn, each held CNA rating whose CVE record was read this run and no longer carries it."""
    for key, row in sorted(held.items()):
        cve_id = rating_nodes.cve_of(key)
        if key in emitted or cve_id not in read:
            continue
        score = row.get("cvss_score")
        _add_rating(
            rating_nodes.Rating(
                key, cve_id, str(row.get("issuer") or ""), str(row.get("rating") or ""), row.get("scale"),
                state=rating_nodes.WITHDRAWN,
                cvss_score=float(score) if isinstance(score, int | float | str) and str(score).strip() else None,
                cvss_vector=row.get("cvss_vector"), cvss_version=row.get("cvss_version"),
            ),
            plan,
        )


def enrich_grid(
    settings: Settings,
    home: Path,
    *,
    execute: Execute | None = None,
    submit: Submit,
    facts: Callable[..., Facts] = facts_for,
    overwrite_sources: Collection[str],
    precedence: Sequence[str],
    max_nodes_per_run: int | None = None,
    progress: Progress | None = None,
) -> EnrichResult:
    """Fill unobserved facts on existing vulnerability nodes, and replace a CVSS group whose source is one of
    ``overwrite_sources`` (the run configuration's, required: empty is fill-only), choosing ours by ``precedence``
    (required); gather the CNA ratings of the CVEs read, and the withdrawals, for the collector to land.

    ``max_nodes_per_run`` is the run configuration's (req-vuln-mosaic-enrich-22): ``None``, a configuration that
    does not set it, is no limit, and every node is read and patched, a page and a batch at a time."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute
    progress = progress or Progress()
    out = EnrichResult()
    progress.begin(GRID_ENRICH, "Filling facts on the grid's vulnerability nodes.")
    csaf = _open_csaf(settings, home, precedence, progress)
    budget = max_nodes_per_run  # None: no limit, the whole grid is this run's work
    # With a limit: nodes the grid keeps refusing must not make a run try the whole grid. Without one the whole grid is
    # the run's work and each node is attempted once, so there is nothing to bound.
    attempt_cap = None if budget is None else budget * 5
    attempted = 0
    chunk: list[tuple[str, str, int, dict[str, Any]]] = []
    emitted: set[str] = set()
    read: set[str] = set()  # CVEs whose record was read this run (found or rejected): their withdrawals are known
    # The settings, KEV and EPSS are read once for the run, not once per node (VM-8): EPSS for each page of nodes,
    # in one pass of the scores file, so memory stays bounded by the page as the node read is.
    extras: dict[str, Any] = {"csaf": csaf} if csaf is not None else {}
    # A distribution advisory id is resolved from the CSAF documents held (req-vuln-mosaic-alias-4); with that source
    # off there is nothing to resolve it from. Built on the first such id, at most once for the run.
    advisories = AdvisoryIndex(home, settings) if settings.sources["csaf_vex"].enabled else None
    if advisories is not None:
        extras["advisories"] = advisories
    unresolved: list[str] = []
    cna = vex.Plan()  # the CNA ratings of the CVEs read, and the withdrawals; sent less what the grid holds
    with run_cache(home) as cache, (csaf if csaf is not None else nullcontext()):
        for page in _pages(iter_nodes(settings, execute, out, progress), PAGE):
            ids = [row["vuln_id"] for row in page if _is_grid_id(row["vuln_id"])]
            # The CVE ids the page's other ids alias are primed with it, so their EPSS scores come from the page's one
            # pass of the scores file (VM-8) and not one pass per node.
            aliased = [cve for vuln_id in ids if not CVE_ID_RE.fullmatch(vuln_id) for cve in alias_cves(vuln_id, home, advisories=advisories)]
            cache.prime_epss([*ids, *aliased])
            for node in page:
                if not _is_grid_id(node["vuln_id"]):
                    continue  # reported once by the id read; nothing is looked up for it
                found = facts(node["vuln_id"], home, precedence=precedence, **extras)
                if getattr(found, "unresolved", False):
                    unresolved.append(node["vuln_id"])
                # compliance_core is a declared dependency (>= 0.9.5), so the rating type is always installed.
                if node["type"] == rating_nodes.VULNERABILITY_TYPE and found.record_state in (FOUND, REJECTED):
                    read.add(node["vuln_id"])
                    _cna_ratings(node["vuln_id"], found, out, emitted, progress, cna)
                patch = plan_patch(
                    {name: node.get(name) for name in FIELDS},
                    found.values,
                    overwrite_sources=overwrite_sources,
                )
                if not patch:
                    out.unchanged += 1
                    progress.set("nodes_unchanged", out.unchanged)
                    continue
                version = node.get("ver")
                if not isinstance(version, int):
                    out.failed += 1
                    continue
                chunk.append((node["eid"], node["type"], version, patch))
                attempted += 1
                if len(chunk) >= CHUNK or (budget is not None and out.patched + len(chunk) >= budget):
                    _write(chunk, submit, out, progress)
                    chunk = []
                if budget is not None and attempt_cap is not None and (out.patched >= budget or attempted >= attempt_cap):
                    out.stopped_early = True
                    progress.warn(
                        _SITE_BUDGET_REACHED, "GRID_WRITE_STOPPED_EARLY",
                        f"grid write: stopped at {out.patched} patched of {attempted} attempted (the run configuration's "
                        f"max_nodes_per_run is {budget}); the rest wait for the next run",
                    )
                    break
            if out.stopped_early:
                break
    if chunk:
        _write(chunk, submit, out, progress)
    _report_unresolved(unresolved, advisories, out, progress)
    if read:
        try:
            # A page at a time: a page's withdrawals need only the CVEs read and the ratings emitted this run.
            for held in held_cna_ratings(
                execute,
                lambda why: _problem(
                    out, progress, _SITE_RATINGS_READ_STALLED, "RATINGS_READ_STALLED",
                    f"ratings: {why}; a rating not read is not withdrawn this run",
                ),
            ):
                _withdraw(held, read, emitted, cna)
                cna.held_ratings.update(held)
        except Exception as exc:  # unread means unknown: nothing is withdrawn on a guess
            _problem(
                out, progress, _SITE_HELD_RATINGS_UNREAD, "RATINGS_WITHDRAWAL_SKIPPED",
                f"ratings: the held ratings could not be read, none was withdrawn: {type(exc).__name__}: {str(exc)[:160]}",
            )
            cna.held_ratings.clear()  # a part read is not what the grid holds: nothing is skipped on it
    _take(CNA_RATINGS, cna, execute, out, progress)
    if out.raised:
        progress.error(
            _SITE_NO_TYPE_READABLE, "GRID_WRITE_FAILED",
            "Enriching the vulnerability nodes failed outright: no configured vulnerability type could be read.",
        )
    if out.broken:
        progress.end(GRID_ENRICH, FAILED, reason="grid_write_failed")
    else:
        progress.end(GRID_ENRICH, COMPLETE)
    _retire_alas(execute, out, progress)
    _add_csaf_vex(settings, home, execute, out, progress)
    for tracker_source in TRACKER_PLANS:
        _add_tracker(tracker_source, settings, home, execute, out, progress)
    _add_source_links(settings, execute, out, progress)
    _add_malicious_packages(settings, home, execute, out, progress)
    return out


def _is_grid_id(value: object) -> bool:
    try:
        validate_grid_id(value)
    except ValueError:
        return False
    return True


def _report_unresolved(unresolved: list[str], advisories: AdvisoryIndex | None, out: EnrichResult, progress: Progress) -> None:
    """Say, once, which ids nothing held resolves (req-vuln-mosaic-alias-5): a GO id in no held OSV zip, an advisory
    id no held CSAF document names. Warned and counted, not kept as a run problem: the dataset that would resolve
    them may simply not be one this install holds, and the nodes are left exactly as they were."""
    out.unresolved = len(unresolved)
    progress.set("grid_write.ids_unresolved", len(unresolved))
    if unresolved:
        named = ", ".join(unresolved[:UNRESOLVED_NAMED])
        more = f", and {len(unresolved) - UNRESOLVED_NAMED} more" if len(unresolved) > UNRESOLVED_NAMED else ""
        _problem(
            out, progress, _SITE_IDS_UNRESOLVED, "GRID_IDS_UNRESOLVED",
            f"grid write: {len(unresolved)} id(s) are in no dataset held, so nothing was written to their nodes "
            f"(a GO id needs the osv source's Go ecosystem; an ALAS id needs its own advisory document held, or a held CSAF document that names it): {named}{more}",
            keep=False,
        )
    if advisories is not None and advisories.unreadable:
        _problem(
            out, progress, _SITE_ADVISORY_DOCUMENTS_UNREAD, "ADVISORY_DOCUMENTS_UNREAD",
            f"grid write: {advisories.unreadable} held CSAF document(s) could not be read while resolving advisory ids; "
            "the advisories only they name were not resolved",
            keep=False,
        )


def _open_csaf(settings: Settings, home: Path, precedence: Sequence[str], progress: Progress) -> CsafCvss | None:
    """The reader for the CSAF publishers the precedence ranks, or None when it ranks none (`req-vuln-mosaic-enrich-19`).

    Opened after this run's sources, so a feed whose metadata was read this run counts. A ranked publisher that names
    no enabled feed fails this phase and raises before any node is read: no record is written under a precedence
    that would not apply as configured, and the statements and ratings wait with it, as a refused precedence does
    at run start (`-14`)."""
    if not ranked(precedence):
        return None
    try:
        return open_csaf_cvss(home, settings, precedence)
    except CsafSourceError as exc:
        progress.error(_SITE_CSAF_SOURCE_UNRESOLVED, "CVSS_SOURCE_NOT_CONFIGURED", str(exc))
        progress.end(GRID_ENRICH, FAILED, reason="cvss_source_not_configured", message=str(exc)[:400])
        raise


def _pages(rows: Iterator[dict[str, Any]], size: int) -> Iterator[list[dict[str, Any]]]:
    page: list[dict[str, Any]] = []
    for row in rows:
        page.append(row)
        if len(page) >= size:
            yield page
            page = []
    if page:
        yield page


def _name_stalls(plan: Any, whose: str, out: EnrichResult, progress: Progress) -> None:
    """A plan whose read of the current claims stopped advancing is still used, and said: the claims after the stop
    were not read, so they are not withdrawn this run (vuln-mosaic-tap#129)."""
    for code, why in getattr(plan, "stalled", ()):
        _problem(out, progress, _SITE_CLAIMS_READ_STALLED, code, f"{whose}: {why}; a claim not read is not withdrawn this run")


def _retire_alas(execute: Execute, out: EnrichResult, progress: Progress) -> None:
    """Withdraw every claim the removed ``alas`` source left current (Q51b, req-vuln-mosaic-csaf-vex-9), whatever
    sources are enabled: no source restates them any more. A failed read withdraws nothing and names why."""
    from tap_plugin.vuln_mosaic.vex import retire_alas_from_grid

    progress.begin(RETIRE_ALAS, "Withdrawing the claims the removed alas source left current.")
    try:
        plan = retire_alas_from_grid(execute)
    except Exception as exc:  # unread means unknown: nothing is withdrawn on a guess
        _problem(out, progress, _SITE_ALAS_UNPLANNED, "ALAS_RETIREMENT_SKIPPED", f"alas retirement: nothing was withdrawn: {type(exc).__name__}: {str(exc)[:160]}")
        out.alas_retirement_not_planned = True
        progress.end(RETIRE_ALAS, FAILED, reason="alas_retirement_not_planned")
        return
    _name_stalls(plan, "alas retirement", out, progress)
    _take(ALAS, plan, execute, out, progress)  # nodes only: a withdrawal re-sends no edge, and is always sent
    progress.set("alas.statements_withdrawn", plan.withdrawn)
    progress.set("alas.ratings_withdrawn", plan.ratings_withdrawn)
    progress.end(RETIRE_ALAS, COMPLETE)


def _add_csaf_vex(settings: Settings, home: Path, execute: Execute, out: EnrichResult, progress: Progress) -> None:
    """The CSAF feeds' statements and ratings (req-vuln-mosaic-csaf-vex-6), all or nothing: a plan that cannot be
    made adds nothing and names why, and everything else still lands."""
    if not settings.sources["csaf_vex"].enabled:
        return
    from tap_plugin.vuln_mosaic.vex_csaf import plan_from_store

    progress.begin(CSAF_PLAN, "Building the CSAF statements and ratings, and the withdrawals of claims no longer made.")
    try:
        plan = plan_from_store(home, settings, execute, progress)
    except Exception as exc:  # unread means unknown: nothing is written or withdrawn on a guess
        _problem(out, progress, _SITE_CSAF_UNPLANNED, "CSAF_PLAN_SKIPPED", f"csaf_vex: no statement or rating was written: {type(exc).__name__}: {str(exc)[:160]}")
        out.csaf_vex_not_planned = True
        progress.end(CSAF_PLAN, FAILED, reason="csaf_vex_not_planned")
        return
    _name_stalls(plan, "csaf_vex", out, progress)
    _take("csaf_vex", plan, execute, out, progress)
    out.csaf_statements = [
        dict(envelope["node"]) for envelope in plan.envelopes if envelope.get("entity", {}).get("entity_type") == vex.STATEMENT_TYPE
    ]
    if plan.skipped_unwritable:
        _problem(
            out, progress, _SITE_CSAF_SKIPPED_UNWRITABLE, "CSAF_STATEMENTS_SKIPPED",
            f"csaf_vex: {plan.skipped_unwritable} statement(s) skipped: a package name or status longer than the types hold",
        )
    if plan.skipped_no_vulnerability:
        _problem(
            out, progress, _SITE_CSAF_SKIPPED_NO_VULN, "CSAF_STATEMENTS_SKIPPED_NO_VULNERABILITY",
            f"csaf_vex: {plan.skipped_no_vulnerability} statement(s) skipped: their CVE has no compliance_vulnerability node",
        )
    progress.end(CSAF_PLAN, COMPLETE)


def _add_source_links(settings: Settings, execute: Execute, out: EnrichResult, progress: Progress) -> None:
    """The opt-in package-matching stage (req-vuln-mosaic-source-links): the source package of each installed binary
    this run's current fixed CSAF statements name, all or nothing. With no CSAF plan this run there is nothing to
    read the names from, and with a grid read that fails nothing is known: either way no link is written, the
    scope fails and says why, and everything else still lands."""
    if not run_grid(settings).package_matching:
        return
    from tap_plugin.vuln_mosaic import source_links

    progress.begin(SOURCE_LINKS, "Linking installed packages to the source packages the statements name.")
    if out.csaf_statements is None:
        reason = "the csaf_vex source is off" if not settings.sources["csaf_vex"].enabled else "the CSAF plan was not made"
        _problem(out, progress, _SITE_SOURCE_LINKS_UNPLANNED, "SOURCE_LINKS_SKIPPED", f"package matching: no source link was written: {reason}")
        out.source_links_not_planned = True
        progress.end(SOURCE_LINKS, FAILED, reason="source_links_not_planned")
        return
    try:
        plan = source_links.plan_from_grid(execute, out.csaf_statements)
    except Exception as exc:  # unread means unknown: no link is written on a guess
        _problem(
            out, progress, _SITE_SOURCE_LINKS_UNPLANNED, "SOURCE_LINKS_SKIPPED",
            f"package matching: no source link was written: {type(exc).__name__}: {str(exc)[:160]}",
        )
        out.source_links_not_planned = True
        progress.end(SOURCE_LINKS, FAILED, reason="source_links_not_planned")
        return
    if plan.claims:
        out.batches.append((source_links.LABEL, plan.claims))
        nodes, edges = vex_delta.envelopes_of(plan.claims)
        out.grift_nodes.extend(nodes)
        out.grift_edges.extend(edges)
    for name in ("candidates", "links", "sources", "already_linked", "no_release", "not_named_on_release"):
        progress.set(f"source_links.{name}", getattr(plan, name))
    progress.set("source_links.ambiguous", len(plan.ambiguous))
    for cause in source_links.CAUSES:
        progress.set(f"source_links.no_release.{cause}", plan.no_release_causes.get(cause, 0))
    if plan.no_release:
        counts = plan.no_release_causes
        systems = sorted(plan.unlisted_systems.items(), key=lambda item: (-item[1], item[0]))
        listed = "; ".join(f"{label}: {n}" for label, n in systems)
        progress.info(
            _SITE_SOURCE_LINKS_NO_RELEASE, "SOURCE_LINKS_NO_RELEASE",
            f"package matching: {plan.no_release} of {plan.candidates} named package(s) have no host on a listed release: "
            f"{counts.get(source_links.UNLISTED, 0)} on an operating system that is not listed, "
            f"{counts.get(source_links.TWO_RELEASES, 0)} on a host that runs two listed releases, "
            f"{counts.get(source_links.NO_OPERATING_SYSTEM, 0)} on a host with no operating system on the grid, "
            f"{counts.get(source_links.NO_HOST, 0)} that no host installs"
            + (f". Operating systems not listed (os_id version_id: number of packages): {listed}" if listed else ""),
            {"no_release": plan.no_release, "candidates": plan.candidates, "causes": dict(counts), "unlisted_systems": dict(systems)},
        )
    if plan.ambiguous:
        _problem(
            out, progress, _SITE_SOURCE_LINKS_AMBIGUOUS, "SOURCE_LINKS_AMBIGUOUS",
            f"package matching: {len(plan.ambiguous)} package(s) not linked, the statements name two sources: {'; '.join(plan.ambiguous[:5])}",
        )
    progress.end(SOURCE_LINKS, COMPLETE)


def _add_malicious_packages(settings: Settings, home: Path, execute: Execute, out: EnrichResult, progress: Progress) -> None:
    """The other half of the opt-in package matching (req-vuln-mosaic-mal-match): one scan run, with a finding for
    each package on the grid a held malicious-package record names. A grid read that fails writes nothing and fails
    the scope; a held copy that was not read in full closes nothing and leaves the scope partial; an ecosystem
    with no held copy is warned of and is not a failure."""
    if not run_grid(settings).package_matching:
        return
    from datetime import UTC, datetime

    from tap_plugin.vuln_mosaic import mal_match

    progress.begin(MALICIOUS_PACKAGES, "Comparing the packages on the grid with the held malicious-package records.")
    try:
        osv = settings.sources["osv"]
        plan = mal_match.plan_from_grid(
            execute, home, now=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            listed=osv.ecosystems if osv.enabled else (),  # a copy the osv source no longer refreshes is not read
        )
    except Exception as exc:  # unread means unknown: no finding is written or withdrawn on a guess
        _problem(
            out, progress, _SITE_MAL_UNPLANNED, "MALICIOUS_PACKAGES_SKIPPED",
            f"malicious packages: nothing was written: {type(exc).__name__}: {str(exc)[:160]}",
        )
        out.malicious_packages_not_planned = True
        progress.end(MALICIOUS_PACKAGES, FAILED, reason="malicious_packages_not_planned")
        return
    out.batches.append((mal_match.LABEL, plan.claims))
    nodes, edges = vex_delta.envelopes_of(plan.claims)
    out.grift_nodes.extend(nodes)
    out.grift_edges.extend(edges)
    for name in ("packages", "matched", "opened", "unchanged", "withdrawn", "vulnerabilities_created", "not_closed", "key_too_long"):
        progress.set(f"malicious_packages.{name}", getattr(plan, name))
    progress.set("malicious_packages.not_evaluated", len(plan.not_evaluated))
    if plan.not_evaluated:
        _problem(
            out, progress, _SITE_MAL_NOT_EVALUATED, "MALICIOUS_PACKAGES_NOT_EVALUATED",
            f"malicious packages: {len(plan.not_evaluated)} record(s) name a package on the grid without saying for certain which versions "
            f"(a version range this stage does not read, or no version at all), and were not matched: {'; '.join(plan.not_evaluated[:5])}",
        )
    if plan.key_too_long:
        _problem(
            out, progress, _SITE_MAL_KEY_TOO_LONG, "MALICIOUS_PACKAGES_KEY_TOO_LONG",
            f"malicious packages: {plan.key_too_long} match(es) not written: the finding's key would be longer than the type holds",
        )
    if plan.not_held:
        which = "; ".join(f"{ecosystem}: {count} package(s)" for ecosystem, count in sorted(plan.not_held.items()))
        _problem(
            out, progress, _SITE_MAL_NOT_HELD, "MALICIOUS_PACKAGES_NOT_HELD",
            f"malicious packages: {len(plan.not_held)} ecosystem(s) with packages on the grid were not compared, because the osv "
            f"source is off or does not list them, or no copy is held: {which}",
        )
    progress.set("malicious_packages.not_compared", sum(plan.not_held.values()))
    progress.set("malicious_packages.empty_copy", len(plan.empty))
    if plan.empty:
        which = "; ".join(f"{ecosystem}: {left} open finding(s) left as they are" for ecosystem, left in sorted(plan.empty.items()))
        _problem(
            out, progress, _SITE_MAL_EMPTY, "MALICIOUS_PACKAGES_EMPTY_COPY",
            f"malicious packages: the held copy of {len(plan.empty)} ecosystem(s) has no malicious-package record at all, "
            f"which closes nothing: {which}",
        )
    if plan.unread:
        why = "; ".join(f"{ecosystem}: {reason}" for ecosystem, reason in sorted(plan.unread.items()))
        _problem(
            out, progress, _SITE_MAL_UNREAD, "MALICIOUS_PACKAGES_UNREAD",
            f"malicious packages: the held copy of {len(plan.unread)} ecosystem(s) could not be read in full, "
            f"and {plan.not_closed} open finding(s) of theirs were left as they are: {why}",
        )
        progress.end(MALICIOUS_PACKAGES, PARTIAL, reason="malicious_packages_unread")
        return
    if any(plan.empty.values()):
        progress.end(MALICIOUS_PACKAGES, PARTIAL, reason="malicious_packages_empty_copy")
        return
    progress.end(MALICIOUS_PACKAGES, COMPLETE)


def _add_tracker(source: str, settings: Settings, home: Path, execute: Execute, out: EnrichResult, progress: Progress) -> None:
    """One distribution tracker's statements and ratings (req-vuln-mosaic-distro-tracker), all or nothing: a plan
    that cannot be made adds nothing and names why, and everything else still lands."""
    if not settings.sources[source].enabled:
        return
    from tap_plugin.vuln_mosaic import vex_distro

    tracker = vex_distro.UBUNTU if source == "ubuntu_cve_tracker" else vex_distro.DEBIAN
    phase = TRACKER_PLANS[source]
    progress.begin(phase, f"Building the {source} statements and ratings, and the withdrawals of claims no longer made.")
    try:
        plan = vex_distro.plan_from_store(tracker, home, settings, execute, progress)
    except Exception as exc:  # unread means unknown: nothing is written or withdrawn on a guess
        _problem(
            out, progress, _SITE_TRACKER_UNPLANNED, "DISTRO_TRACKER_PLAN_SKIPPED",
            f"{source}: no statement or rating was written: {type(exc).__name__}: {str(exc)[:160]}",
        )
        out.trackers_not_planned.append(source)
        progress.end(phase, FAILED, reason=f"{source}_not_planned")
        return
    _name_stalls(plan, source, out, progress)
    _take(source, plan, execute, out, progress)
    if plan.skipped_unwritable:
        _problem(
            out, progress, _SITE_TRACKER_SKIPPED_UNWRITABLE, "DISTRO_TRACKER_STATEMENTS_SKIPPED",
            f"{source}: {plan.skipped_unwritable} statement(s) skipped: a package name longer than the stream holds",
        )
    progress.end(phase, COMPLETE)
