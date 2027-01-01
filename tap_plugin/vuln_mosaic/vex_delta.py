"""Send only the claims the grid does not already hold as they are (VM-22, vuln-mosaic-tap#139).

A plan builds an envelope for every statement and rating a source makes. Most of them are on the grid already,
unchanged since the last run, and importing them again costs the grid an upsert per node and edge for nothing
(*ran* 2026-12-31 on core 0.10.0-rc.1: an identical document imported twice leaves every node at the version it
had, and core still counts every node and edge of the second import as upserted).

A **claim** here is one node this producer owns (a VEX statement or a rating), the edges that leave it, and the
package streams those edges point at. A claim is **unchanged**, and not sent, when the grid holds a current node
under the same ``source_key`` with every owned field equal *and* every edge the claim carries is on the grid. The
edges are part of the test because a node read alone does not prove its links: a vulnerability deleted and created
again takes the ``ASSESSES`` edge with it, and a statement skipped on its fields alone would stay unlinked for good.
A withdrawal is always sent: it exists only because the grid holds the claim current.

Which target an edge points at is not compared. A claim's key names its CVE and its package stream, so a claim
under one key always points at the same two things; only whether the edge is there can differ.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes
from tap_plugin.vuln_mosaic import vex
from tap_plugin.vuln_mosaic.vex_distro import SCOPED_TO_RATED

Execute = Callable[..., dict[str, Any]]

#: The owned fields of a rating that the read of the current ratings returns (``vex.read_current_ratings``).
RATING_FIELDS = ("issuer", "rating", "scale", "cvss_score", "cvss_vector", "cvss_version")
#: Keys per read of the edges: the page the claims themselves are read with (``vex.read_current``).
WINDOW = 500

STATEMENT = "statement"
RATING = "rating"
#: Per kind of claim: its node type, the ``source`` its rows carry, and each edge type with the type it points at.
_KINDS: dict[str, tuple[str, str, dict[str, str]]] = {
    STATEMENT: (vex.STATEMENT_TYPE, vex.PRODUCER, {vex.ASSESSES: vex.VULNERABILITY_TYPE, vex.SCOPED_TO: vex.STREAM_TYPE}),
    RATING: (
        rating_nodes.RATING_TYPE,
        rating_nodes.SOURCE,
        {rating_nodes.RATES: rating_nodes.VULNERABILITY_TYPE, SCOPED_TO_RATED: vex.STREAM_TYPE},
    ),
}


_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


@dataclass
class Claim:
    """One statement or rating node, the edges that leave it, and the stream nodes those edges point at."""

    kind: str
    key: str
    node: dict[str, Any]
    edges: list[dict[str, Any]] = field(default_factory=list)
    streams: list[dict[str, Any]] = field(default_factory=list)

    @property
    def withdrawn(self) -> bool:
        return self.node["node"].get("state") == vex.WITHDRAWN

    @property
    def cve(self) -> str | None:
        """The CVE the claim is about, read from its edge to the vulnerability; None for a withdrawal, which
        carries no edge."""
        for edge in self.edges:
            to_key = edge["edge"].get("to_key")
            if isinstance(to_key, dict) and isinstance(to_key.get("key"), dict) and "vuln_id" in to_key["key"]:
                return str(to_key["key"]["vuln_id"])
        return None

    @property
    def group(self) -> str:
        """What a document is split between: the claims of one CVE stay together. A withdrawal carries no edge,
        so its CVE is read from its key, which names it; that keeps a withdrawal in the document of the claim
        that replaces it, so a refusal never lands one without the other."""
        if self.cve:
            return self.cve
        named = _CVE.search(self.key)
        return named.group(0) if named else self.key


def claims_of(envelopes: Iterable[Mapping[str, Any]]) -> list[Claim]:
    """The claims in a plan's envelopes, in the plan's order. Every edge belongs to the node it leaves; a stream
    node belongs to each claim an edge of which points at it."""
    claims: dict[str, Claim] = {}
    streams: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for envelope in envelopes:
        entity = envelope["entity"]
        if entity["entity_type"] == "edge":
            edges.append(dict(envelope))
        elif entity["entity_type"] == vex.STREAM_TYPE:
            streams[entity["ref"]] = dict(envelope)
        else:
            kind = RATING if entity["entity_type"] == rating_nodes.RATING_TYPE else STATEMENT
            claims[entity["ref"]] = Claim(kind, str(envelope["node"].get("source_key")), dict(envelope))
    for edge in edges:
        claim = claims.get(edge["edge"].get("from_ref"))
        if claim is None:
            continue  # an edge of no node in the plan: no plan builds one, and it would refuse its document
        claim.edges.append(edge)
        stream = streams.get(edge["edge"].get("to_ref"))
        if stream is not None and stream not in claim.streams:
            claim.streams.append(stream)
    return list(claims.values())


def envelopes_of(claims: Iterable[Claim]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The nodes and the edges of one document: each stream once, however many of the claims point at it."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    sent: set[str] = set()
    for claim in claims:
        for stream in claim.streams:
            if stream["entity"]["ref"] not in sent:
                sent.add(stream["entity"]["ref"])
                nodes.append(stream)
        nodes.append(claim.node)
        edges.extend(claim.edges)
    return nodes, edges


def same(held: object, ours: object) -> bool:
    """Equal as the grid holds it. A number read back through Gryphon may be text and a list may be its JSON text
    (``enrich._same``, VM-4): neither is a change."""
    if isinstance(ours, bool) or isinstance(held, bool):
        return held is ours
    if isinstance(ours, int | float) and isinstance(held, int | float | str):
        try:
            return float(held) == float(ours)
        except ValueError:
            return False
    if isinstance(ours, list) and isinstance(held, str):
        try:
            return json.loads(held) == ours
        except ValueError:
            return False
    return held == ours


#: The statement fields that hold a time. One instant has more than one spelling (``Z`` or ``+00:00``, with or
#: without a fraction), and the grid hands back its own, so these are compared as instants (VM-26).
TIME_FIELDS = frozenset({"stated_at", "revised_at"})


def _instant(value: object) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return None
    return None


def same_instant(held: object, ours: object) -> bool:
    """Equal as instants, however each is spelt. A value that is not a time, or a time with no offset beside one
    with an offset, is equal only to itself."""
    a, b = _instant(held), _instant(ours)
    if a is None or b is None or (a.tzinfo is None) != (b.tzinfo is None):
        return held == ours
    return a == b


def _fields_equal(claim: Claim, row: Mapping[str, Any]) -> bool:
    names = vex.STATEMENT_FIELDS if claim.kind == STATEMENT else RATING_FIELDS
    ours = claim.node["node"]
    return all(
        (same_instant if name in TIME_FIELDS else same)(row.get(name), ours.get(name)) for name in names
    )


def _links_query(node_type: str, edge_type: str, target_type: str) -> str:
    # WORKAROUND(unified-systems-com/tap#298): a traversal takes no ORDER BY or LIMIT, so the read is bounded by the keys it is asked about: one window of
    # keys the claims' own paged read already returned.
    return (
        f"MATCH (c:{node_type})-[e:{edge_type}]->(t:{target_type}) WHERE c.data.source = $source AND c.data.state = $state "
        "AND c.data.source_key >= $first AND c.data.source_key <= $last RETURN c.data.source_key AS source_key"
    )


def read_links(execute: Execute | None, kind: str, edge_type: str, keys: Iterable[str]) -> Counter[str]:
    """How many edges of ``edge_type`` each current claim of ``kind`` has on the grid, for the claims in the key
    ranges of ``keys``. Raises when the grid cannot be read: the caller then sends every claim, as it did before
    there was anything to skip.

    A read asks for a range of keys, not a list of them, so it also returns this producer's other current claims
    whose keys fall inside the range. The windows cap how many keys one read is asked about, not how many rows it
    returns; the rows are at most this producer's current claims of the kind."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # late: the refresh core stays Django-free
    node_type, source, targets = _KINDS[kind]
    ordered = sorted(set(keys))
    linked: Counter[str] = Counter()
    query = _links_query(node_type, edge_type, targets[edge_type])
    for start in range(0, len(ordered), WINDOW):
        window = ordered[start : start + WINDOW]
        rows = execute(query, {"source": source, "state": vex.CURRENT, "first": window[0], "last": window[-1]}).get("rows") or []
        linked.update(r["source_key"] for r in rows if isinstance(r, dict) and isinstance(r.get("source_key"), str))
    return linked


@dataclass
class Delta:
    """What is left to send of one plan, and how much of it the grid already held."""

    claims: list[Claim] = field(default_factory=list)
    statements_unchanged: int = 0
    ratings_unchanged: int = 0
    #: Why nothing could be skipped, when the edges could not be read; every claim is then sent.
    unread: str | None = None

    def count(self, kind: str, *, withdrawn: bool) -> int:
        return sum(1 for c in self.claims if c.kind == kind and c.withdrawn is withdrawn)


def changed_only(
    envelopes: Iterable[Mapping[str, Any]],
    held_statements: Mapping[str, Mapping[str, Any]],
    held_ratings: Mapping[str, Mapping[str, Any]],
    execute: Execute | None,
) -> Delta:
    """The claims of a plan that must be sent: every withdrawal, and every claim the grid does not hold as it is."""
    out = Delta()
    held = {STATEMENT: held_statements, RATING: held_ratings}
    candidates: list[Claim] = []
    for claim in claims_of(envelopes):
        row = None if claim.withdrawn else held[claim.kind].get(claim.key)
        if row is not None and _fields_equal(claim, row):
            candidates.append(claim)
        else:
            out.claims.append(claim)
    if not candidates:
        return out
    # The edges are read only for the claims whose fields are equal, an edge type at a time.
    wanted: dict[tuple[str, str], set[str]] = {}
    for claim in candidates:
        for edge in claim.edges:
            wanted.setdefault((claim.kind, edge["edge"]["edge_type"]), set()).add(claim.key)
    try:
        linked = {pair: read_links(execute, pair[0], pair[1], keys) for pair, keys in wanted.items()}
    except Exception as exc:  # unread means unknown: nothing is skipped on a guess
        out.unread = f"{type(exc).__name__}: {str(exc)[:160]}"
        out.claims.extend(candidates)
        return out
    for claim in candidates:
        carried = Counter(edge["edge"]["edge_type"] for edge in claim.edges)
        if all(linked[(claim.kind, edge_type)][claim.key] >= count for edge_type, count in carried.items()):
            if claim.kind == STATEMENT:
                out.statements_unchanged += 1
            else:
                out.ratings_unchanged += 1
        else:
            out.claims.append(claim)  # a link is gone: the claim is sent again, which restores it
    return out


__all__ = ["Claim", "Delta", "changed_only", "claims_of", "envelopes_of", "read_links", "same", "same_instant"]
