"""The Ubuntu and Debian security trackers' claims as VEX statements and ratings (req-vuln-mosaic-distro-tracker).

The shapes are ``vex.py``'s, as the CSAF reader writes them: one ``compliance_vex_statement`` per (CVE, release,
source package, tracker word), ASSESSING the CVE's ``compliance_vulnerability`` and SCOPED_TO the
``computing_core__package_stream`` ``(deb, codename, repository, source package)``. Neither tracker gives a statement
id, so the claim is the key (Q23c): ``["ubuntu-uct", CVE, release key, package, word]`` and ``["debian-tracker",
CVE, codename, package, word]``. A changed word withdraws the old statement and writes the new one.

The status is the OpenVEX word, and the tracker's own word is kept in the key and in ``status_notes``:

- Ubuntu: ``released`` -> fixed; ``not-affected`` -> not_affected; ``needs-triage`` -> under_investigation;
  ``needed``, ``in-progress``, ``pending``, ``deferred`` and ``ignored`` -> affected. ``DNE`` (the package does not
  exist in that release) writes nothing and is counted (George, Q366e).
- Debian: ``fixed`` -> fixed; ``not-affected`` -> not_affected; ``undetermined`` -> under_investigation;
  ``ignored``, ``postponed``, ``no-dsa``, ``end-of-life`` and ``unfixed`` -> affected. ``<removed>`` cannot be told
  from ``unfixed`` in the JSON and reads as ``unfixed`` (Q366e).

Ratings (George, Q365c): Ubuntu's ``Priority:`` is CVE-wide, so it is one ``compliance_vulnerability_rating``
``ubuntu-uct:<CVE>`` with no product. A ``Priority_<package>:`` override and Debian's urgency are per product, so
each is its own rating, keyed ``ubuntu-uct:<CVE>:<release>:<package>`` or ``debian-tracker:<CVE>:<codename>:<package>``,
and scoped to its stream by ``SCOPED_TO_COMPLIANCE_RATED_PRODUCT`` (compliance_core >= 0.9.11).

Withdrawal reads only what was observed: a current statement or rating of this producer is withdrawn only for a
CVE the tracker was read for whole (a held Ubuntu file, or one shown absent; the held Debian file) and that this
run's vulnerability read returned, and only when the claim is no longer made, on a release no longer listed
included (Q366e).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from tap_plugin.vuln_mosaic import ratings as rating_nodes
from tap_plugin.vuln_mosaic import vex
from tap_plugin.vuln_mosaic.progress import Progress
from tap_plugin.vuln_mosaic.settings import run_grid

UBUNTU, DEBIAN = "ubuntu-uct", "debian-tracker"
ECOSYSTEM = "deb"
SCOPED_TO_RATED = "SCOPED_TO_COMPLIANCE_RATED_PRODUCT__compliance_core"

UBUNTU_STATUS = {
    "released": "fixed",
    "not-affected": "not_affected",
    "needs-triage": "under_investigation",
    "needed": "affected",
    "in-progress": "affected",
    "pending": "affected",
    "deferred": "affected",
    "ignored": "affected",
}
DEBIAN_STATUS = {
    "fixed": "fixed",
    "not-affected": "not_affected",
    "undetermined": "under_investigation",
    "ignored": "affected",
    "postponed": "affected",
    "no-dsa": "affected",
    "end-of-life": "affected",
    "unfixed": "affected",
}
#: What each word means, from the trackers' own documentation (Ubuntu: the tracker README, "Package Status";
#: Debian: https://security-team.debian.org/security_tracker.html and the tracker's data/CVE/list tags).
UBUNTU_MEANING = {
    "needs-triage": "The vulnerability of this package for this release is not known yet; it needs to be evaluated.",
    "needed": "This package for this release is vulnerable and needs fixing.",
    "in-progress": "This package for this release is vulnerable, needs fixing, and is being worked on.",
    "pending": "This package for this release is vulnerable, and an update is pending, usually waiting for upload or publication.",
    "deferred": "This package for this release is vulnerable, the problem is understood, but fixing it has been deferred.",
    "ignored": "This package for this release is related to the CVE but is being ignored: no update is planned.",
    "released": "An update has been uploaded and published.",
    "not-affected": "This package for this release, while related to the CVE, is not affected by the issue.",
}
DEBIAN_MEANING = {
    "unfixed": "This package for this release is vulnerable and not fixed yet.",
    "no-dsa": "A lower-impact issue: no security advisory is planned; it may be fixed in a point release.",
    "postponed": "A lower-impact issue whose fix is postponed, for example to the next point release.",
    "ignored": "The issue is ignored for this release: no update will be provided for it.",
    "end-of-life": "This package is no longer supported for security updates in this release.",
    "undetermined": "Whether this package for this release is affected has not been determined yet.",
    "fixed": "Fixed in this release.",
    "not-affected": "This package for this release is not affected.",
}
UBUNTU_AUTHOR, DEBIAN_AUTHOR = "Ubuntu Security Team", "Debian Security Team"
UBUNTU_ISSUER, DEBIAN_ISSUER = "Ubuntu", "Debian"
#: The word is kept verbatim, so the label names the scale and does not promise its values (review round 2 on #112).
UBUNTU_SCALE = "Ubuntu CVE Tracker priority"
DEBIAN_SCALE = "Debian security tracker urgency"
#: The words a tracker uses for "no rating yet". They are the absence of a rating, not a rating, so no node is
#: written for them (three states, never two): Debian's urgency "not yet assigned", Ubuntu's "untriaged" priority.
NOT_RATED = frozenset({"not yet assigned", "untriaged"})


@dataclass(frozen=True)
class Claim:
    """One tracker row ready to write: a statement, its stream and, where the tracker gives one, its own rating."""

    tracker: str
    cve_id: str
    release: str  # the tracker's release key, as written (``jammy``, ``esm-infra/focal``, ``bookworm``)
    codename: str
    repository: str
    package: str
    word: str
    note: str | None = None
    fixed_version: str | None = None
    urgency: str | None = None  # Debian's, per row
    priority_override: str | None = None  # Ubuntu's Priority_<package>, per package

    @property
    def status(self) -> str:
        return (UBUNTU_STATUS if self.tracker == UBUNTU else DEBIAN_STATUS)[self.word]

    @property
    def source_key(self) -> str:
        return json.dumps([self.tracker, self.cve_id, self.release, self.package, self.word], separators=(",", ":"))

    @property
    def stream_key(self) -> dict[str, str]:
        return {"ecosystem": ECOSYSTEM, "distro": self.codename, "repository": self.repository, "name": self.package}

    @property
    def locator(self) -> str:
        return f"{ECOSYSTEM}:{'ubuntu' if self.tracker == UBUNTU else 'debian'}/{self.release}/{self.package}"


def _prefix(tracker: str) -> str:
    return f'["{tracker}",'


def owner_of_statement(source_key: Any, tracker: str) -> str | None:
    """The CVE a statement key of ``tracker`` names, or None for any other key."""
    if not isinstance(source_key, str) or not source_key.startswith(_prefix(tracker)):
        return None
    try:
        parts = json.loads(source_key)
    except ValueError:
        return None
    if isinstance(parts, list) and len(parts) == 5 and all(isinstance(p, str) for p in parts):
        return parts[1]
    return None


def rating_prefix(tracker: str) -> str:
    return f"{tracker}:"


def owner_of_rating(source_key: str, tracker: str) -> str | None:
    """The CVE a rating key of ``tracker`` names: ``<tracker>:<CVE>`` or ``<tracker>:<CVE>:<release>:<package>``."""
    if not source_key.startswith(rating_prefix(tracker)):
        return None
    cve = source_key[len(rating_prefix(tracker)) :].split(":", 1)[0]
    return cve or None


def _name(c: Claim) -> str:
    return f"{c.cve_id} · {c.package} on {c.release}: {c.word}"[:255]


def _notes(c: Claim) -> str:
    if c.tracker == UBUNTU:
        text = f"Ubuntu CVE Tracker status: {c.word}"
        return f"{text} ({c.note})" if c.note else text
    parts = [f"Debian security tracker: {c.word}", f"urgency {c.urgency}"]
    if c.note:
        parts.append(f"no-dsa: {c.note}")
    return "; ".join(parts)


def _action(c: Claim) -> str | None:
    if c.status == "not_affected":
        return None
    meaning = (UBUNTU_MEANING if c.tracker == UBUNTU else DEBIAN_MEANING).get(c.word)
    if c.status == "fixed":
        version = c.fixed_version if c.tracker == DEBIAN else c.note
        return f"Fixed in {version}." if version else meaning
    if c.tracker == UBUNTU and c.note:
        return f"{meaning} Note: {c.note}"
    return meaning


def _impact(c: Claim) -> str | None:
    if c.status != "not_affected":
        return None
    meaning = (UBUNTU_MEANING if c.tracker == UBUNTU else DEBIAN_MEANING)["not-affected"]
    return f"{meaning} Note: {c.note}" if c.tracker == UBUNTU and c.note else meaning


def statement_fields(c: Claim) -> dict[str, Any]:
    return {
        "source": vex.PRODUCER,
        "source_key": c.source_key,
        "name": _name(c),
        "state": vex.CURRENT,
        "status": c.status,
        "justification": None,  # the trackers give a note, never a label, and a label is not inferred from it
        "status_notes": _notes(c),
        "impact_statement": _impact(c),
        "action_statement": _action(c),
        "author": UBUNTU_AUTHOR if c.tracker == UBUNTU else DEBIAN_AUTHOR,
        "stated_at": None,  # neither tracker gives the claim an instant of its own
        "revised_at": None,
        "binary_packages": None,  # neither tracker pairs binary packages with a source on a claim
    }


@dataclass(frozen=True)
class Rated:
    """A rating to write, scoped to the claim's stream when it is per product."""

    rating: rating_nodes.Rating
    claim: Claim | None  # None: about the vulnerability as a whole


def ubuntu_claims(record: Any, releases: Iterable[str]) -> tuple[list[Claim], int]:
    """The claims of one parsed Ubuntu file on the listed releases, and how many DNE rows were skipped."""
    from tap_plugin.vuln_mosaic.tracker_ubuntu import split_release

    on = set(releases)
    out: list[Claim] = []
    dne = 0
    for row in record.rows:
        if row.release not in on:
            continue
        if row.status == "DNE":
            dne += 1
            continue
        codename, repository = split_release(row.release)
        out.append(
            Claim(
                UBUNTU, record.cve_id, row.release, codename, repository, row.package, row.status, row.note,
                priority_override=record.priority_overrides.get(row.package),
            )
        )
    return out, dne


def debian_claims(rows: Iterable[Any]) -> list[Claim]:
    from tap_plugin.vuln_mosaic.tracker_ubuntu import ARCHIVE

    return [
        Claim(
            DEBIAN, r.cve_id, r.release, r.release, ARCHIVE, r.package, r.word, r.nodsa,
            fixed_version=r.fixed_version if r.word == "fixed" else None, urgency=r.urgency,
        )
        for r in rows
    ]


def ratings_for(tracker: str, cve_id: str, claims: Iterable[Claim], priority: str | None = None) -> list[Rated]:
    out: list[Rated] = []
    if tracker == UBUNTU and priority and priority not in NOT_RATED:
        out.append(Rated(rating_nodes.Rating(f"{rating_prefix(UBUNTU)}{cve_id}", cve_id, UBUNTU_ISSUER, priority, UBUNTU_SCALE), None))
    for c in claims:
        word = c.priority_override if tracker == UBUNTU else c.urgency
        if not word or word in NOT_RATED:
            continue
        key = f"{rating_prefix(tracker)}{cve_id}:{c.release}:{c.package}"
        issuer, scale = (UBUNTU_ISSUER, UBUNTU_SCALE) if tracker == UBUNTU else (DEBIAN_ISSUER, DEBIAN_SCALE)
        out.append(Rated(rating_nodes.Rating(key, cve_id, issuer, word, scale), c))
    return out


def plan(
    tracker: str,
    claims: Iterable[Claim],
    rated: Iterable[Rated],
    observed: Iterable[str],
    current: Iterable[Mapping[str, Any]],
    current_ratings: Mapping[str, Mapping[str, Any]],
    held_vulnerabilities: Iterable[str],
) -> vex.Plan:
    """The envelopes for one tracker. ``observed``: every CVE the tracker was read for whole. ``current`` and
    ``current_ratings``: this producer's current statements and ratings of the tracker, every owned field."""
    held, seen = set(held_vulnerabilities), set(observed)
    out = vex.Plan()
    stated: set[str] = set()
    streams: dict[str, str] = {}

    def stream_ref(c: Claim) -> str:
        sid = json.dumps(c.stream_key, sort_keys=True)
        if sid not in streams:
            streams[sid] = f"{tracker}-stream-{len(streams)}"
            out.envelopes.append(vex._node(streams[sid], vex.STREAM_TYPE, c.package, c.stream_key, vex.STREAM_DIMENSIONS))
        return streams[sid]

    written_claims: set[str] = set()
    for c in claims:
        if c.cve_id not in held:
            out.skipped_no_vulnerability += 1
            continue
        if c.source_key in stated:
            continue
        stated.add(c.source_key)
        if len(c.package) > vex.PACKAGE_NAME_BOUND or len(c.status) > vex.STATUS_BOUND:
            out.skipped_unwritable += 1
            continue
        ref = f"{tracker}-statement-{len(stated)}"
        stream = stream_ref(c)
        out.envelopes.append(vex._node(ref, vex.STATEMENT_TYPE, _name(c), statement_fields(c), vex.STATEMENT_DIMENSIONS))
        out.envelopes.append(
            vex._edge(f"{ref}-assesses", vex.ASSESSES, ref, {"entity_type": vex.VULNERABILITY_TYPE, "key": {"vuln_id": c.cve_id}})
        )
        out.envelopes.append(vex._edge(f"{ref}-product", vex.SCOPED_TO, ref, {"ref": stream}, {"role": "product", "locator": c.locator}))
        written_claims.add(c.source_key)
        out.written += 1
    for row in current:
        key = row.get("source_key")
        cve = owner_of_statement(key, tracker)
        if cve is None or cve not in seen or cve not in held or key in stated:
            continue
        fields = {name: row.get(name) for name in vex.STATEMENT_FIELDS}
        fields["state"] = vex.WITHDRAWN
        out.envelopes.append(
            vex._node(f"{tracker}-withdrawn-{out.withdrawn}", vex.STATEMENT_TYPE, str(fields.get("name") or key)[:255], fields, vex.STATEMENT_DIMENSIONS)
        )
        out.withdrawn += 1
    emitted: set[str] = set()
    for item in rated:
        r, c = item.rating, item.claim
        if r.cve_id not in held or r.source_key in emitted:
            continue
        if c is not None and c.source_key not in written_claims:
            continue  # its claim was not written (no vulnerability, or unwritable): nothing to scope it to
        ref = f"{tracker}-rating-{len(emitted)}"
        node, rates = rating_nodes.envelopes(r, ref)
        out.envelopes.extend((node, rates))
        if c is not None:
            out.envelopes.append(vex._edge(f"{ref}.product", SCOPED_TO_RATED, ref, {"ref": stream_ref(c)}, {"locator": c.locator}))
        emitted.add(r.source_key)
        out.ratings_current += 1
    for key, row in sorted(current_ratings.items()):
        cve = owner_of_rating(key, tracker)
        if key in emitted or cve is None or cve not in seen or cve not in held:
            continue
        rating = rating_nodes.Rating(
            key, cve, str(row.get("issuer") or ""), str(row.get("rating") or ""), row.get("scale"), state=rating_nodes.WITHDRAWN
        )
        node, rates = rating_nodes.envelopes(rating, f"{tracker}-rating-withdrawn-{out.ratings_withdrawn}")
        out.envelopes.extend((node, rates))
        out.ratings_withdrawn += 1
    return out


# -- from the stores ---------------------------------------------------------------------------------------------

_SITE_PLAN_BUILT = "5d2e"
_SITE_PLAN_DNE = "a81c"


def plan_from_store(tracker: str, home: Any, settings: Any, execute: vex.Execute | None = None, progress: Progress | None = None) -> vex.Plan:
    """The whole plan for one tracker from what its store holds and what the grid holds. Raises when the grid
    cannot be read or the held data cannot be read whole, so nothing is written or withdrawn on a guess."""
    from dataclasses import replace

    from tap_plugin.vuln_mosaic.collectors.refresh.gridread import read_grid_ids

    progress = progress or Progress()
    held = read_grid_ids(replace(settings, grid=replace(run_grid(settings), vulnerability_types=(vex.VULNERABILITY_TYPE,))), execute)
    if held.problems and not held.ids:
        raise RuntimeError("could not read the held vulnerabilities: " + "; ".join(held.problems)[:300])
    cves = sorted({i for i in held.ids if i.startswith("CVE-")})
    claims: list[Claim] = []
    rated: list[Rated] = []
    observed: list[str] = []
    dne = 0
    if tracker == UBUNTU:
        claims, rated, observed, dne = _ubuntu_from_store(home, settings, cves)
    else:
        claims, rated, observed = _debian_from_store(home, settings, cves)
    stalls: list[tuple[str, str]] = []
    current = vex.read_current(
        execute, keep=lambda key: owner_of_statement(key, tracker) is not None, stalled=lambda why: stalls.append((vex.STATEMENTS_STALLED, why))
    )
    current_ratings = vex.read_current_ratings(
        execute, prefixes=(rating_prefix(tracker),), stalled=lambda why: stalls.append((vex.RATINGS_STALLED, why))
    )
    out = plan(tracker, claims, rated, observed, current, current_ratings, held.ids)
    out.held_statements = {row["source_key"]: row for row in current}
    out.held_ratings = dict(current_ratings)
    out.stalled = stalls  # named by the grid write: the claims not read are not withdrawn this run
    out.skipped_dne = dne
    built = {
        "observed": len(observed),
        "statements_built": out.written,
        "statements_withdrawn": out.withdrawn,
        "ratings_built": out.ratings_current,
        "ratings_withdrawn": out.ratings_withdrawn,
        "skipped_dne": dne,
        "skipped_no_vulnerability": out.skipped_no_vulnerability,
        "skipped_unwritable": out.skipped_unwritable,
    }
    for label, value in built.items():
        progress.set(f"{tracker}_plan.{label}", value)
    if dne:
        progress.info(_SITE_PLAN_DNE, "DISTRO_TRACKER_DNE_SKIPPED", f"{tracker}: {dne} row(s) skipped: the package does not exist in that release (DNE)", {"tracker": tracker, "dne": dne})
    progress.info(
        _SITE_PLAN_BUILT, "DISTRO_TRACKER_PLAN_BUILT",
        f"{tracker} plan: {out.written} statement(s) and {out.ratings_current} rating(s) current; "
        f"{out.withdrawn} statement(s) and {out.ratings_withdrawn} rating(s) withdrawn",
        {"tracker": tracker, **built},
    )
    return out


def _ubuntu_from_store(home: Any, settings: Any, cves: list[str]) -> tuple[list[Claim], list[Rated], list[str], int]:
    from tap_plugin.vuln_mosaic.sources.ubuntu_cve_tracker import PUBLISHED, SOURCE
    from tap_plugin.vuln_mosaic.store import RecordStore
    from tap_plugin.vuln_mosaic.tracker_ubuntu import parse_uct

    releases = settings.sources[SOURCE].releases
    claims: list[Claim] = []
    rated: list[Rated] = []
    observed: list[str] = []
    dne = 0
    reader = RecordStore.open_reader(home, SOURCE)
    if reader is None:
        return claims, rated, observed, dne
    try:
        for cve_id in cves:
            stored = reader.get(cve_id)
            if stored is None:
                continue
            observed.append(cve_id)
            if stored.state != PUBLISHED:
                continue
            record = parse_uct(stored.raw, cve_id)
            mine, skipped = ubuntu_claims(record, releases)
            dne += skipped
            claims.extend(mine)
            rated.extend(ratings_for(UBUNTU, cve_id, mine, record.priority))
    finally:
        reader.close()
    return claims, rated, observed, dne


def _debian_from_store(home: Any, settings: Any, cves: list[str]) -> tuple[list[Claim], list[Rated], list[str]]:
    from tap_plugin.vuln_mosaic import files
    from tap_plugin.vuln_mosaic.sources.debian_security_tracker import ARTIFACT, SOURCE
    from tap_plugin.vuln_mosaic.tracker_debian import read_tracker

    if files.current_build(home, SOURCE) is None:
        return [], [], []
    with files.open_current(home, SOURCE, ARTIFACT) as stream:
        # Read as a stream: only these CVEs' rows on the listed releases are held (vuln-mosaic-tap#113).
        by_cve = read_tracker(stream, cves, settings.sources[SOURCE].releases).rows
    claims: list[Claim] = []
    rated: list[Rated] = []
    for cve_id in cves:
        mine = debian_claims(by_cve.get(cve_id, []))
        claims.extend(mine)
        rated.extend(ratings_for(DEBIAN, cve_id, mine))
    return claims, rated, list(cves)  # the whole file was read: every held CVE is observed, present or not


__all__ = [
    "DEBIAN",
    "UBUNTU",
    "Claim",
    "debian_claims",
    "owner_of_rating",
    "owner_of_statement",
    "plan",
    "plan_from_store",
    "ratings_for",
    "statement_fields",
    "ubuntu_claims",
]
