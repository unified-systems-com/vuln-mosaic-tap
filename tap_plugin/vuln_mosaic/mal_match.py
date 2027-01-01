"""Installed packages that a malicious-package record names (req-vuln-mosaic-mal-match).

OSV's ``MAL-`` records (OpenSSF malicious-packages) name a package, and the versions of it, as malicious. They sit
in the per-ecosystem zips this plugin already holds (``req-vuln-mosaic-osv-mal``). This stage, part of the opt-in
package matching, compares them with the ``computing_core__package`` nodes on the grid and writes each match in
compliance_core's own shapes: one scanner, one scan run per refresh, and one finding per matching package, carried
by the package and concerning the ``MAL-`` vulnerability. A finding that no longer matches is withdrawn
(``not_returned``), as ``req-compliance-core-finding-status`` words it; one that matches again is open again.

It writes nothing on a guess:

- only the ecosystems in ``ECOSYSTEMS`` are compared, each with its own name rule;
- a version matches when the record lists it exactly, or when the record's only range is "every version"
  (``introduced: 0`` and nothing else). A record that gives some other range and no list is not evaluated: it is
  counted and named, never matched;
- a withdrawn record matches nothing;
- a finding is withdrawn only in a run that read its ecosystem's whole copy. A copy that is not held closes
  nothing and is warned of, with the number of packages not compared; a held copy that could not be read in full
  closes nothing and leaves the run partial.

Matching is pure (``Record``, ``matches``); the zip read and the grid reads are apart, so each is tested alone.
"""

from __future__ import annotations

import json
import re
import uuid
import zipfile
from datetime import datetime
from collections.abc import Collection, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic import files, vex, vex_delta
from tap_plugin.vuln_mosaic.ids import MAL_ID_RE

Execute = Callable[..., dict[str, Any]]

SOURCE = vex.PRODUCER
SCANNER_KEY = "openssf-malicious-packages"
SCANNER_NAME = "OpenSSF malicious packages (via vuln-mosaic)"
SCANNER_TYPE = "compliance_core__compliance_scanner"
RUN_TYPE = "compliance_core__compliance_scan_run"
FINDING_TYPE = "compliance_core__compliance_finding"
PACKAGE_TYPE = "computing_core__package"
PERFORMS = "PERFORMS_COMPLIANCE_SCAN_RUN__compliance_core"
REPORTS = "REPORTS_COMPLIANCE_FINDING__compliance_core"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
DIMENSIONS = {
    SCANNER_TYPE: {"compliance": "scanner"},
    RUN_TYPE: {"compliance": "scan-run"},
    FINDING_TYPE: {"compliance": "finding"},
    vex.VULNERABILITY_TYPE: {"compliance": "vulnerability"},
}

LABEL = "malicious_packages"
KIND = "scan_run"
OPEN, WITHDRAWN = "open", "withdrawn"
NOT_RETURNED = "not_returned"
NO_DISTRO = "none"  # computing_core's distro for a language ecosystem
MAX_KEY = 512  # compliance_core's bound on a finding's source_key: a longer key is refused, never cut
MAX_MEMBER_BYTES = 8 * 1024 * 1024  # one record, the bound ``lookup.get_osv`` reads a member with
PAGE = 500  # rows per grid read, the page this plugin's other grid reads use
FIRST_ID = "00000000-0000-0000-0000-000000000000"


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


#: An OSV ecosystem directory to the ``ecosystem`` computing_core gives its packages (the purl type), and the rule
#: that makes the two spellings of one name equal. Open: a row is added with both spellings as its evidence. An
#: ecosystem not listed is not compared.
ECOSYSTEMS: dict[str, tuple[str, Callable[[str], str]]] = {
    "npm": ("npm", str.lower),
    "PyPI": ("pypi", _pep503),
    "crates.io": ("cargo", str),
    "RubyGems": ("gem", str),
    "NuGet": ("nuget", str.lower),
    "Go": ("golang", str),
    "Maven": ("maven", lambda name: name.replace(":", "/")),  # OSV writes group:artifact, a purl group/artifact
}


@dataclass(frozen=True)
class Record:
    """One malicious-package record's word on one package."""

    mal_id: str
    ecosystem: str  # computing_core's
    name: str  # normalised
    versions: frozenset[str]
    every_version: bool
    evaluable: bool  # whether it can match at all: it is "every version" or lists versions
    #: True when it does not say for certain which versions it names: it gives a range other than "every version",
    #: which this stage does not read, or it gives no version and no range at all. Such a record opens a finding
    #: for a version it lists and closes none while the package is on the grid.
    uncertain: bool = False
    summary: str | None = None
    details: str | None = None
    published: str | None = None

    def matches(self, version: str) -> bool:
        return self.every_version or version in self.versions


def _every_version(ranges: object) -> bool:
    if not isinstance(ranges, list) or len(ranges) != 1 or not isinstance(ranges[0], dict):
        return False
    return ranges[0].get("events") == [{"introduced": "0"}]


def readable(document: object) -> bool:
    """Whether a ``MAL-`` member has the shape this stage reads: an object with a ``MAL-`` id whose ``affected`` is a
    list of objects that each name a package (an ecosystem and a name, both text), whose ``versions``, when given,
    is a list of text and whose ``ranges``, when given, is a list of objects. ``withdrawn``, when given, is text,
    and only a withdrawn record may name no package. Anything else is a record that could not be read, so its
    ecosystem's findings are not closed on the strength of it."""
    if not isinstance(document, dict) or not isinstance(document.get("id"), str) or not MAL_ID_RE.fullmatch(document["id"]):
        return False
    if document.get("withdrawn") is not None and not isinstance(document["withdrawn"], str):
        return False  # a withdrawn record matches nothing, so what says it is withdrawn has to be the time OSV gives
    affected = document.get("affected")
    if affected is not None and not isinstance(affected, list):
        return False
    if not affected:
        # A withdrawn record need name nothing. One that is not withdrawn and names no package says nothing this
        # stage can use, and a member cut short looks exactly like it: it is not read as "no match".
        return bool(document.get("withdrawn"))
    for entry in affected:
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict) or not isinstance(package.get("ecosystem"), str) or not isinstance(package.get("name"), str):
            return False
        versions = entry.get("versions")
        if versions is not None and not (isinstance(versions, list) and all(isinstance(v, str) for v in versions)):
            return False
        ranges = entry.get("ranges")
        if ranges is not None and not (isinstance(ranges, list) and all(isinstance(r, dict) for r in ranges)):
            return False  # a range container of another shape is not "no range"
    return True


def records_of(document: object, osv_ecosystem: str) -> list[Record]:
    """The records a ``MAL-`` document gives for ``osv_ecosystem``'s packages; none for a withdrawn document or
    one of another shape."""
    if not isinstance(document, dict) or document.get("withdrawn") or osv_ecosystem not in ECOSYSTEMS:
        return []
    mal_id = document.get("id")
    if not isinstance(mal_id, str) or not MAL_ID_RE.fullmatch(mal_id):
        return []
    ecosystem, normal = ECOSYSTEMS[osv_ecosystem]
    found: list[Record] = []
    for affected in document.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or not isinstance(package.get("ecosystem"), str) or not isinstance(package.get("name"), str):
            continue
        if package["ecosystem"].split(":", 1)[0] != osv_ecosystem:  # OSV allows a qualifier after a colon
            continue
        listed = affected.get("versions")
        versions = frozenset(v for v in listed if isinstance(v, str)) if isinstance(listed, list) else frozenset()
        ranges = affected.get("ranges")
        every = _every_version(ranges)
        found.append(
            Record(
                mal_id, ecosystem, normal(package["name"]), versions, every, evaluable=every or bool(versions),
                uncertain=not every and (bool(ranges) or not versions),
                summary=document.get("summary") if isinstance(document.get("summary"), str) else None,
                details=document.get("details") if isinstance(document.get("details"), str) else None,
                published=document.get("published") if isinstance(document.get("published"), str) else None,
            )
        )  # fmt: skip
    return found


@dataclass
class Held:
    """What the held copies say about the wanted names."""

    records: list[Record] = field(default_factory=list)
    read: set[str] = field(default_factory=set)  # computing_core ecosystems whose whole copy was read
    unread: dict[str, str] = field(default_factory=dict)  # ecosystem -> why its held copy was not read in full
    not_held: set[str] = field(default_factory=set)  # ecosystems with packages on the grid and no copy to read
    empty: set[str] = field(default_factory=set)  # ecosystems whose held copy has no MAL- member at all
    scanned: int = 0  # MAL members read
    versions: dict[str, str] = field(default_factory=dict)  # ecosystem -> its copy's source version


def read_held(home: Path, wanted: Mapping[str, set[str]], listed: Collection[str]) -> Held:
    """The ``MAL-`` records of the held OSV copies that name a wanted package: ``wanted`` maps a computing_core
    ecosystem to the normalised names on the grid. Every ``MAL-`` member of a listed ecosystem's zip is read and only
    the ones naming a wanted package are kept, so memory holds the matches. An ecosystem with packages on the grid
    and no held copy is ``not_held``, and so is one the run's osv source is not on for (``listed`` names the OSV
    ecosystems it is on for): a copy left on disk by an earlier configuration is not refreshed, so it is not read; a held copy that cannot be opened, or with a member that cannot be read, is
    ``unread``."""
    out = Held()
    for osv_ecosystem, (ecosystem, _normal) in sorted(ECOSYSTEMS.items()):
        names = wanted.get(ecosystem)
        if not names:
            out.read.add(ecosystem)  # no such package is on the grid: nothing of this ecosystem can match, and its findings' packages are gone
            continue
        if osv_ecosystem not in listed:
            out.not_held.add(ecosystem)  # the osv source is off, or does not list it: a stale copy is never matched
            continue
        try:
            if files.current_build(home, f"osv/{osv_ecosystem}") is None:
                out.not_held.add(ecosystem)  # the operator holds no copy of it: not a failure, and said
                continue
            handle = files.open_current(home, f"osv/{osv_ecosystem}", "all.zip")
        except (ValueError, OSError) as exc:  # a copy is held and cannot be opened: a failure, never "not held"
            out.unread[ecosystem] = f"the copy could not be opened: {type(exc).__name__}"
            continue
        broken = 0
        before = out.scanned
        with handle:
            try:
                with zipfile.ZipFile(handle) as archive:
                    for info in archive.infolist():
                        # By the member's own name, wherever in the zip it sits: a copy laid out in folders is
                        # still read, never taken for a copy with no such record.
                        if not info.filename.rpartition("/")[2].startswith("MAL-") or not info.filename.endswith(".json"):
                            continue
                        out.scanned += 1
                        try:
                            with archive.open(info) as member:
                                document = json.loads(member.read(MAX_MEMBER_BYTES + 1))
                        except (zipfile.BadZipFile, ValueError, OSError):
                            broken += 1
                            continue
                        if not readable(document):  # valid JSON of another shape is unread too, never "no match"
                            broken += 1
                            continue
                        out.records.extend(r for r in records_of(document, osv_ecosystem) if r.name in names)
            except (zipfile.BadZipFile, OSError) as exc:
                out.unread[ecosystem] = f"the copy could not be read: {type(exc).__name__}"
                continue
        if broken:
            out.unread[ecosystem] = f"{broken} record(s) in the copy could not be read"
        elif out.scanned == before:
            out.empty.add(ecosystem)  # "I see nothing" never proves "it is gone": an empty copy closes nothing
        else:
            out.read.add(ecosystem)
            version = files.read_facts(home, f"osv/{osv_ecosystem}").source_version
            if version:
                out.versions[ecosystem] = str(version)
    return out


# -- the grid reads ----------------------------------------------------------------------------------------------


def _rows(execute: Execute, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    return [row for row in execute(query, params).get("rows") or [] if isinstance(row, dict)]


def _paged(execute: Execute, query: str, params: dict[str, Any], column: str, first: str, page: int) -> Iterator[dict[str, Any]]:
    after = first
    while True:
        rows = _rows(execute, query, {**params, "after": after})
        yield from rows
        if len(rows) < page:
            return
        last = rows[-1].get(column)
        if not isinstance(last, str) or last <= after:
            raise RuntimeError(f"a grid read stopped advancing after {after}")
        after = last


def read_packages(execute: Execute, page: int = PAGE) -> list[dict[str, Any]]:
    """The grid's packages of the compared ecosystems: ``ecosystem``, ``name``, ``version``, ``distro``."""
    query = (
        f"MATCH (p:{PACKAGE_TYPE}) WHERE p.data.ecosystem = $ecosystem AND p.entity_id > $after "
        "RETURN p.entity_id AS eid, p.data.ecosystem AS ecosystem, p.data.distro AS distro, p.data.name AS name, "
        f"p.data.version AS version ORDER BY eid ASC LIMIT {page}"
    )
    found: list[dict[str, Any]] = []
    for ecosystem in sorted({eco for eco, _ in ECOSYSTEMS.values()}):
        found.extend(
            row for row in _paged(execute, query, {"ecosystem": ecosystem}, "eid", FIRST_ID, page)
            if isinstance(row.get("name"), str) and isinstance(row.get("version"), str)
        )  # fmt: skip
    return found


FINDING_FIELDS = ("source_key", "name", "summary", "description", "status", "first_detected_at", "withdrawal_reason", "withdrawn_at")


def read_findings(execute: Execute, page: int = PAGE) -> dict[str, dict[str, Any]]:
    """This scanner's findings on the grid, open and withdrawn, by source_key."""
    columns = ", ".join(f"f.data.{name} AS {name}" for name in FINDING_FIELDS)
    query = (
        f"MATCH (f:{FINDING_TYPE}) WHERE f.data.source = $source AND f.data.source_key > $after "
        f"RETURN {columns} ORDER BY source_key ASC LIMIT {page}"
    )
    rows = _paged(execute, query, {"source": SOURCE}, "source_key", "", page)
    # The grid hands a time back as the instant it holds; a row is sent again as text (VM-26).
    return {
        row["source_key"]: {k: v.isoformat() if isinstance(v, datetime) else v for k, v in row.items()}
        for row in rows
        if key_parts(row.get("source_key")) is not None
    }


def read_vulnerabilities(execute: Execute, page: int = PAGE) -> set[str]:
    """The ``MAL-`` ids that already have a vulnerability node."""
    query = (
        f"MATCH (v:{vex.VULNERABILITY_TYPE}) WHERE v.data.vuln_id > $after AND v.data.vuln_id < $end "
        f"RETURN v.data.vuln_id AS vuln_id ORDER BY vuln_id ASC LIMIT {page}"
    )
    return {row["vuln_id"] for row in _paged(execute, query, {"end": "MAL."}, "vuln_id", "MAL-", page)}


# -- the plan ----------------------------------------------------------------------------------------------------


def finding_key(mal_id: str, package: Mapping[str, Any]) -> str:
    return json.dumps([mal_id, PACKAGE_TYPE, package["ecosystem"], package["distro"], package["name"], package["version"]])


def key_parts(source_key: object) -> list[str] | None:
    """The six parts of one of this scanner's finding keys, or None for any other key."""
    if not isinstance(source_key, str) or not source_key.startswith('["MAL-'):
        return None
    try:
        parts = json.loads(source_key)
    except ValueError:
        return None
    if not isinstance(parts, list) or len(parts) != 6 or not all(isinstance(p, str) for p in parts):
        return None
    return parts if MAL_ID_RE.fullmatch(parts[0]) and parts[1] == PACKAGE_TYPE else None  # this scanner's keys only


@dataclass
class Plan:
    claims: list[vex_delta.Claim] = field(default_factory=list)
    run_key: str = ""
    outcome: str = "ok"
    packages: int = 0  # packages compared
    matched: int = 0  # findings this run reports
    opened: int = 0  # new, or open again
    unchanged: int = 0  # already open
    withdrawn: int = 0
    vulnerabilities_created: int = 0
    not_closed: int = 0  # held open findings left alone: their ecosystem's copy was not read in full
    key_too_long: int = 0
    not_evaluated: list[str] = field(default_factory=list)  # "<MAL id> <name>": a range this stage does not read
    unread: dict[str, str] = field(default_factory=dict)
    not_held: dict[str, int] = field(default_factory=dict)  # ecosystem with no held copy -> its packages not compared
    empty: dict[str, int] = field(default_factory=dict)  # ecosystem whose held copy has no MAL- member -> open findings left


def _edge(ref: str, edge_type: str, ends: dict[str, Any]) -> dict[str, Any]:
    return {"entity": {"ref": ref, "entity_type": "edge", "name": edge_type, "dimensions": {}}, "edge": {**ends, "edge_type": edge_type, "properties": {}}}


def _finding_node(ref: str, fields: dict[str, Any]) -> dict[str, Any]:
    return vex._node(ref, FINDING_TYPE, str(fields["name"]), fields, DIMENSIONS[FINDING_TYPE])


def plan(
    packages: Iterable[Mapping[str, Any]],
    held: Held,
    findings: Mapping[str, Mapping[str, Any]],
    vulnerabilities: set[str],
    *,
    now: str,
    run_key: str,
    data_version: str | None = None,
) -> Plan:
    """One scan run's document: the scanner, the run, each finding that is new, open again or withdrawn, a
    vulnerability node for a matched id that has none, and the edges. ``now`` is the run's time as text."""
    out = Plan(run_key=run_key, unread=dict(held.unread))
    by_name: dict[tuple[str, str], list[Record]] = {}
    for record in held.records:
        by_name.setdefault((record.ecosystem, record.name), []).append(record)
    normal = {ecosystem: rule for ecosystem, rule in ECOSYSTEMS.values()}
    nodes: list[dict[str, Any]] = [
        vex._node("mal-scanner", SCANNER_TYPE, SCANNER_NAME, {"source": SOURCE, "scanner_key": SCANNER_KEY, "name": SCANNER_NAME}, DIMENSIONS[SCANNER_TYPE])
    ]
    edges: list[dict[str, Any]] = [_edge("mal-performs", PERFORMS, {"from_ref": "mal-scanner", "to_ref": "mal-run"})]
    packages = list(packages)
    seen: set[str] = set()
    created: set[str] = set()
    skipped: set[str] = set()
    for package in sorted(packages, key=lambda p: (str(p["ecosystem"]), str(p["name"]), str(p["version"]))):
        if package.get("distro") != NO_DISTRO or package["ecosystem"] not in normal:
            continue
        if package["ecosystem"] in held.not_held:
            out.not_held[package["ecosystem"]] = out.not_held.get(package["ecosystem"], 0) + 1
            continue
        out.packages += 1
        for record in by_name.get((package["ecosystem"], normal[package["ecosystem"]](package["name"])), []):
            if not record.matches(package["version"]):
                if record.uncertain:  # not a match by its list, and not known to be none: counted and named
                    skipped.add(f"{record.mal_id} {package['name']}")
                continue
            key = finding_key(record.mal_id, package)
            if len(key) > MAX_KEY:
                out.key_too_long += 1
                continue
            if key in seen:
                continue
            seen.add(key)
            n = len(seen)
            finding_end: dict[str, Any] = {"to_key": {"entity_type": FINDING_TYPE, "key": {"source": SOURCE, "source_key": key}}}
            before = findings.get(key)
            if before is not None and before.get("status") == OPEN:
                out.unchanged += 1
            else:
                name = f"{record.mal_id}: malicious package {package['name']} {package['version']}"[:255]
                fields = {
                    "source": SOURCE, "source_key": key, "name": name, "summary": (record.summary or name)[:500],
                    "description": record.details, "status": OPEN,
                    "first_detected_at": (before or {}).get("first_detected_at") or now,
                    "withdrawal_reason": None, "withdrawn_at": None,
                }  # fmt: skip
                nodes.append(_finding_node(f"mal-finding-{n}", fields))
                finding_end = {"to_ref": f"mal-finding-{n}"}
                out.opened += 1
                if before is None:
                    package_key = {name_: package[name_] for name_ in ("ecosystem", "distro", "name", "version")}
                    edges.append(_edge(f"mal-carries-{n}", CARRIES, {"from_key": {"entity_type": PACKAGE_TYPE, "key": package_key}, **finding_end}))
                    edges.append(
                        _edge(
                            f"mal-concerns-{n}", CONCERNS,
                            {"from_ref": f"mal-finding-{n}", "to_key": {"entity_type": vex.VULNERABILITY_TYPE, "key": {"vuln_id": record.mal_id}}},
                        )
                    )
                    if record.mal_id not in vulnerabilities and record.mal_id not in created:
                        created.add(record.mal_id)
                        vuln = {"vuln_id": record.mal_id, "title": (record.summary or f"Malicious package {record.name}")[:255], "description": record.details}
                        nodes.append(vex._node(f"mal-vuln-{n}", vex.VULNERABILITY_TYPE, record.mal_id, {k: v for k, v in vuln.items() if v is not None}, DIMENSIONS[vex.VULNERABILITY_TYPE]))
            edges.append(_edge(f"mal-reports-{n}", REPORTS, {"from_ref": "mal-run", **finding_end}))
    # A record with a range this stage does not read says nothing certain about a version it does not list, so it
    # closes no finding whose package is still on the grid. A package that is gone is known: its finding closes.
    out.empty = {ecosystem: 0 for ecosystem in sorted(held.empty)}
    unevaluated = {(r.mal_id, r.ecosystem, r.name) for r in held.records if r.uncertain}
    present = {(p["ecosystem"], p.get("distro"), p["name"], p["version"]) for p in packages}
    for key, before in sorted(findings.items()):
        if key in seen or before.get("status") != OPEN:
            continue
        parts = key_parts(key)
        if parts is None:
            out.not_closed += 1
            continue
        # A package gone from the grid is a fact about the grid, which was read in full or nothing is written: its
        # finding closes whatever the copy or the osv setting says. One still there closes only on a whole copy
        # read this run, and never on a record that does not say for certain which versions it names.
        if tuple(parts[2:]) in present:
            if parts[2] not in held.read:
                out.not_closed += 1
                if parts[2] in out.empty:
                    out.empty[parts[2]] += 1
                continue
            if (parts[0], parts[2], normal[parts[2]](parts[4])) in unevaluated:
                out.not_closed += 1
                continue
        fields = {name: before.get(name) for name in FINDING_FIELDS}
        fields.update(source=SOURCE, status=WITHDRAWN, withdrawal_reason=NOT_RETURNED, withdrawn_at=now)
        nodes.append(_finding_node(f"mal-withdrawn-{out.withdrawn}", fields))
        out.withdrawn += 1
    out.matched, out.vulnerabilities_created, out.not_evaluated = len(seen), len(created), sorted(skipped)
    out.outcome = "partial" if held.unread or any(out.empty.values()) else "ok"
    run = {"source": SOURCE, "run_key": run_key, "observed_at": now, "outcome": out.outcome, "results_count": out.matched, "data_version": data_version}
    run_node = vex._node("mal-run", RUN_TYPE, f"{SCANNER_NAME} run {run_key}", {k: v for k, v in run.items() if v is not None}, DIMENSIONS[RUN_TYPE])
    out.claims = [vex_delta.Claim(KIND, f"mal-run:{run_key}", run_node, edges, nodes)]
    return out


def plan_from_grid(execute: Execute | None, home: Path, *, now: str, listed: Collection[str], run_key: str | None = None) -> Plan:
    """The whole plan from the grid and the held copies of the OSV ecosystems the run's osv source is on for
    (``listed``). Raises when the grid cannot be read; the caller then writes nothing."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # late: the refresh core stays Django-free
    packages = [p for p in read_packages(execute) if p.get("distro") == NO_DISTRO]
    normal = {ecosystem: rule for ecosystem, rule in ECOSYSTEMS.values()}
    wanted: dict[str, set[str]] = {}
    for package in packages:
        wanted.setdefault(package["ecosystem"], set()).add(normal[package["ecosystem"]](package["name"]))
    held = read_held(home, wanted, listed)
    stated = ", ".join(f"{ecosystem}={version}" for ecosystem, version in sorted(held.versions.items()))
    return plan(
        packages, held, read_findings(execute), read_vulnerabilities(execute), now=now, run_key=run_key or str(uuid.uuid4()),
        data_version=stated if 0 < len(stated) <= 128 else None,  # the type holds 128: a longer one is left out, never cut
    )  # fmt: skip


__all__ = ["ECOSYSTEMS", "Held", "LABEL", "Plan", "Record", "finding_key", "plan", "plan_from_grid", "read_held", "records_of"]
