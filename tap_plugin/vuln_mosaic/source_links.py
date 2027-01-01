"""Which source package an installed binary package was built from (req-vuln-mosaic-source-links).

A vendor's fixed statement is about a source package on one release and repository, and names the binary packages
built from it (``binary_packages``, req-vuln-mosaic-csaf-vex-11). A scanner reports the binary. This stage joins the
two on the grid: for an installed ``computing_core__package`` that a current fixed statement names, it writes the
``computing_core__source_package`` node and the ``DERIVES_FROM_SOURCE_PACKAGE__computing_core`` edge from the package
to it, the shapes computing_core's own SBOM reader writes. A reader that groups findings by source package then
needs no statement to do it.

The stage is opt-in (``grid.package_matching.enabled``) and fails closed. A link is written only when:

- a host that installs the package runs an operating system whose release is in ``RELEASE_TOKENS``, and a current
  fixed statement on that release, on the package's repository, names the package;
- every such statement, over every such host, names the same source package. Two names write nothing;
- the package has no ``DERIVES_FROM_SOURCE_PACKAGE`` edge yet, whoever wrote it.

The source node's version is the binary's own, as computing_core's SBOM reader writes it; its distro is the
package's. A link is not taken back when a publisher later stops naming the binary: it stays until removed by hand.

Pure planning (``named_sources``, ``plan``) is apart from the grid reads, so each is tested on its own.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

from tap_plugin.vuln_mosaic import vex, vex_csaf, vex_delta
from tap_plugin.vuln_mosaic.csaf import ECOSYSTEM

Execute = Callable[..., dict[str, Any]]

PACKAGE_TYPE = "computing_core__package"
SOURCE_TYPE = "computing_core__source_package"
HOST_TYPE = "computing_core__host"
OS_TYPE = "computing_core__operating_system"
DERIVES = "DERIVES_FROM_SOURCE_PACKAGE__computing_core"
INSTALLS = "INSTALLS_PACKAGE__computing_core"
RUNS_OS = "RUNS_OPERATING_SYSTEM__computing_core"
SOURCE_DIMENSIONS = {"tap.computing": "runtime"}

#: The label of the stage's document, and the kind of its claims.
LABEL = "source_links"
KIND = "source_link"

#: The repository a package is taken to come from when its purl names none. The readers of these links use the
#: same rule, so a link and its reader agree on the stream.
DEFAULT_REPOSITORY = "core"

#: An operating system's ``(os_id, version_id)`` to the release a statement's stream names it by. Open: a row is
#: added with the statement writer's own spelling as its evidence. An operating system not listed maps to nothing.
RELEASE_TOKENS: dict[tuple[str, str], str] = {
    ("amzn", "2018.03"): "amzn1",
    ("amzn", "2"): "amzn2",
    ("amzn", "2023"): "amzn2023",
}

#: Ids per traversal read, and rows per page of the package read: the page the other reads use.
WINDOW = 500
#: The id the package read starts after: entity ids are UUIDs, and the read is paged by them.
FIRST_ID = "00000000-0000-0000-0000-000000000000"

StreamBinary = tuple[str, str, str, str]  # (ecosystem, release, repository, binary package name)

#: Why a package's hosts gave it no release, most telling first: a host runs an operating system that is not in
#: ``RELEASE_TOKENS``; a host runs two listed releases; a host has no operating system on the grid; no host
#: installs it. A package is counted under the first that holds for any of its hosts.
UNLISTED, TWO_RELEASES, NO_OPERATING_SYSTEM, NO_HOST = "unlisted", "two_releases", "no_operating_system", "no_host"
CAUSES = (UNLISTED, TWO_RELEASES, NO_OPERATING_SYSTEM, NO_HOST)
#: A package's cause, and the unlisted ``(os_id, version_id)`` pairs its hosts run.
Cause = tuple[str, frozenset[tuple[str, str]]]


def repository_of(purl: object) -> str:
    """The purl's ``repository_id`` qualifier, else ``DEFAULT_REPOSITORY``."""
    if isinstance(purl, str) and "?" in purl:
        found = parse_qs(purl.split("?", 1)[1].split("#", 1)[0]).get("repository_id")
        if found and found[0]:
            return found[0]
    return DEFAULT_REPOSITORY


def _binaries(value: object) -> list[str]:
    """A statement's ``binary_packages`` as names: a list, or the JSON text of one as a grid read returns it."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return []
    return [name for name in value if isinstance(name, str) and name] if isinstance(value, list) else []


def named_sources(statements: Iterable[Mapping[str, Any]]) -> dict[StreamBinary, set[str]]:
    """For each binary package a current fixed statement names, on the statement's stream: the source package
    names that claim it. ``statements`` are statement fields (``source_key``, ``state``, ``status``,
    ``binary_packages``); a statement's stream is read from its key, which names it."""
    named: dict[StreamBinary, set[str]] = defaultdict(set)
    for row in statements:
        if row.get("status") != "fixed" or row.get("state", vex.CURRENT) != vex.CURRENT:
            continue
        key = row.get("source_key")
        if vex_csaf.owner_of_statement(key) is None:
            continue
        _, _, _, release, repository, source, _ = json.loads(str(key))
        for binary in _binaries(row.get("binary_packages")):
            named[(ECOSYSTEM, release, repository, binary)].add(source)
    return dict(named)


@dataclass
class Plan:
    """What the stage would write, and why it wrote nothing for the rest."""

    claims: list[vex_delta.Claim] = field(default_factory=list)
    links: int = 0  # edges built
    sources: int = 0  # source package nodes built
    candidates: int = 0  # installed packages a statement names, on any stream
    already_linked: int = 0  # they have a DERIVES_FROM_SOURCE_PACKAGE edge already
    no_release: int = 0  # no host that installs them runs a release in RELEASE_TOKENS
    no_release_causes: dict[str, int] = field(default_factory=dict)  # the same packages by cause (``CAUSES``)
    #: "<os_id> <version_id>" not in RELEASE_TOKENS -> how many packages with no release a host on it installs.
    unlisted_systems: dict[str, int] = field(default_factory=dict)
    not_named_on_release: int = 0  # named on some stream, but on none their hosts run
    ambiguous: list[str] = field(default_factory=list)  # statements name two sources: "<name> <version>: a, b"


def _source_ref(index: int) -> str:
    return f"source-link-{index}"


def plan(
    packages: Iterable[Mapping[str, Any]],
    releases: Mapping[str, Iterable[str]],
    linked: Iterable[str],
    named: Mapping[StreamBinary, set[str]],
    causes: Mapping[str, Cause] | None = None,
) -> Plan:
    """The links to write. ``packages``: installed package rows (``eid``, ``ecosystem``, ``distro``, ``name``,
    ``version``, ``purl``). ``releases``: each package id's release tokens, over the hosts that install it.
    ``linked``: the ids of packages that already have a source edge. ``causes``: why a package with no token
    has none, as ``read_release_causes`` gives it; the count of packages with no release is then also given by
    cause, and counted by unlisted operating system. It changes what is reported, never what is linked."""
    out = Plan()
    has_edge = set(linked)
    names = {(ecosystem, binary) for ecosystem, _, _, binary in named}
    by_source: dict[tuple[str, str, str, str], vex_delta.Claim] = {}
    for package in sorted(packages, key=lambda p: (str(p.get("name")), str(p.get("version")), str(p.get("eid")))):
        ecosystem, name = str(package.get("ecosystem")), str(package.get("name"))
        if (ecosystem, name) not in names:
            continue
        out.candidates += 1
        if package.get("eid") in has_edge:
            out.already_linked += 1
            continue
        tokens = set(releases.get(str(package.get("eid")), ()))
        if not tokens:
            out.no_release += 1
            if causes is not None:
                cause, systems = causes.get(str(package.get("eid")), (NO_HOST, frozenset()))
                out.no_release_causes[cause] = out.no_release_causes.get(cause, 0) + 1
                for os_id, version_id in systems:
                    label = f"{os_id} {version_id}"
                    out.unlisted_systems[label] = out.unlisted_systems.get(label, 0) + 1
            continue
        repository = repository_of(package.get("purl"))
        sources: set[str] = set()
        for token in tokens:
            sources |= named.get((ecosystem, token, repository, name), set())
        if not sources:
            out.not_named_on_release += 1
            continue
        if len(sources) > 1:
            out.ambiguous.append(f"{name} {package.get('version')}: {', '.join(sorted(sources))}")
            continue
        (source,) = sources
        distro, version = str(package.get("distro")), str(package.get("version"))
        source_key = (ecosystem, distro, source, version)
        claim = by_source.get(source_key)
        if claim is None:
            ref = _source_ref(len(by_source))
            fields = {"ecosystem": ecosystem, "distro": distro, "name": source, "version": version}
            claim = vex_delta.Claim(
                KIND, json.dumps(["source-link", *source_key]), vex._node(ref, SOURCE_TYPE, source, fields, SOURCE_DIMENSIONS)
            )
            by_source[source_key] = claim
            out.claims.append(claim)
            out.sources += 1
        package_key = {"ecosystem": ecosystem, "distro": distro, "name": name, "version": version}
        claim.edges.append(
            {
                "entity": {"ref": f"{claim.node['entity']['ref']}-from-{len(claim.edges)}", "entity_type": "edge", "name": DERIVES, "dimensions": {}},
                "edge": {
                    "from_key": {"entity_type": PACKAGE_TYPE, "key": package_key},
                    "to_ref": claim.node["entity"]["ref"],
                    "edge_type": DERIVES,
                    "properties": {},
                },
            }
        )
        out.links += 1
    return out


# -- the grid reads ----------------------------------------------------------------------------------------------


def _rows(execute: Execute, query: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    return [row for row in execute(query, params).get("rows") or [] if isinstance(row, dict)]


def read_packages(execute: Execute, wanted: set[tuple[str, str]], page: int = WINDOW) -> list[dict[str, Any]]:
    """The grid's packages whose ``(ecosystem, name)`` is in ``wanted``, paged by entity id, an ecosystem at a
    time. Every package of the ecosystem is read and only the wanted ones are kept, so memory holds a page and
    the matches. Raises when the grid cannot be read, or when a full page does not advance."""
    query = (
        f"MATCH (p:{PACKAGE_TYPE}) WHERE p.data.ecosystem = $ecosystem AND p.entity_id > $after "
        "RETURN p.entity_id AS eid, p.data.ecosystem AS ecosystem, p.data.distro AS distro, p.data.name AS name, "
        f"p.data.version AS version, p.data.purl AS purl ORDER BY eid ASC LIMIT {page}"
    )
    kept: list[dict[str, Any]] = []
    for ecosystem in sorted({eco for eco, _ in wanted}):
        after = FIRST_ID
        while True:
            rows = _rows(execute, query, {"ecosystem": ecosystem, "after": after})
            kept.extend(row for row in rows if (row.get("ecosystem"), row.get("name")) in wanted and isinstance(row.get("eid"), str))
            if len(rows) < page:
                break
            last = rows[-1].get("eid")
            if not isinstance(last, str) or last <= after:
                raise RuntimeError(f"the read of the {ecosystem} packages stopped advancing after {after}")
            after = last
    return kept


def _batches(values: Iterable[str]) -> Iterable[tuple[str, dict[str, str]]]:
    """The ids, ``WINDOW`` at a time, as the list a query names them by and its parameters. A traversal is asked
    for exactly these ids: a range between the first and the last would take in every id between them, and the
    named packages are few among many (review of vuln-mosaic-tap#186)."""
    ordered = sorted(set(values))
    for start in range(0, len(ordered), WINDOW):
        batch = ordered[start : start + WINDOW]
        yield "[" + ", ".join(f"$i{n}" for n in range(len(batch))) + "]", {f"i{n}": value for n, value in enumerate(batch)}


def read_releases(execute: Execute, packages: Iterable[Mapping[str, Any]]) -> dict[str, set[str]]:
    """Each package id's release tokens (``read_release_causes``, without the causes)."""
    return read_release_causes(execute, packages)[0]


def read_release_causes(execute: Execute, packages: Iterable[Mapping[str, Any]]) -> tuple[dict[str, set[str]], dict[str, Cause]]:
    """Each package id's release tokens: for every host that installs it, the token of the host's operating
    system, when the host runs operating systems of exactly one listed release. A host that runs none, an
    unlisted one, or two releases gives no token. Beside them, for each package that got no token, why
    (``CAUSES``) and the unlisted operating systems its hosts run.

    Two reads, each a traversal asked for a batch of ids by name, since a traversal takes no ORDER BY or LIMIT
    (unified-systems-com/tap#298): the hosts of the packages, by package id; their operating systems, by host id."""
    wanted = {str(p["eid"]) for p in packages}
    hosts: dict[str, set[str]] = defaultdict(set)  # package id -> host ids
    for ids, params in _batches(wanted):
        installs = f"MATCH (h:{HOST_TYPE})-[e:{INSTALLS}]->(p:{PACKAGE_TYPE}) WHERE p.entity_id IN {ids} RETURN p.entity_id AS package, h.entity_id AS host"
        for row in _rows(execute, installs, params):
            if row.get("package") in wanted and isinstance(row.get("host"), str):
                hosts[row["package"]].add(row["host"])
    systems: dict[str, set[tuple[str, str]]] = defaultdict(set)  # host id -> its operating systems
    for ids, params in _batches(host for found in hosts.values() for host in found):
        runs = (
            f"MATCH (h:{HOST_TYPE})-[e:{RUNS_OS}]->(o:{OS_TYPE}) WHERE h.entity_id IN {ids} "
            "RETURN h.entity_id AS host, o.data.os_id AS os_id, o.data.version_id AS version_id"
        )
        for row in _rows(execute, runs, params):
            if isinstance(row.get("host"), str):
                systems[row["host"]].add((str(row.get("os_id")), str(row.get("version_id"))))
    token: dict[str, str] = {}
    for host, found in systems.items():
        tokens = {RELEASE_TOKENS[system] for system in found if system in RELEASE_TOKENS}
        if len(tokens) == 1 and all(system in RELEASE_TOKENS for system in found):
            token[host] = next(iter(tokens))
    releases = {package: {token[h] for h in found if h in token} for package, found in hosts.items()}
    causes: dict[str, Cause] = {}
    for package in wanted:
        if releases.get(package):
            continue
        on = [systems.get(host, set()) for host in hosts.get(package, ())]
        unlisted = frozenset(system for found in on for system in found if system not in RELEASE_TOKENS)
        if unlisted:
            causes[package] = (UNLISTED, unlisted)
        elif any(found for found in on):  # every system is listed and the host still gave no token: two releases
            causes[package] = (TWO_RELEASES, unlisted)
        else:
            causes[package] = (NO_OPERATING_SYSTEM if on else NO_HOST, unlisted)
    return releases, causes


def read_linked(execute: Execute, packages: Iterable[Mapping[str, Any]]) -> set[str]:
    """The ids of the packages that already have a source edge, whoever wrote it."""
    wanted = {str(p["eid"]) for p in packages}
    linked: set[str] = set()
    for ids, params in _batches(wanted):
        query = f"MATCH (p:{PACKAGE_TYPE})-[e:{DERIVES}]->(s:{SOURCE_TYPE}) WHERE p.entity_id IN {ids} RETURN p.entity_id AS package"
        linked.update(row["package"] for row in _rows(execute, query, params) if row.get("package") in wanted)
    return linked


def plan_from_grid(execute: Execute | None, statements: Iterable[Mapping[str, Any]]) -> Plan:
    """The whole plan: the named binaries from ``statements``, then the three grid reads for the packages they
    name. Raises when the grid cannot be read; the caller then writes no link."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # late: the refresh core stays Django-free
    named = named_sources(statements)
    if not named:
        return Plan()
    packages = read_packages(execute, {(ecosystem, binary) for ecosystem, _, _, binary in named})
    if not packages:
        return Plan()
    releases, causes = read_release_causes(execute, packages)
    return plan(packages, releases, read_linked(execute, packages), named, causes)


__all__ = [
    "CAUSES", "DEFAULT_REPOSITORY", "KIND", "LABEL", "NO_HOST", "NO_OPERATING_SYSTEM", "RELEASE_TOKENS", "TWO_RELEASES",
    "UNLISTED", "Plan", "named_sources", "plan", "plan_from_grid", "read_linked", "read_packages", "read_release_causes",
    "read_releases", "repository_of",
]
