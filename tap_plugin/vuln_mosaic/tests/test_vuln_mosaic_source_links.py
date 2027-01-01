"""The opt-in package-matching stage (req-vuln-mosaic-source-links): an installed binary a fixed statement names
gets its source package node and the edge to it, and nothing is written on a guess."""

from __future__ import annotations

import json
from typing import Any

import pytest
from tap_plugin.vuln_mosaic import source_links, vex_delta
from tap_plugin.vuln_mosaic.tests.conftest import run_settings

from tap_cares.run_report import RunReport

C = "computing_core__"
VERSION = "8.7p1-8.amzn2023.0.4"


def statement(source: str, binaries: list[str] | None, *, release: str = "amzn2023", repository: str = "core",
              status: str = "fixed", state: str = "current", cve: str = "CVE-2099-0009") -> dict[str, Any]:  # fmt: skip
    key = json.dumps(["csaf", "vendor-a", cve, release, repository, source, "fixed" if status == "fixed" else "affected"])
    return {"source_key": key, "status": status, "state": state, "binary_packages": binaries}


def package(name: str, eid: str, *, version: str = VERSION, purl: str | None = None, distro: str = "amzn") -> dict[str, Any]:
    return {"eid": eid, "ecosystem": "rpm", "distro": distro, "name": name, "version": version, "purl": purl}


OPENSSH = statement("openssh", ["openssh", "openssh-clients", "openssh-server"])


class TestNamedSources:
    @pytest.mark.spec("req-vuln-mosaic-source-links-1")
    def test_a_fixed_current_statement_names_its_binaries_on_its_own_stream(self) -> None:
        named = source_links.named_sources([OPENSSH])
        assert named[("rpm", "amzn2023", "core", "openssh-clients")] == {"openssh"}
        assert set(named) == {("rpm", "amzn2023", "core", n) for n in ("openssh", "openssh-clients", "openssh-server")}

    @pytest.mark.spec("req-vuln-mosaic-source-links-1")
    def test_the_names_read_the_same_as_json_text_as_a_grid_read_returns_them(self) -> None:
        as_text = {**OPENSSH, "binary_packages": json.dumps(OPENSSH["binary_packages"])}
        assert source_links.named_sources([as_text]) == source_links.named_sources([OPENSSH])

    @pytest.mark.spec("req-vuln-mosaic-source-links-1")
    @pytest.mark.parametrize(
        "row",
        [
            statement("openssh", None, status="affected"),  # not fixed
            statement("openssh", ["openssh-clients"], state="withdrawn"),  # taken back
            statement("openssh", []),  # fixed alone
            {"source_key": "ubuntu:CVE-2099-0009:jammy:openssh", "status": "fixed", "binary_packages": ["openssh-clients"]},  # not a CSAF key
        ],
    )
    def test_any_other_statement_names_nothing(self, row: dict[str, Any]) -> None:
        assert source_links.named_sources([row]) == {}


class TestPlan:
    NAMED = source_links.named_sources([OPENSSH])

    @pytest.mark.spec("req-vuln-mosaic-source-links-2")
    def test_a_named_package_on_a_listed_release_gets_its_source_node_and_edge(self) -> None:
        plan = source_links.plan([package("openssh-clients", "p1")], {"p1": {"amzn2023"}}, set(), self.NAMED)
        assert (plan.candidates, plan.links, plan.sources) == (1, 1, 1)
        (claim,) = plan.claims
        assert claim.node["entity"]["entity_type"] == C + "source_package"
        assert claim.node["entity"]["dimensions"] == {"tap.computing": "runtime"}
        assert claim.node["node"] == {"ecosystem": "rpm", "distro": "amzn", "name": "openssh", "version": VERSION}
        (edge,) = claim.edges
        assert edge["edge"]["edge_type"] == "DERIVES_FROM_SOURCE_PACKAGE__computing_core"
        assert edge["edge"]["from_key"] == {
            "entity_type": C + "package",
            "key": {"ecosystem": "rpm", "distro": "amzn", "name": "openssh-clients", "version": VERSION},
        }
        assert edge["edge"]["to_ref"] == claim.node["entity"]["ref"] and edge["edge"]["properties"] == {}

    @pytest.mark.spec("req-vuln-mosaic-source-links-2")
    def test_two_binaries_of_one_source_and_version_share_one_source_node(self) -> None:
        packages = [package("openssh-clients", "p1"), package("openssh-server", "p2"), package("openssh-server", "p3", version="9.0-1")]
        plan = source_links.plan(packages, {p["eid"]: {"amzn2023"} for p in packages}, set(), self.NAMED)
        assert (plan.links, plan.sources) == (3, 2)
        assert sorted(len(claim.edges) for claim in plan.claims) == [1, 2]

    @pytest.mark.spec("req-vuln-mosaic-source-links-3")
    def test_a_package_that_already_has_a_source_edge_is_left_alone(self) -> None:
        plan = source_links.plan([package("openssh-clients", "p1")], {"p1": {"amzn2023"}}, {"p1"}, self.NAMED)
        assert (plan.claims, plan.already_linked, plan.links) == ([], 1, 0)

    @pytest.mark.spec("req-vuln-mosaic-source-links-3")
    def test_a_package_no_host_places_on_a_listed_release_is_not_linked(self) -> None:
        plan = source_links.plan([package("openssh-clients", "p1")], {}, set(), self.NAMED)
        assert (plan.claims, plan.no_release) == ([], 1)

    @pytest.mark.spec("req-vuln-mosaic-source-links-3")
    def test_a_name_on_another_release_or_repository_is_not_a_match(self) -> None:
        other_release = source_links.plan([package("openssh-clients", "p1")], {"p1": {"amzn2"}}, set(), self.NAMED)
        other_repo = source_links.plan(
            [package("openssh-clients", "p1", purl="pkg:rpm/amzn/openssh-clients@8.7?arch=x86_64&repository_id=extras")],
            {"p1": {"amzn2023"}}, set(), self.NAMED,
        )  # fmt: skip
        assert (other_release.claims, other_release.not_named_on_release) == ([], 1)
        assert (other_repo.claims, other_repo.not_named_on_release) == ([], 1)

    @pytest.mark.spec("req-vuln-mosaic-source-links-3")
    def test_two_source_names_for_one_package_write_nothing_and_are_named(self) -> None:
        named = source_links.named_sources([OPENSSH, statement("openssh-compat", ["openssh-clients"], cve="CVE-2099-0010")])
        plan = source_links.plan([package("openssh-clients", "p1")], {"p1": {"amzn2023"}}, set(), named)
        assert plan.claims == [] and plan.ambiguous == [f"openssh-clients {VERSION}: openssh, openssh-compat"]

    @pytest.mark.spec("req-vuln-mosaic-source-links-3")
    def test_hosts_on_two_releases_that_name_two_sources_write_nothing(self) -> None:
        named = source_links.named_sources([OPENSSH, statement("openssh7", ["openssh-clients"], release="amzn2")])
        plan = source_links.plan([package("openssh-clients", "p1")], {"p1": {"amzn2023", "amzn2"}}, set(), named)
        assert plan.claims == [] and len(plan.ambiguous) == 1

    @pytest.mark.spec("req-vuln-mosaic-source-links-2")
    def test_a_package_no_statement_names_is_not_a_candidate(self) -> None:
        plan = source_links.plan([package("curl", "p1")], {"p1": {"amzn2023"}}, set(), self.NAMED)
        assert (plan.candidates, plan.claims) == (0, [])

    @pytest.mark.spec("req-vuln-mosaic-source-links-2")
    def test_a_source_and_its_edges_travel_in_one_group(self) -> None:
        """What the collector splits a refused document between: a source node never lands without its edges."""
        packages = [package("openssh-clients", "p1"), package("openssh-server", "p2")]
        plan = source_links.plan(packages, {"p1": {"amzn2023"}, "p2": {"amzn2023"}}, set(), self.NAMED)
        (claim,) = plan.claims
        assert claim.group == claim.key and not claim.withdrawn
        nodes, edges = vex_delta.envelopes_of(plan.claims)
        assert len(nodes) == 1 and len(edges) == 2 and {e["edge"]["to_ref"] for e in edges} == {nodes[0]["entity"]["ref"]}


class TestTheReadersRules:
    @pytest.mark.spec("req-vuln-mosaic-source-links-4")
    def test_the_release_tokens_are_the_ones_the_statements_and_their_readers_use(self) -> None:
        """Pinned: a changed or added row is a decision, made against the statement writer's own spelling."""
        assert source_links.RELEASE_TOKENS == {("amzn", "2018.03"): "amzn1", ("amzn", "2"): "amzn2", ("amzn", "2023"): "amzn2023"}

    @pytest.mark.spec("req-vuln-mosaic-source-links-4")
    @pytest.mark.parametrize(
        ("purl", "repository"),
        [
            (None, "core"),
            ("pkg:rpm/amazonlinux/curl@8.5?arch=x86_64", "core"),
            ("pkg:rpm/amazonlinux/kernel@5.10?arch=x86_64&repository_id=kernel-5.10", "kernel-5.10"),
            ("pkg:rpm/amazonlinux/kernel@5.10?repository_id=", "core"),
        ],
    )
    def test_the_repository_is_the_purls_or_core(self, purl: str | None, repository: str) -> None:
        assert source_links.repository_of(purl) == repository

    @pytest.mark.spec("req-vuln-mosaic-source-links-5")
    def test_the_stage_is_off_unless_asked_for(self) -> None:
        from tap_plugin.vuln_mosaic.collectors.refresh.collector import REFRESH_CONFIG_SCHEMA, grid_settings
        from tap_plugin.vuln_mosaic.tests.conftest import GRID_ON

        assert grid_settings(dict(GRID_ON)).package_matching is False  # a configuration that does not state it
        assert grid_settings({**GRID_ON, "grid_package_matching_enabled": True}).package_matching is True
        assert "grid_package_matching_enabled" not in REFRESH_CONFIG_SCHEMA["required"]


# -- on a real grid ----------------------------------------------------------------------------------------------

real_grid = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


class Estate:
    def __init__(self) -> None:
        self.n = 0

    def _node(self, entity_type: str, payload: dict[str, Any], dimensions: dict[str, str] | None = None) -> Any:
        from tap_grid.models import Entity
        from tap_grid.services import create_node

        made = create_node(entity_type, payload, dimensions=dimensions) if dimensions else create_node(entity_type, payload)
        assert made.success, made
        return Entity.objects.get(pk=made.entity_id)

    def host(self, *systems: tuple[str, str]) -> Any:
        from tap_grid.services import create_edge

        self.n += 1
        host = self._node(C + "host", {"stable_id": f"vm-{self.n}", "kind": "virtual_machine"}, {"tap.computing.host_type": "assert"})
        for os_id, version_id in systems:
            os_node = self._node(C + "operating_system", {"os_id": os_id, "version_id": version_id, "build_id": f"b{self.n}{os_id}{version_id}"})
            create_edge(host, os_node, "RUNS_OPERATING_SYSTEM__computing_core")
        return host

    def package(self, name: str, *hosts: Any, version: str = VERSION, source: str | None = None) -> Any:
        from tap_grid.services import create_edge

        node = self._node(C + "package", {"ecosystem": "rpm", "distro": "amzn", "name": name, "version": version})
        for host in hosts:
            create_edge(host, node, "INSTALLS_PACKAGE__computing_core")
        if source:
            src = self._node(C + "source_package", {"ecosystem": "rpm", "distro": "amzn", "name": source, "version": version})
            create_edge(node, src, "DERIVES_FROM_SOURCE_PACKAGE__computing_core")
        return node


def _derives() -> dict[str, list[str]]:
    from tap_grid.gryphon import execute_gryphon_raw

    rows = execute_gryphon_raw(
        f"MATCH (p:{C}package)-[e:DERIVES_FROM_SOURCE_PACKAGE__computing_core]->(s:{C}source_package) "
        "RETURN p.data.name AS package, s.data.name AS source, s.data.version AS version",
        {},
    ).get("rows")
    found: dict[str, list[str]] = {}
    for row in rows or []:
        found.setdefault(row["package"], []).append(f"{row['source']} {row['version']}")
    return found


def _run(statements: list[dict[str, Any]]) -> source_links.Plan:
    """Plan against the grid and land the plan as the collector lands a source's document."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.gryphon import execute_gryphon_raw

    plan = source_links.plan_from_grid(execute_gryphon_raw, statements)
    if plan.claims:
        landed = grift_import(statements_document(*vex_delta.envelopes_of(plan.claims)))
        assert landed.success, landed.errors
    return plan


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-2")
def test_an_installed_binary_a_statement_names_is_linked_to_its_source_on_the_grid() -> None:
    e = Estate()
    host = e.host(("amzn", "2023"))
    e.package("openssh-clients", host)
    e.package("openssh-server", host, e.host(("amzn", "2023")))
    e.package("curl", host)
    plan = _run([OPENSSH])
    assert (plan.candidates, plan.links, plan.sources) == (2, 2, 1)
    assert _derives() == {"openssh-clients": [f"openssh {VERSION}"], "openssh-server": [f"openssh {VERSION}"]}


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-3")
def test_a_second_run_finds_the_links_and_writes_nothing() -> None:
    e = Estate()
    e.package("openssh-clients", e.host(("amzn", "2023")))
    assert _run([OPENSSH]).links == 1
    again = _run([OPENSSH])
    assert (again.claims, again.already_linked) == ([], 1)
    assert _derives() == {"openssh-clients": [f"openssh {VERSION}"]}


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-3")
def test_nothing_is_written_on_a_guess() -> None:
    """Each package below is named by the statement and gets no link: another writer's edge already there, a host
    on a release no row lists, a host with no operating system, a host on two releases, and no host at all."""
    e = Estate()
    e.package("openssh", e.host(("amzn", "2023")), source="openssh-from-sbom")
    e.package("openssh-clients", e.host(("ubuntu", "24.04")))
    e.package("openssh-server", e.host(), version="1")
    e.package("openssh-server", e.host(("amzn", "2023"), ("amzn", "2")), version="2")
    e.package("openssh-server", version="3")
    plan = _run([OPENSSH])
    assert (plan.candidates, plan.already_linked, plan.no_release, plan.links) == (5, 1, 4, 0)
    assert _derives() == {"openssh": [f"openssh-from-sbom {VERSION}"]}
    assert plan.no_release_causes == {"unlisted": 1, "no_operating_system": 1, "two_releases": 1, "no_host": 1}
    assert plan.unlisted_systems == {"ubuntu 24.04": 1}


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-3")
def test_the_packages_with_no_release_are_reported_by_cause_and_by_unlisted_operating_system() -> None:
    """One info message says why, so a release that is only spelled another way can be seen. A package is counted
    once, under the most telling cause over its hosts, and once under each unlisted operating system they run."""
    from tap_grid.gryphon import execute_gryphon_raw

    e = Estate()
    e.package("openssh-clients", e.host(("amzn", "2023.6")), e.host(("amzn", "2023.6")), e.host(("ubuntu", "24.04")), e.host())
    e.package("openssh-server", e.host(("amzn", "2023.6")), version="1")
    e.package("openssh-server", e.host(("amzn", "2023"), ("rhel", "9")), version="2")
    e.package("openssh-server", e.host(("amzn", "2023")), e.host(), version="3")
    report = RunReport()
    out, progress = _stage(run_settings(ON), [OPENSSH], execute_gryphon_raw, report)
    assert (progress.counts["source_links.no_release"], progress.counts["source_links.links"]) == (3, 1)
    assert [progress.counts[f"source_links.no_release.{cause}"] for cause in source_links.CAUSES] == [3, 0, 0, 0]
    (entry,) = [m for m in report.entries("info") if m["message_code"] == "SOURCE_LINKS_NO_RELEASE"]
    assert entry["message"].startswith("package matching: 3 of 4 named package(s) have no host on a listed release: 3 on an operating system that is not listed, 0 on")
    assert entry["message"].endswith("Operating systems not listed (os_id version_id: number of packages): amzn 2023.6: 2; rhel 9: 1; ubuntu 24.04: 1")
    assert entry["message_data"]["unlisted_systems"] == {"amzn 2023.6": 2, "rhel 9": 1, "ubuntu 24.04": 1}
    assert not out.problems, "it is information: nothing is wrong with the run"


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-3")
def test_with_every_named_package_on_a_listed_release_no_such_message_is_written() -> None:
    from tap_grid.gryphon import execute_gryphon_raw

    e = Estate()
    e.package("openssh-clients", e.host(("amzn", "2023")))
    report = RunReport()
    _, progress = _stage(run_settings(ON), [OPENSSH], execute_gryphon_raw, report)
    assert progress.counts["source_links.no_release"] == 0 and not [m for m in report.entries("info") if m["message_code"] == "SOURCE_LINKS_NO_RELEASE"]




@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-2")
def test_the_package_read_pages_through_more_packages_than_a_page_holds() -> None:
    from tap_grid.gryphon import execute_gryphon_raw

    e = Estate()
    for n in range(5):
        e.package(f"lib{n}")
    e.package("openssh-clients")
    rows = source_links.read_packages(execute_gryphon_raw, {("rpm", "openssh-clients"), ("rpm", "lib3")}, page=2)
    assert sorted(row["name"] for row in rows) == ["lib3", "openssh-clients"]


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-2")
def test_a_traversal_read_asks_for_the_named_packages_only() -> None:
    """The named packages are few among many: the grid is asked for them by id, not for every id between the
    first and the last of them."""
    from tap_grid.gryphon import execute_gryphon_raw

    e = Estate()
    host = e.host(("amzn", "2023"))
    first = e.package("openssh-clients", host)
    for n in range(6):
        e.package(f"lib{n}", host)
    last = e.package("openssh-server", host)
    returned: list[int] = []

    def counted(query: str, params: dict[str, Any]) -> dict[str, Any]:
        result = execute_gryphon_raw(query, params)
        if "INSTALLS_PACKAGE" in query:
            returned.append(len(result.get("rows") or []))
        return result

    wanted = [{"eid": str(first.pk)}, {"eid": str(last.pk)}]
    assert source_links.read_releases(counted, wanted) == {str(first.pk): {"amzn2023"}, str(last.pk): {"amzn2023"}}
    assert returned == [2]


@pytest.mark.spec("req-vuln-mosaic-source-links-3")
def test_a_grid_that_cannot_be_read_raises_and_plans_nothing() -> None:
    def broken(query: str, params: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("no grid")

    with pytest.raises(RuntimeError):
        source_links.plan_from_grid(broken, [OPENSSH])


# -- in the grid write --------------------------------------------------------------------------------------------


def _stage(settings: Any, statements: list[dict[str, Any]] | None, execute: Any, report: Any = None) -> tuple[Any, Any]:
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
    from tap_plugin.vuln_mosaic.outcome import EnrichResult
    from tap_plugin.vuln_mosaic.progress import Progress

    out, progress = EnrichResult(), Progress(report)
    out.csaf_statements = statements
    gridwrite._add_source_links(settings, execute, out, progress)
    return out, progress


ON = {"grid": {"package_matching": {"enabled": True}}}


@pytest.mark.spec("req-vuln-mosaic-source-links-5")
def test_with_the_switch_off_the_grid_is_not_read_and_nothing_is_added() -> None:
    def never(query: str, params: dict[str, Any]) -> dict[str, Any]:
        raise AssertionError("the stage read the grid with its switch off")

    out, progress = _stage(run_settings({}), [OPENSSH], never)
    assert out.batches == [] and not out.source_links_not_planned and not progress.counts


@pytest.mark.spec("req-vuln-mosaic-source-links-5")
def test_the_stage_has_its_own_scope_only_when_on() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import _declared_scopes

    assert "grid:source_links" not in _declared_scopes(run_settings({}))
    scopes = list(_declared_scopes(run_settings(ON)))
    assert scopes.index("grid:source_links") < scopes.index("grid:statements")


@pytest.mark.spec("req-vuln-mosaic-source-links-3")
@pytest.mark.parametrize("statements", [None, [OPENSSH]])
def test_no_csaf_plan_or_no_grid_read_writes_no_link_and_says_so(statements: list[dict[str, Any]] | None) -> None:
    def broken(query: str, params: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("no grid")

    out, _ = _stage(run_settings(ON), statements, broken)
    assert out.batches == [] and out.source_links_not_planned
    assert len(out.problems) == 1 and out.problems[0].startswith("package matching: no source link was written")


@real_grid
@pytest.mark.spec("req-vuln-mosaic-source-links-2")
def test_the_grid_write_hands_the_links_to_the_collector_as_their_own_document() -> None:
    from tap_grid.gryphon import execute_gryphon_raw

    e = Estate()
    e.package("openssh-clients", e.host(("amzn", "2023")))
    out, progress = _stage(run_settings(ON), [OPENSSH], execute_gryphon_raw)
    ((label, claims),) = out.batches
    assert label == "source_links" and len(claims) == 1 and len(out.grift_nodes) == 1 and len(out.grift_edges) == 1
    assert progress.counts["source_links.links"] == 1 and progress.counts["source_links.candidates"] == 1
