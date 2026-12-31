"""The grid write on a real grid: field patches as GRIFT ``updates`` (req-vuln-mosaic-enrich-24) and the node read
paged on two keys with no bound (req-vuln-mosaic-enrich-25).

The stand-in grids of the other test modules show what the write asks for; these show what core does with it. Every
CVE id and value here is invented, in the reserved 2099 range.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from tap_plugin.vuln_mosaic.collectors.refresh import collector, gridwrite

from .conftest import VULNERABILITY_TYPE, run_settings

ORDER = ("CNA",)
# The plan reads the grid through Gryphon, which uses the read-only search connection; it sees committed rows only.
REAL_GRID = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _cve(n: int) -> str:
    return f"CVE-2099-{n:04d}"


def _facts(values: dict[str, Any]) -> Any:
    return lambda vuln_id, home, **_: SimpleNamespace(values=dict(values), record_state=None, ratings=None)


def _make(ids: list[str]) -> None:
    from tap_grid.services import create_node

    for vuln_id in ids:
        assert create_node(VULNERABILITY_TYPE, {"vuln_id": vuln_id}).success


def _nodes() -> dict[str, Any]:
    from tap_grid.registry import get_model_class

    return {node.vuln_id: node for node in get_model_class(VULNERABILITY_TYPE).objects.live()}


def _enrich(home: Any, values: dict[str, Any], submit: Any = None, **kwargs: Any) -> Any:
    from tap_grid.grift import grift_import
    from tap_grid.gryphon import execute_gryphon_raw

    return gridwrite.enrich_grid(
        run_settings({}), home, execute=execute_gryphon_raw, submit=submit or grift_import, facts=_facts(values),
        overwrite_sources=(), precedence=ORDER, **kwargs,
    )


@REAL_GRID
@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_the_patches_land_as_updates_and_touch_only_the_fields_they_carry(home) -> None:
    from tap_grid.services import create_node

    _make([_cve(1)])
    assert create_node(VULNERABILITY_TYPE, {"vuln_id": _cve(2), "title": "Held title", "cwes": ["CWE-1"]}).success
    out = _enrich(home, {"title": "Filled", "cwes": ["CWE-79", "CWE-89"], "aliases": ["GHSA-aaaa-bbbb-cccc"]})
    assert (out.patched, out.failed, out.problems) == (2, 0, [])
    first, second = _nodes()[_cve(1)], _nodes()[_cve(2)]
    assert (first.title, first.cwes, first.aliases) == ("Filled", ["CWE-79", "CWE-89"], ["GHSA-aaaa-bbbb-cccc"]), "lists land whole"
    assert (second.title, second.cwes) == ("Held title", ["CWE-1"]), "a fact the node has is not in its record, so it is kept"
    assert second.aliases == ["GHSA-aaaa-bbbb-cccc"] and out.fields == 4
    assert set(_nodes()) == {_cve(1), _cve(2)}, "no node is created"
    again = _enrich(home, {"title": "Filled", "cwes": ["CWE-79", "CWE-89"], "aliases": ["GHSA-aaaa-bbbb-cccc"]})
    assert (again.patched, again.unchanged) == (0, 2), "a second run has nothing to write"


@REAL_GRID
@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_the_patches_are_the_runs_results_and_are_counted(home) -> None:
    """Through a run's own context, as the collector submits them: the run's written count rises by the nodes patched."""
    import functools

    from tap_auth.actors import COLLECTOR, acting_as, get_builtin_actor
    from tap_cares.models import CollectionJob
    from tap_cares.run_context import CollectionContext
    from tap_cares.runs import SELF, attach_run, open_run
    from tap_cares.tests.fakes import fake_config

    _make([_cve(n) for n in range(1, 4)])
    with acting_as(get_builtin_actor(COLLECTOR), batch_name="vuln_mosaic updates test", batch_description="test"):
        job = open_run(CollectionJob, owner_job_id=SELF, name="job", description="vuln_mosaic updates").run_id
        ctx = CollectionContext(
            fake_config(),
            collector_class=collector.VulnMosaicRefreshCollector,
            registry_key="vuln_mosaic:refresh",
            run=attach_run(CollectionJob, job),
        )
        out = _enrich(home, {"title": "Filled"}, submit=functools.partial(ctx.submit_grift, on_rejection="return"))
    assert (out.patched, out.failed, out.problems) == (3, 0, [])
    row = CollectionJob.objects.get(entity_id=job)
    assert int(row.results_written) == 3 and row.recorded_effects() is True
    assert {node.title for node in _nodes().values()} == {"Filled"}


@REAL_GRID
@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_a_node_changed_since_the_read_is_refused_alone_and_named(home) -> None:
    from tap_grid.grift import grift_import
    from tap_grid.services import patch_node

    _make([_cve(n) for n in range(1, 4)])
    target = _nodes()[_cve(2)]
    raced: list[int] = []

    def submit(document: dict[str, Any]) -> Any:
        if not raced:  # another writer changes one node after the read and before the first document lands
            raced.append(1)
            assert patch_node(str(target.entity_id), {"description": "changed meanwhile"}).success
        return grift_import(document)

    out = _enrich(home, {"title": "Filled"}, submit=submit)
    assert (out.patched, out.failed) == (2, 1)
    (problem,) = out.problems
    assert str(target.entity_id) in problem and "entity_version_conflict" in problem
    nodes = _nodes()
    assert (nodes[_cve(1)].title, nodes[_cve(2)].title, nodes[_cve(3)].title) == ("Filled", None, "Filled")
    assert nodes[_cve(2)].description == "changed meanwhile", "the other writer's value stands"
    healed = _enrich(home, {"title": "Filled"})
    assert healed.patched == 1 and _nodes()[_cve(2)].title == "Filled", "the next run reads the new version and fills it"


@REAL_GRID
@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_a_node_deleted_since_the_read_is_refused_alone_and_never_recreated(home) -> None:
    from tap_grid.grift import grift_import
    from tap_grid.services import delete_node

    _make([_cve(n) for n in range(1, 4)])
    target = _nodes()[_cve(2)]
    gone: list[int] = []

    def submit(document: dict[str, Any]) -> Any:
        if not gone:
            gone.append(1)
            assert delete_node(str(target.entity_id)).success
        return grift_import(document)

    out = _enrich(home, {"title": "Filled"}, submit=submit)
    assert (out.patched, out.failed) == (2, 1) and str(target.entity_id) in out.problems[0]
    assert set(_nodes()) == {_cve(1), _cve(3)}, "the deleted node is not brought back"


@REAL_GRID
@pytest.mark.spec("req-vuln-mosaic-enrich-24")
def test_a_record_without_a_version_for_a_node_that_is_not_there_is_skipped_with_a_warning(home) -> None:
    """The `on_missing: warn` knob itself, on core: the record is skipped, named in a warning, and nothing is created."""
    from tap_grid.grift import grift_import

    _make([_cve(1)])
    held = _nodes()[_cve(1)]
    absent = str(uuid.uuid4())
    document = gridwrite.updates_document(
        [(str(held.entity_id), VULNERABILITY_TYPE, held.entity.version, {"title": "Filled"}), (absent, VULNERABILITY_TYPE, 1, {"title": "No"})]
    )
    del document["batches"][0]["updates"]["nodes"][1]["entity"]["entity_expected_version"]
    result = grift_import(document)
    assert result.success and gridwrite._gone(result) == {absent}
    assert set(_nodes()) == {_cve(1)} and _nodes()[_cve(1)].title == "Filled"


@REAL_GRID
@pytest.mark.spec("req-vuln-mosaic-enrich-25")
def test_every_node_is_read_across_pages_on_a_real_grid(home, monkeypatch) -> None:
    monkeypatch.setattr(gridwrite, "PAGE", 2)
    monkeypatch.setattr(gridwrite, "CHUNK", 2)
    _make([_cve(n) for n in range(1, 8)])
    out = _enrich(home, {"title": "Filled"})
    assert (out.patched, out.problems) == (7, [])
    assert {node.title for node in _nodes().values()} == {"Filled"}
