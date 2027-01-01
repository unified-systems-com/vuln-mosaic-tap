"""The malicious-package half of the opt-in package matching (req-vuln-mosaic-mal-match): a finding for each
installed package a held ``MAL-`` record names, and nothing on a guess."""

from __future__ import annotations

import json
from typing import Any

import pytest
from tap_plugin.vuln_mosaic import mal_match, vex, vex_delta
from tap_plugin.vuln_mosaic.tests.conftest import run_settings

from .test_vuln_mosaic_osv_mal import mal_record

MAL = "MAL-2023-4242"
NOW, LATER = "2026-12-31T10:00:00Z", "2027-01-01T10:00:00Z"
C = "computing_core__"


def hold(home: Any, ecosystem: str, members: dict[str, object], build: str = "20261020T000000") -> None:
    """Publish a real zip as the current build of ``osv/<ecosystem>``, as a refresh would; a later build replaces it."""
    import io
    import zipfile

    from tap_plugin.vuln_mosaic import files
    from tap_plugin.vuln_mosaic.staleness import DatasetFacts

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, body in members.items():
            archive.writestr(name, body if isinstance(body, (str, bytes)) else json.dumps(body))
    facts = DatasetFacts(as_of="2026-10-20T00:00:00Z", checked_at="2026-10-20T00:00:00Z", source_version="v1", fetched_at="2026-10-20T00:00:00Z")
    with files.stage(home) as staging:
        (staging / "all.zip").write_bytes(buf.getvalue())
        files.publish(home, f"osv/{ecosystem}", build, staging, facts)


@pytest.fixture
def home(data_home):  # type: ignore[no-untyped-def]
    return data_home


ALL = tuple(mal_match.ECOSYSTEMS)  # every OSV ecosystem the stage compares: the osv source on for all of them


def package(name: str, version: str, ecosystem: str = "pypi", distro: str = "none") -> dict[str, Any]:
    return {"ecosystem": ecosystem, "distro": distro, "name": name, "version": version}


def held(*documents: dict[str, Any], ecosystem: str = "PyPI", read: bool = True, held_copy: bool = True) -> mal_match.Held:
    out = mal_match.Held()
    for document in documents:
        out.records.extend(mal_match.records_of(document, ecosystem))
    target = mal_match.ECOSYSTEMS[ecosystem][0]
    if read:
        out.read.add(target)
    elif held_copy:
        out.unread[target] = "1 record(s) in the copy could not be read"
    else:
        out.not_held.add(target)
    return out


def _plan(packages, records, findings=None, vulnerabilities=(), now=NOW):  # type: ignore[no-untyped-def]
    return mal_match.plan(packages, records, findings or {}, set(vulnerabilities), now=now, run_key="run-1")


def _by_type(plan: mal_match.Plan) -> dict[str, list[dict[str, Any]]]:
    nodes, edges = vex_delta.envelopes_of(plan.claims)
    found: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        found.setdefault(node["entity"]["entity_type"], []).append(node["node"])
    for edge in edges:
        found.setdefault(edge["edge"]["edge_type"], []).append(edge["edge"])
    return found


class TestRecords:
    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_a_listed_version_matches_and_another_does_not(self) -> None:
        (record,) = mal_match.records_of(mal_record(), "PyPI")
        assert (record.mal_id, record.ecosystem, record.name) == (MAL, "pypi", "evil-pkg")
        assert record.matches("1.0.0") and not record.matches("1.0.1")

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_every_version_is_the_one_range_read(self) -> None:
        every = {"package": {"ecosystem": "npm", "name": "Evil"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}
        (record,) = mal_match.records_of(mal_record(affected=[every]), "npm")
        assert record.every_version and record.evaluable and record.matches("9.9.9") and record.name == "evil"

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_any_other_range_with_no_list_is_not_evaluated(self) -> None:
        ranged = {"package": {"ecosystem": "PyPI", "name": "evil-pkg"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]}
        (record,) = mal_match.records_of(mal_record(affected=[ranged]), "PyPI")
        assert not record.evaluable and not record.matches("1.0.0")

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_a_withdrawn_record_another_ecosystems_package_and_another_id_give_nothing(self) -> None:
        assert mal_match.records_of(mal_record(withdrawn="2024-01-01T00:00:00Z"), "PyPI") == []
        assert mal_match.records_of(mal_record(), "npm") == []
        assert mal_match.records_of(mal_record("GHSA-aaaa-bbbb-cccc"), "PyPI") == []
        assert mal_match.records_of(mal_record(), "Hex") == []

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    @pytest.mark.parametrize(
        ("ecosystem", "stated", "installed"),
        [("PyPI", "Evil_Pkg.Name", "evil-pkg-name"), ("npm", "@Scope/Evil", "@scope/evil"), ("Maven", "org.example:evil", "org.example/evil"), ("Go", "example.com/Evil", "example.com/Evil")],
    )
    def test_each_ecosystem_has_its_own_name_rule(self, ecosystem: str, stated: str, installed: str) -> None:
        target, normal = mal_match.ECOSYSTEMS[ecosystem]
        (record,) = mal_match.records_of(mal_record(affected=[{"package": {"ecosystem": ecosystem, "name": stated}, "versions": ["1"]}]), ecosystem)
        assert record.ecosystem == target and record.name == normal(installed)

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_the_compared_ecosystems_are_pinned(self) -> None:
        assert {osv: target for osv, (target, _) in mal_match.ECOSYSTEMS.items()} == {
            "npm": "npm", "PyPI": "pypi", "crates.io": "cargo", "RubyGems": "gem", "NuGet": "nuget", "Go": "golang", "Maven": "maven",
        }  # fmt: skip


class TestPlan:
    @pytest.mark.spec("req-vuln-mosaic-mal-match-2")
    def test_a_match_is_a_scanner_a_run_a_finding_a_vulnerability_and_four_edges(self) -> None:
        plan = _plan([package("Evil_Pkg", "1.0.0"), package("evil-pkg", "2.0.0"), package("fine", "1.0.0")], held(mal_record()))
        assert (plan.packages, plan.matched, plan.opened, plan.vulnerabilities_created, plan.outcome) == (3, 1, 1, 1, "ok")
        found = _by_type(plan)
        assert found[mal_match.SCANNER_TYPE] == [{"source": "vuln_mosaic", "scanner_key": "openssf-malicious-packages", "name": "OpenSSF malicious packages (via vuln-mosaic)"}]
        (run,) = found[mal_match.RUN_TYPE]
        assert run == {"source": "vuln_mosaic", "run_key": "run-1", "observed_at": NOW, "outcome": "ok", "results_count": 1}
        (finding,) = found[mal_match.FINDING_TYPE]
        key = json.dumps([MAL, C + "package", "pypi", "none", "Evil_Pkg", "1.0.0"])
        assert (finding["source"], finding["source_key"], finding["status"], finding["first_detected_at"]) == ("vuln_mosaic", key, "open", NOW)
        assert finding["withdrawal_reason"] is None and finding["withdrawn_at"] is None
        assert found[vex.VULNERABILITY_TYPE] == [{"vuln_id": MAL, "title": "Malicious code in evil-pkg (PyPI)", "description": mal_record()["details"]}]
        (carries,) = found[mal_match.CARRIES]
        assert carries["from_key"] == {"entity_type": C + "package", "key": package("Evil_Pkg", "1.0.0")}
        assert found[mal_match.CONCERNS][0]["to_key"] == {"entity_type": vex.VULNERABILITY_TYPE, "key": {"vuln_id": MAL}}
        assert len(found[mal_match.PERFORMS]) == 1 and len(found[mal_match.REPORTS]) == 1
        assert "FOUND_ON_COMPLIANCE_TARGET__compliance_core" not in found and len(plan.claims) == 1

    @pytest.mark.spec("req-vuln-mosaic-mal-match-2")
    def test_a_vulnerability_node_that_exists_is_not_written_again(self) -> None:
        plan = _plan([package("evil-pkg", "1.0.0")], held(mal_record()), vulnerabilities={MAL})
        assert plan.vulnerabilities_created == 0 and vex.VULNERABILITY_TYPE not in _by_type(plan)

    @pytest.mark.spec("req-vuln-mosaic-mal-match-2")
    def test_an_open_finding_is_reported_by_the_new_run_and_not_written_again(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.0.0"))
        plan = _plan([package("evil-pkg", "1.0.0")], held(mal_record()), {key: {"source_key": key, "status": "open", "first_detected_at": NOW}}, {MAL}, now=LATER)
        found = _by_type(plan)
        assert (plan.matched, plan.opened, plan.unchanged) == (1, 0, 1) and mal_match.FINDING_TYPE not in found
        assert found[mal_match.REPORTS][0]["to_key"] == {"entity_type": mal_match.FINDING_TYPE, "key": {"source": "vuln_mosaic", "source_key": key}}
        assert mal_match.CARRIES not in found

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_finding_that_no_longer_matches_is_withdrawn_not_returned(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.0.0"))
        before = {"source_key": key, "name": "n", "summary": "s", "description": "d", "status": "open", "first_detected_at": NOW}
        plan = _plan([package("evil-pkg", "1.0.0")], held(mal_record(withdrawn=NOW)), {key: before}, {MAL}, now=LATER)
        (finding,) = _by_type(plan)[mal_match.FINDING_TYPE]
        assert (plan.withdrawn, plan.matched) == (1, 0)
        assert (finding["status"], finding["withdrawal_reason"], finding["withdrawn_at"], finding["first_detected_at"]) == ("withdrawn", "not_returned", LATER, NOW)
        assert (finding["name"], finding["summary"], finding["description"], finding["source"]) == ("n", "s", "d", "vuln_mosaic")

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_withdrawn_finding_that_matches_again_is_open_again_and_keeps_its_first_time(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.0.0"))
        before = {"source_key": key, "status": "withdrawn", "first_detected_at": NOW, "withdrawal_reason": "not_returned", "withdrawn_at": NOW}
        plan = _plan([package("evil-pkg", "1.0.0")], held(mal_record()), {key: before}, {MAL}, now=LATER)
        (finding,) = _by_type(plan)[mal_match.FINDING_TYPE]
        assert (plan.opened, finding["status"], finding["first_detected_at"], finding["withdrawal_reason"], finding["withdrawn_at"]) == (1, "open", NOW, None, None)

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_copy_not_read_in_full_closes_nothing_and_the_run_is_partial(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.0.0"))
        plan = _plan([package("evil-pkg", "1.0.0")], held(ecosystem="PyPI", read=False), {key: {"source_key": key, "status": "open"}}, {MAL})
        assert (plan.withdrawn, plan.not_closed, plan.outcome) == (0, 1, "partial") and list(plan.unread) == ["pypi"]
        assert mal_match.FINDING_TYPE not in _by_type(plan)

    @pytest.mark.spec("req-vuln-mosaic-mal-match-4")
    def test_a_record_that_turns_into_a_range_this_stage_does_not_read_closes_nothing(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.5"))
        ranged = mal_record(affected=[{"package": {"ecosystem": "PyPI", "name": "Evil_Pkg"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]}])
        plan = _plan([package("evil-pkg", "1.5")], held(ranged), {key: {"source_key": key, "status": "open"}}, {MAL})
        assert (plan.withdrawn, plan.not_closed, plan.matched) == (0, 1, 0) and plan.not_evaluated == [f"{MAL} evil-pkg"]
        assert mal_match.FINDING_TYPE not in _by_type(plan)
        # A list beside such a range is read for a match, and is no ground to close a version it leaves out.
        ranged["affected"][0]["versions"] = ["1.0"]
        plan = _plan([package("evil-pkg", "1.5")], held(ranged), {key: {"source_key": key, "status": "open"}}, {MAL})
        assert (plan.withdrawn, plan.not_closed) == (0, 1)
        assert plan.not_evaluated == [f"{MAL} evil-pkg"], "outside the list and inside an unread range, perhaps: counted and named"
        # The package gone from the grid is known, whatever the record says: the finding closes.
        plan = _plan([package("other", "1")], held(ranged), {key: {"source_key": key, "status": "open"}}, {MAL})
        assert (plan.withdrawn, plan.not_closed) == (1, 0)

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_an_ecosystem_with_a_qualifier_is_still_that_ecosystem(self) -> None:
        qualified = mal_record(affected=[{"package": {"ecosystem": "PyPI:https://example.invalid/simple", "name": "evil-pkg"}, "versions": ["1.0.0"]}])
        (record,) = mal_match.records_of(qualified, "PyPI")
        assert record.matches("1.0.0") and record.ecosystem == "pypi"
        assert mal_match.records_of(mal_record(affected=[{"package": {"ecosystem": "PyPIx", "name": "evil-pkg"}, "versions": ["1.0.0"]}]), "PyPI") == []

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_finding_whose_package_is_gone_closes_whatever_the_copy_says(self) -> None:
        gone = mal_match.finding_key(MAL, package("evil-pkg", "1.0.0"))
        there = mal_match.finding_key(MAL, package("evil-pkg", "2.0.0"))
        findings = {key: {"source_key": key, "status": "open"} for key in (gone, there)}
        for copy in (held(read=False), held(read=False, held_copy=False)):  # a copy that could not be read; no copy to read
            plan = _plan([package("evil-pkg", "2.0.0")], copy, findings, {MAL})
            assert (plan.withdrawn, plan.not_closed) == (1, 1), "the package that is gone closes; the one still there does not"
            (closed,) = _by_type(plan)[mal_match.FINDING_TYPE]
            assert (closed["source_key"], closed["status"]) == (gone, "withdrawn")

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_withdrawn_record_may_name_no_package_and_is_still_read(self) -> None:
        assert mal_match.readable({"id": MAL, "withdrawn": "2026-01-01T00:00:00Z"})
        assert not mal_match.readable({"id": MAL}) and not mal_match.readable({"id": MAL, "affected": []})

    @pytest.mark.spec("req-vuln-mosaic-mal-match-4")
    def test_a_record_that_gives_no_version_and_no_range_closes_nothing(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.5"))
        bare = mal_record(affected=[{"package": {"ecosystem": "PyPI", "name": "evil-pkg"}}])
        (record,) = mal_match.records_of(bare, "PyPI")
        assert record.uncertain and not record.evaluable
        plan = _plan([package("evil-pkg", "1.5")], held(bare), {key: {"source_key": key, "status": "open"}}, {MAL})
        assert (plan.withdrawn, plan.not_closed, plan.matched) == (0, 1, 0) and plan.not_evaluated == [f"{MAL} evil-pkg"]

    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_a_record_in_a_folder_of_the_copy_is_still_read(self, home) -> None:  # type: ignore[no-untyped-def]
        hold(home, "PyPI", {f"PyPI/{MAL}.json": mal_record()})
        got = mal_match.read_held(home, {"pypi": {"evil-pkg"}}, ALL)
        assert got.scanned == 1 and [r.mal_id for r in got.records] == [MAL] and "pypi" in got.read

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_an_ecosystem_with_no_held_copy_is_counted_closes_nothing_and_is_not_a_failure(self) -> None:
        key = mal_match.finding_key(MAL, package("evil-pkg", "1.0.0"))
        packages = [package("evil-pkg", "1.0.0"), package("other", "2")]
        plan = _plan(packages, held(ecosystem="PyPI", read=False, held_copy=False), {key: {"source_key": key, "status": "open"}}, {MAL})
        assert (plan.withdrawn, plan.not_closed, plan.outcome, plan.packages) == (0, 1, "ok", 0)
        assert plan.not_held == {"pypi": 2} and plan.unread == {}

    @pytest.mark.spec("req-vuln-mosaic-mal-match-4")
    def test_a_range_this_stage_does_not_read_is_counted_and_named_never_matched(self) -> None:
        ranged = {"package": {"ecosystem": "PyPI", "name": "evil-pkg"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]}
        plan = _plan([package("evil-pkg", "1.5")], held(mal_record(affected=[ranged])))
        assert (plan.matched, plan.not_evaluated) == (0, [f"{MAL} evil-pkg"])

    @pytest.mark.spec("req-vuln-mosaic-mal-match-4")
    def test_a_distribution_package_and_a_key_too_long_are_not_matched(self) -> None:
        long = "e" * 520
        document = mal_record(affected=[{"package": {"ecosystem": "PyPI", "name": n}, "versions": ["1.0.0"]} for n in ("evil-pkg", long)])
        plan = _plan([package("evil-pkg", "1.0.0", distro="debian"), package(long, "1.0.0")], held(document))
        assert (plan.packages, plan.matched, plan.key_too_long) == (1, 0, 1)


class TestHeld:
    @pytest.mark.spec("req-vuln-mosaic-mal-match-1")
    def test_only_the_records_that_name_an_installed_package_are_kept(self, home) -> None:  # type: ignore[no-untyped-def]
        other = mal_record("MAL-2023-1", affected=[{"package": {"ecosystem": "PyPI", "name": "other"}, "versions": ["1"]}])
        hold(home, "PyPI", {f"{MAL}.json": mal_record(), "MAL-2023-1.json": other, "PYSEC-2023-1.json": {"id": "PYSEC-2023-1"}})
        got = mal_match.read_held(home, {"pypi": {"evil-pkg"}, "npm": set()}, ALL)
        assert [r.mal_id for r in got.records] == [MAL] and got.scanned == 2
        assert got.read == {"pypi", "npm", "cargo", "gem", "nuget", "golang", "maven"} and got.unread == {} and got.versions == {"pypi": "v1"}

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_copy_with_a_broken_record_is_unread_and_one_not_held_is_not_held(self, home) -> None:  # type: ignore[no-untyped-def]
        hold(home, "PyPI", {f"{MAL}.json": mal_record(), "MAL-2023-2.json": "{not json"})
        got = mal_match.read_held(home, {"pypi": {"evil-pkg"}, "npm": {"left-pad"}}, ALL)
        assert got.unread == {"pypi": "1 record(s) in the copy could not be read"} and got.not_held == {"npm"}
        assert "pypi" not in got.read and [r.mal_id for r in got.records] == [MAL]

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    @pytest.mark.parametrize("member", [
        "{}", "[]", '{"id": "CVE-2024-1"}', '{"id": "MAL-2023-2", "affected": 42}', '{"id": "MAL-2023-2", "affected": ["x"]}',
        '{"id": "MAL-2023-2", "affected": [{"versions": ["1"]}]}', '{"id": "MAL-2023-2", "affected": [{"package": {"ecosystem": "PyPI"}}]}',
        '{"id": "MAL-2023-2", "affected": [{"package": {"ecosystem": "PyPI", "name": "x"}, "versions": [1]}]}',
        '{"id": "MAL-2023-2"}', '{"id": "MAL-2023-2", "affected": []}', '{"id": "MAL-2023-2", "affected": null, "withdrawn": ""}',
        '{"id": "MAL-2023-2", "withdrawn": 42}',
        '{"id": "MAL-2023-2", "affected": [], "withdrawn": 42}',
        '{"id": "MAL-2023-2", "affected": [], "withdrawn": true}',
        '{"id": "MAL-2023-2", "affected": [{"package": {"ecosystem": "PyPI", "name": "x"}, "ranges": {}}]}',
        '{"id": "MAL-2023-2", "affected": [{"package": {"ecosystem": "PyPI", "name": "x"}, "ranges": ""}]}',
    ])
    def test_a_record_of_another_shape_is_unread_and_stops_nothing_else(self, home, member) -> None:  # type: ignore[no-untyped-def]
        hold(home, "PyPI", {f"{MAL}.json": mal_record(), "MAL-2023-2.json": member})
        got = mal_match.read_held(home, {"pypi": {"evil-pkg"}}, ALL)
        assert got.unread == {"pypi": "1 record(s) in the copy could not be read"} and "pypi" not in got.read
        assert [r.mal_id for r in got.records] == [MAL]

    @pytest.mark.spec("req-vuln-mosaic-mal-match-3")
    def test_a_held_copy_that_cannot_be_opened_is_unread_never_not_held(self, home, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        from tap_plugin.vuln_mosaic import files

        hold(home, "PyPI", {f"{MAL}.json": mal_record()})

        def denied(*_a: object, **_k: object) -> None:
            raise PermissionError("denied")

        monkeypatch.setattr(files, "open_current", denied)
        got = mal_match.read_held(home, {"pypi": {"evil-pkg"}}, ALL)
        assert got.unread == {"pypi": "the copy could not be opened: PermissionError"} and got.not_held == set() and "pypi" not in got.read


# -- on a real grid ----------------------------------------------------------------------------------------------

real_grid = pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])


def _installed(name: str, version: str, host: Any = None) -> Any:
    from tap_grid.models import Entity
    from tap_grid.services import create_edge, create_node

    made = create_node(C + "package", package(name, version))
    assert made.success, made
    node = Entity.objects.get(pk=made.entity_id)
    if host is not None:
        create_edge(host, node, "INSTALLS_PACKAGE__computing_core")
    return node


def _run(home: Any, now: str) -> mal_match.Plan:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.gryphon import execute_gryphon_raw

    plan = mal_match.plan_from_grid(execute_gryphon_raw, home, now=now, listed=ALL)
    landed = grift_import(statements_document(*vex_delta.envelopes_of(plan.claims)))
    assert landed.success, landed.errors
    return plan


def _findings() -> dict[str, tuple[Any, ...]]:
    from tap_grid.gryphon import execute_gryphon_raw

    return {json.loads(k)[4]: (v["status"], v["withdrawal_reason"], str(v["first_detected_at"])[:10]) for k, v in mal_match.read_findings(execute_gryphon_raw).items()}


def _count(query: str) -> int:
    from tap_grid.gryphon import execute_gryphon_raw

    return len(execute_gryphon_raw(query, {}).get("rows") or [])


@real_grid
@pytest.mark.spec("req-vuln-mosaic-mal-match-2")
@pytest.mark.spec("req-vuln-mosaic-mal-match-3")
def test_a_match_lands_is_reported_again_is_withdrawn_and_comes_back(home) -> None:  # type: ignore[no-untyped-def]
    hold(home, "PyPI", {f"{MAL}.json": mal_record()})
    _installed("evil-pkg", "1.0.0")
    _installed("evil-pkg", "1.0.1")
    first = _run(home, NOW)
    assert (first.matched, first.opened, first.vulnerabilities_created) == (1, 1, 1)
    assert _findings() == {"evil-pkg": ("open", None, "2026-12-31")}
    F, V, P, R, S = (f"(f:{mal_match.FINDING_TYPE})", f"(v:{vex.VULNERABILITY_TYPE})", f"(p:{C}package)", f"(r:{mal_match.RUN_TYPE})", f"(s:{mal_match.SCANNER_TYPE})")
    assert _count(f"MATCH {P}-[e:{mal_match.CARRIES}]->{F} RETURN f.entity_id AS f") == 1
    assert _count(f"MATCH {F}-[e:{mal_match.CONCERNS}]->{V} WHERE v.data.vuln_id = \"{MAL}\" RETURN f.entity_id AS f") == 1
    assert _count(f"MATCH {S}-[e:{mal_match.PERFORMS}]->{R} RETURN r.entity_id AS r") == 1

    second = _run(home, LATER)
    assert (second.matched, second.opened, second.unchanged, second.vulnerabilities_created) == (1, 0, 1, 0)
    assert _count(f"MATCH {S}-[e:{mal_match.PERFORMS}]->{R} RETURN r.entity_id AS r") == 2
    assert _count(f"MATCH {R}-[e:{mal_match.REPORTS}]->{F} RETURN r.entity_id AS r") == 2
    assert _count(f"MATCH {S} RETURN s.entity_id AS s") == 1

    hold(home, "PyPI", {f"{MAL}.json": mal_record(withdrawn=LATER)}, build="20261021T000000")
    third = _run(home, LATER)
    assert (third.matched, third.withdrawn) == (0, 1)
    assert _findings() == {"evil-pkg": ("withdrawn", "not_returned", "2026-12-31")}

    hold(home, "PyPI", {f"{MAL}.json": mal_record()}, build="20261022T000000")
    fourth = _run(home, LATER)
    assert (fourth.opened, fourth.vulnerabilities_created) == (1, 0)
    assert _findings() == {"evil-pkg": ("open", None, "2026-12-31")}
    assert _count(f"MATCH {P}-[e:{mal_match.CARRIES}]->{F} RETURN f.entity_id AS f") == 1


@real_grid
@pytest.mark.spec("req-vuln-mosaic-mal-match-3")
def test_a_copy_with_a_record_that_cannot_be_read_closes_nothing(home) -> None:  # type: ignore[no-untyped-def]
    hold(home, "PyPI", {f"{MAL}.json": mal_record()})
    _installed("evil-pkg", "1.0.0")
    _run(home, NOW)
    hold(home, "PyPI", {f"{MAL}.json": mal_record(), "MAL-2023-2.json": "{not json"}, build="20261021T000000")
    again = _run(home, LATER)
    assert (again.withdrawn, again.outcome, again.unchanged) == (0, "partial", 1)
    assert _findings() == {"evil-pkg": ("open", None, "2026-12-31")}


@real_grid
@pytest.mark.spec("req-vuln-mosaic-mal-match-3")
def test_a_held_copy_with_no_record_at_all_closes_nothing_and_the_run_is_partial(home) -> None:  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.tests.conftest import run_settings

    from tap_grid.gryphon import execute_gryphon_raw

    hold(home, "PyPI", {f"{MAL}.json": mal_record()})
    _installed("evil-pkg", "1.0.0")
    _run(home, NOW)
    hold(home, "PyPI", {"PYSEC-2023-1.json": {"id": "PYSEC-2023-1"}}, build="20261021T000000")  # a copy that lost them all
    out, progress = _stage(run_settings(ON), home, execute_gryphon_raw)
    assert progress.counts["malicious_packages.empty_copy"] == 1 and progress.counts["malicious_packages.withdrawn"] == 0
    assert any("no malicious-package record at all" in str(p) and "pypi: 1 open finding(s)" in str(p) for p in out.problems)
    again = _run(home, LATER)
    assert (again.withdrawn, again.not_closed, again.outcome, again.empty) == (0, 1, "partial", {"pypi": 1})
    assert _findings() == {"evil-pkg": ("open", None, "2026-12-31")}


@real_grid
@pytest.mark.spec("req-vuln-mosaic-mal-match-3")
def test_a_copy_the_osv_source_is_not_on_for_is_not_read_and_closes_nothing(home) -> None:  # type: ignore[no-untyped-def]
    from tap_grid.gryphon import execute_gryphon_raw

    hold(home, "PyPI", {f"{MAL}.json": mal_record()})
    _installed("evil-pkg", "1.0.0")
    assert _run(home, NOW).opened == 1
    # The same copy is still on disk, and now says nothing of the package; the osv source no longer lists PyPI.
    hold(home, "PyPI", {"MAL-2023-9.json": mal_record("MAL-2023-9", affected=[{"package": {"ecosystem": "PyPI", "name": "other"}, "versions": ["1"]}])}, build="20261021T000000")
    for sources in ({"osv": {"enabled": False, "ecosystems": ["PyPI"]}}, {"osv": {"enabled": True, "ecosystems": ["npm"]}}):
        out, progress = _stage(run_settings({"grid": {"package_matching": {"enabled": True}}, "sources": sources}), home, execute_gryphon_raw)
        counts = progress.counts
        assert (counts["malicious_packages.not_compared"], counts["malicious_packages.withdrawn"], counts["malicious_packages.matched"]) == (1, 0, 0), sources
        assert any("osv source is off or does not list them" in str(p) and "pypi: 1 package(s)" in str(p) for p in out.problems)
    assert mal_match.read_held(home, {"pypi": {"evil-pkg"}}, ()).not_held == {"pypi"}


@pytest.mark.spec("req-vuln-mosaic-mal-match-5")
def test_matching_on_with_the_grid_read_or_write_off_is_refused() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import grid_problem
    from tap_plugin.vuln_mosaic.tests.conftest import GRID_ON

    on = {**GRID_ON, "grid_package_matching_enabled": True}
    assert grid_problem(on) is None and grid_problem({**GRID_ON, "grid_enrich_enabled": False}) is None
    assert "grid_package_matching_enabled is true while" in grid_problem({**on, "grid_enrich_enabled": False})
    assert "grid_package_matching_enabled is true while" in grid_problem({**on, "grid_enabled": False, "grid_enrich_enabled": False})


@real_grid
@pytest.mark.spec("req-vuln-mosaic-mal-match-2")
def test_a_record_with_no_details_and_no_summary_still_lands_and_withdraws(home) -> None:  # type: ignore[no-untyped-def]
    bare = {"id": MAL, "affected": [{"package": {"ecosystem": "PyPI", "name": "evil-pkg"}, "versions": ["1.0.0"]}]}
    hold(home, "PyPI", {f"{MAL}.json": bare})
    _installed("evil-pkg", "1.0.0")
    assert _run(home, NOW).opened == 1 and [v[0] for v in _findings().values()] == ["open"]
    hold(home, "PyPI", {"MAL-2023-9.json": mal_record("MAL-2023-9", affected=[{"package": {"ecosystem": "PyPI", "name": "other"}, "versions": ["1"]}])}, build="20261021T000000")
    assert _run(home, LATER).withdrawn == 1 and [v[0] for v in _findings().values()] == ["withdrawn"]


def test_a_key_that_is_not_this_scanners_is_never_read_as_one() -> None:
    assert mal_match.key_parts(json.dumps([MAL, mal_match.PACKAGE_TYPE, "pypi", "none", "x", "1"])) is not None
    assert mal_match.key_parts(json.dumps([MAL, "other_type", "pypi", "none", "x", "1"])) is None
    assert mal_match.key_parts(json.dumps(["MAL-nope", mal_match.PACKAGE_TYPE, "pypi", "none", "x", "1"])) is None


# -- in the grid write --------------------------------------------------------------------------------------------

ON = {"grid": {"package_matching": {"enabled": True}}, "sources": {"osv": {"enabled": True, "ecosystems": list(ALL)}}}


def _stage(settings: Any, home: Any, execute: Any) -> tuple[Any, Any]:
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite
    from tap_plugin.vuln_mosaic.outcome import EnrichResult
    from tap_plugin.vuln_mosaic.progress import Progress

    out, progress = EnrichResult(), Progress()
    gridwrite._add_malicious_packages(settings, home, execute, out, progress)
    return out, progress


@pytest.mark.spec("req-vuln-mosaic-mal-match-5")
def test_off_unless_asked_for_and_its_own_scope_when_on(home) -> None:  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import _declared_scopes

    def never(query: str, params: dict[str, Any]) -> dict[str, Any]:
        raise AssertionError("the stage read the grid with its switch off")

    out, progress = _stage(run_settings({}), home, never)
    assert out.batches == [] and not progress.counts
    assert "grid:malicious_packages" not in _declared_scopes(run_settings({}))
    scopes = list(_declared_scopes(run_settings(ON)))
    assert scopes.index("grid:malicious_packages") == scopes.index("grid:statements") - 1


@pytest.mark.spec("req-vuln-mosaic-mal-match-3")
def test_a_grid_that_cannot_be_read_writes_nothing_and_says_so(home) -> None:  # type: ignore[no-untyped-def]
    def broken(query: str, params: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("no grid")

    out, _ = _stage(run_settings(ON), home, broken)
    assert out.batches == [] and out.malicious_packages_not_planned
    assert out.problems == ["malicious packages: nothing was written: RuntimeError: no grid"]


@real_grid
@pytest.mark.spec("req-vuln-mosaic-mal-match-2")
def test_the_grid_write_hands_the_run_to_the_collector_as_its_own_document(home) -> None:  # type: ignore[no-untyped-def]
    from tap_grid.gryphon import execute_gryphon_raw

    hold(home, "PyPI", {f"{MAL}.json": mal_record()})
    _installed("evil-pkg", "1.0.0")
    out, progress = _stage(run_settings(ON), home, execute_gryphon_raw)
    ((label, claims),) = out.batches
    assert label == "malicious_packages" and len(claims) == 1
    assert progress.counts["malicious_packages.matched"] == 1 and progress.counts["malicious_packages.opened"] == 1
