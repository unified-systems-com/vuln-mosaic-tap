"""Shared fixtures: real records, a local upstream git repository, and a network block.

Every test runs with outbound sockets blocked (req-vuln-mosaic-corpus-2). Git fixtures use a
``file://`` remote, which is a local transport and needs no network.
"""

from __future__ import annotations

import faulthandler
import io
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tap_plugin.vuln_mosaic.fetch import Fetcher
from tap_plugin.vuln_mosaic.gitops import Git
from tap_plugin.vuln_mosaic.ids import record_path
from tap_plugin.vuln_mosaic.outcome import RunContext
from tap_plugin.vuln_mosaic.settings import SOURCES, TRACKERS, GridSettings, Settings, RUN_POLICY_FILE, combine, parse_file, parse_policy, policy_text

CORPUS = Path(__file__).parent / "corpus"
PUBLISHED_SSVC = "CVE-2022-0001"  # CISA-ADP container with SSVC
CNA_ONLY = "CVE-2022-0179"  # CNA CVSS, no CISA-ADP
REJECTED = "CVE-2022-0303"
NO_ADP_NO_CPE = "CVE-2022-0382"
LOG4SHELL = "CVE-2021-44228"

VULNERABILITY_TYPE = "compliance_core__compliance_vulnerability"


#: The sources these tests run with where a test names none: this helper's choice, not a default of the plugin.
TEST_ENABLED = ("cvelist", "kev", "epss")
TEST_RUN_CONFIGURATION = "00000000-0000-4000-8000-00000000c0f6"


def sources_config(sources: Mapping[str, object] | None = None) -> dict[str, dict[str, object]]:
    """The run configuration's ``sources`` object, every key stated, from the few a test names. ``feeds`` is the
    settings file's and is not part of it."""
    out: dict[str, dict[str, object]] = {}
    for name in SOURCES:
        said = dict((sources or {}).get(name) or {})  # type: ignore[call-overload]
        said.pop("feeds", None)
        entry: dict[str, object] = {"enabled": name in TEST_ENABLED, "max_age_days": 3}
        if name == "cvelist":
            entry["mode"] = "wanted"
        if name == "osv":
            entry["ecosystems"] = []
        if name in TRACKERS:
            entry["releases"] = []
        entry.update(said)
        out[name] = entry
    unknown = set(sources or {}) - set(SOURCES)
    if unknown:
        out.update({name: dict((sources or {})[name]) for name in unknown})  # type: ignore[call-overload]
    return out


def file_part(data: Mapping[str, object] | None = None) -> dict[str, object]:
    """What of a test's settings belongs in settings.json: the feeds, the mirrors and ``immediate_fetch``."""
    rest = {key: value for key, value in (data or {}).items() if key not in ("sources", "grid")}
    feeds = (((data or {}).get("sources") or {}).get("csaf_vex") or {}).get("feeds")  # type: ignore[union-attr]
    if feeds is not None:
        rest["sources"] = {"csaf_vex": {"feeds": feeds}}
    return rest


def write_run_policy(home: Path, sources: Mapping[str, object] | None = None) -> None:
    """Leave the policy file a collector run would have written, for a test of a caller outside a run."""
    home.mkdir(parents=True, exist_ok=True)
    (home / RUN_POLICY_FILE).write_text(policy_text(sources_config(sources), TEST_RUN_CONFIGURATION, "2026-01-01T00:00:00+00:00"))


def run_settings(data: Mapping[str, object] | None = None) -> Settings:
    """Settings as a collector run holds them: the settings file's locations, the run configuration's sources
    (``sources_config`` fills what a test leaves out), plus the run configuration's grid choices.

    The settings file refuses a ``grid`` key (req-vuln-mosaic-enrich-23), so a test's ``grid`` key here stands for the
    run configuration: ``enabled``, ``vulnerability_types`` and ``enrich.enabled``. A test that leaves ``enabled`` out
    reads compliance_core's vulnerability type, and one that leaves ``enrich`` out writes exactly when it reads; that is
    this helper's choice for the tests, not a default of the plugin."""
    rest = dict(data or {})
    grid = rest.pop("grid", None) or {}
    assert isinstance(grid, Mapping)
    enrich = grid.get("enrich") or {}
    assert isinstance(enrich, Mapping)
    types = grid.get("vulnerability_types", (VULNERABILITY_TYPE,))
    assert isinstance(types, list | tuple)
    chosen = GridSettings(
        enabled=bool(grid.get("enabled", True)),
        vulnerability_types=tuple(types),
        enrich=bool(enrich.get("enabled", grid.get("enabled", True))),
        package_matching=bool((grid.get("package_matching") or {}).get("enabled", False)),  # type: ignore[union-attr]
    )
    try:
        file = parse_file(file_part(rest))
        policy = parse_policy(sources_config(rest.get("sources")))  # type: ignore[arg-type]
    except AttributeError as exc:  # a test's deliberately malformed value: the schema names it
        raise AssertionError(f"malformed test settings: {exc}") from None
    return replace(combine(file, policy, TEST_RUN_CONFIGURATION), grid=chosen)


def grid_config(grid: Mapping[str, object] | None = None) -> dict[str, object]:
    """The run configuration's three grid fields, from a test's ``grid`` choices as ``run_settings`` reads them."""
    chosen = run_settings({"grid": grid or {}}).grid
    assert chosen is not None
    return {
        "grid_enabled": chosen.enabled,
        "grid_vulnerability_types": list(chosen.vulnerability_types),
        "grid_enrich_enabled": chosen.enrich,
    }


#: The grid read and write both on, for compliance_core's vulnerability type: what most configuration tests state.
#: A whole run configuration's grid and sources fields, as most tests want them.
GRID_ON = {**grid_config(), "sources": sources_config()}


@pytest.fixture(autouse=True)
def grift_header_without_a_grid(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Core's GRIFT header reads the grid's type versions, so a test with no database gets a stand-in for it. A test
    marked ``django_db`` builds the real header and lands the real document."""
    if request.node.get_closest_marker("django_db") is None:
        from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

        monkeypatch.setattr(gridwrite, "_header", lambda doc: {"stand_in": "no grid in this test"})



def as_submit(batch: Callable[..., object]) -> Callable[[dict[str, object]], object]:
    """A stand-in grid's ``batch(ops)`` as the write's ``submit(document)``.

    It reads the GRIFT document the write built the way core would: one batch, nothing in ``nodes`` or ``edges``, an
    ``updates`` section with both knobs, a record per patch. Each record becomes an op (``target``, ``payload``,
    ``entity_expected_version``, ``entity_type``) for the stand-in, and a refused op comes back as core's issue does,
    naming the entity. What core itself does with such a document is the real-grid tests' to show."""
    from types import SimpleNamespace

    def submit(document: dict[str, object]) -> object:
        assert set(document) == {"metadata", "_reserved", "batches"}
        (container,) = document["batches"]  # type: ignore[misc]
        assert container["nodes"] == [] and container["edges"] == []
        assert container["batch_node"]["source"] == "tap_plugin.vuln_mosaic" and container["batch_node"]["name"]
        updates = container["updates"]
        assert (updates["on_missing"], updates["on_other_source"], updates["edges"]) == ("warn", "overwrite", [])
        ops = []
        for record in updates["nodes"]:
            assert set(record) == {"entity", "node"} and record["entity"]["dimensions"] == {}
            entity = record["entity"]
            ops.append(
                SimpleNamespace(
                    verb="update",
                    target=entity["entity_id"],
                    payload=record["node"],
                    entity_expected_version=entity["entity_expected_version"],
                    entity_type=entity["entity_type"],
                )
            )
        result = batch(ops)
        errors = []
        if not result.success:  # type: ignore[attr-defined]
            for op, one in zip(ops, result.results, strict=True):  # type: ignore[attr-defined]
                if not one.success:
                    text = "; ".join(str(e.message) for e in one.errors) or "refused"
                    errors.append(SimpleNamespace(code="entity_version_conflict", message=text, entity_id=op.target))
        gone = [SimpleNamespace(code="update_target_missing_warned", message="gone", entity_id=e) for e in getattr(result, "gone", ())]
        return SimpleNamespace(success=not errors, errors=errors, warnings=gone)

    return submit


def corpus(cve_id: str) -> bytes:
    return (CORPUS / f"{cve_id}.json").read_bytes()


_CURRENT: dict[str, str] = {"test": "(none started: collection or setup)"}
WATCHDOG_SECONDS = 420


def pytest_configure(config: pytest.Config) -> None:
    """A watchdog for the whole run. If it passes WATCHDOG_SECONDS, print which test was running
    and every thread's stack to the REAL stderr (capture suspended) and exit non-zero, so a stalled
    CI job leaves a readable log instead of sitting until the runner's time limit."""

    def watch() -> None:
        time.sleep(WATCHDOG_SECONDS)
        manager = config.pluginmanager.getplugin("capturemanager")
        if manager is not None:
            manager.suspend_global_capture(in_=False)
        sys.__stderr__.write(f"\nvuln_mosaic watchdog: run exceeded {WATCHDOG_SECONDS}s; current test: {_CURRENT['test']}\n")
        sys.__stderr__.flush()
        faulthandler.dump_traceback(file=sys.__stderr__, all_threads=True)
        os._exit(2)

    threading.Thread(target=watch, daemon=True, name="vuln-mosaic-watchdog").start()


def pytest_runtest_logstart(nodeid: str, location: object) -> None:
    _CURRENT["test"] = nodeid


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("network access attempted in a test")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    return tmp_path / "home"


@pytest.fixture
def data_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings) -> Path:  # type: ignore[no-untyped-def]
    """This plugin's data directory on a temporary plugin data volume, as core's accessor hands it out.

    For the tests that reach the directory the way the running plugin does, with no ``home`` argument. Core's root
    is an ordinary setting, overridden here with a temporary directory, and the device comparison in the mount test
    is the one seam a test replaces (tap's spec-tap-plugin-data-directory.md, "The Accessor"): a temporary directory
    is on the same device as ``/`` and would otherwise read as unmounted. The accessor creates nothing, so the
    directory is made here the way boot provisions it, mode 0700.
    """
    from tap import volume_mount

    from tap_plugin.vuln_mosaic.home import SLUG

    root = tmp_path / "plugin-data"
    directory = root / SLUG
    directory.mkdir(parents=True, mode=0o700)
    settings.TAP_PLUGIN_DATA_ROOT = str(root)
    monkeypatch.setattr(volume_mount, "root_device", lambda: -1)
    return directory.resolve()


@pytest.fixture
def clock() -> Callable[[], datetime]:
    return lambda: datetime(2026, 10, 19, 12, 0, tzinfo=UTC)


class Upstream:
    """A local stand-in for cvelistV5: a git repository whose records the test edits."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.url = f"file://{path}"
        path.mkdir(parents=True)
        self._git("init", "-q", "-b", "main")
        for key, value in (("uploadpack.allowFilter", "true"), ("uploadpack.allowAnySHA1InWant", "true"),
                           ("user.name", "t"), ("user.email", "t@example.com"), ("commit.gpgsign", "false")):
            self._git("config", key, value)

    def _git(self, *args: str) -> str:
        return subprocess.run(["git", "-C", str(self.path), *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, changes: Mapping[str, bytes | None], message: str = "c") -> str:
        for rel, data in changes.items():
            target = self.path / rel
            if data is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        self._git("add", "-A")
        self._git("commit", "-q", "--allow-empty", "-m", message)
        return self._git("rev-parse", "HEAD")

    def put_record(self, cve_id: str, data: bytes | None) -> dict[str, bytes | None]:
        return {record_path(cve_id): data}


@pytest.fixture
def upstream(tmp_path: Path) -> Upstream:
    return Upstream(tmp_path / "upstream")


def make_context(home: Path, upstream: Upstream | None, clock: Callable[[], datetime], settings: Settings | None = None,
                 fetcher: Callable[[frozenset[str]], Fetcher] | None = None,
                 ghsa_upstream: Upstream | None = None) -> RunContext:
    def git_factory(repo: Path, h: Path, remote: str | None = None) -> Git:
        # A source that names a remote (ghsa) gets its own local upstream; cvelist names none.
        chosen = ghsa_upstream if remote is not None else upstream
        assert chosen is not None
        return Git(repo, h, remote=chosen.url, allow_protocol="file")

    def no_fetcher(_hosts: frozenset[str]) -> Fetcher:
        raise AssertionError("unexpected HTTP fetch")

    # One tracker file at a time: this helper's choice for the tests, not a default of the plugin (Q485).
    return RunContext(home, settings or run_settings({}), clock, fetcher or no_fetcher, git_factory, ubuntu_max_concurrent_requests=1)


class FakeResponse(io.BytesIO):
    def __init__(self, body: bytes, headers: Mapping[str, str] | None = None, url: str = "https://x/") -> None:
        super().__init__(body)
        self.headers = dict(headers or {})
        self.url = url


class FakeOpener:
    """Serves canned bodies by URL; raises HTTPError for a status mapping."""

    def __init__(self, routes: Mapping[str, tuple[bytes, Mapping[str, str]] | int]) -> None:
        self.routes, self.requests = dict(routes), []

    def open(self, request, timeout):  # type: ignore[no-untyped-def]
        self.requests.append((request.full_url, dict(request.header_items())))
        route = self.routes[request.full_url]
        if isinstance(route, int):
            raise urllib.error.HTTPError(request.full_url, route, "status", {}, None)  # type: ignore[arg-type]
        body, headers = route
        return FakeResponse(body, headers, request.full_url)


def fetcher_for(opener: FakeOpener) -> Callable[[frozenset[str]], Fetcher]:
    return lambda hosts: Fetcher(hosts, opener)
