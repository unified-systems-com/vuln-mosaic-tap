"""Whole-file datasets: staged swap under ``files/<source>/`` (req-vuln-mosaic-store-2).

A new build is assembled in a stage core hands out, ``tap_plugins.data_dir_stage`` (tap's
``req-tap-plugin-datadir-staging``): ``<data dir>/.tap-staging/<id>/``, held under core's lock for the ``with``
block, removed when the block exits however it exits, and swept by core once its holder is gone, so a killed
refresh no longer leaves its download behind. :func:`publish` moves the stage onto ``files/<source>/<build>``
with ``os.replace`` inside that block. Nothing inside a stage block forks without exec: the sources only
download over HTTP and copy files there (core's rule for a held stage).
"""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import BinaryIO

from tap_plugin.vuln_mosaic.home import SLUG
from tap_plugin.vuln_mosaic.settings import RUN_POLICY_FILE
from tap_plugin.vuln_mosaic.staleness import DatasetFacts

KEEP_BUILDS = 2
_BUILD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def source_dir(home: Path, source: str) -> Path:
    # `source` may be "kev", "epss" or "osv/<ecosystem>"; callers validate the ecosystem name.
    base = home / "files"
    path = base.joinpath(*source.split("/"))
    if base.resolve() not in path.resolve().parents:
        raise ValueError(f"source escapes the files directory: {source!r}")
    return path


def _atomic_write_json(path: Path, payload: dict[str, object]) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True))
    os.replace(tmp, path)


class StagingError(RuntimeError):
    """The stage core handed out is not inside ``home``, so a build in it could not be published there."""


@contextmanager
def stage(home: Path) -> Iterator[Path]:
    """An empty stage from core, inside ``home``, for the ``with`` block; the caller fills, validates and publishes it.

    ``home`` must be this plugin's data directory, where core makes the stage: a build is published by renaming the
    stage into ``home/files/``, which has to stay on one filesystem. Any other ``home`` is refused before anything is
    written, never staged somewhere else. Raises ``tap_plugins.PluginDataDirectoryError`` when core cannot hand the
    data directory out.
    """
    from tap_plugins import data_dir_stage

    with data_dir_stage(SLUG) as path:
        if path.resolve().parent.parent != Path(home).resolve():
            raise StagingError(f"core staged in {path.parent}, which is not inside {home}; nothing was staged")
        yield path


class RunPolicyUnwritten(RuntimeError):
    """The policy a run uses could not be put in the data directory, so the run does not start its sources."""


def publish_run_policy(home: Path, text: str) -> None:
    """Put the policy a run uses at ``<home>/run-policy.json``, whole or not at all (req-vuln-mosaic-run-policy-3):
    written in a stage core hands out and sweeps, then renamed over the file, so a killed run leaves no half file
    and no orphan of this plugin's making. Raises ``RunPolicyUnwritten`` when it cannot."""
    from tap_plugins import PluginDataDirectoryError

    try:
        with stage(home) as staging:
            staged = staging / RUN_POLICY_FILE
            staged.write_text(text)
            os.replace(staged, Path(home) / RUN_POLICY_FILE)
    except (OSError, StagingError, PluginDataDirectoryError) as exc:
        raise RunPolicyUnwritten(str(exc)) from exc


def current_build(home: Path, source: str) -> str | None:
    link = source_dir(home, source) / "current"
    if not link.is_symlink():
        return None
    return os.readlink(link)


def publish(home: Path, source: str, build: str, staging: Path, facts: DatasetFacts) -> Path:
    """Move a validated stage into ``<build>`` with ``os.replace`` and atomically repoint ``current``.

    Called inside the :func:`stage` block that made ``staging``. A refusal leaves the stage where it is; the block
    removes it on the way out.
    """
    if not _BUILD_RE.fullmatch(build):
        raise ValueError(f"unsafe build name {build!r}")
    root = source_dir(home, source)
    root.mkdir(parents=True, exist_ok=True)
    target = root / build
    if os.path.lexists(target):
        raise FileExistsError(f"build {build!r} already published")
    _atomic_write_json(staging / "index.json", asdict(facts))
    os.replace(staging, target)
    tmp = root / f".current.{os.getpid()}.tmp"
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    os.symlink(build, tmp)
    os.replace(tmp, root / "current")
    _atomic_write_json(root / "checked.json", {"build": build, "checked_at": facts.checked_at})
    _prune(root, keep=build)
    return target


def _prune(root: Path, keep: str) -> None:
    builds = sorted(
        (p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".") and not p.is_symlink()),
        key=lambda p: p.stat().st_mtime_ns,
        reverse=True,
    )
    survivors = {p.name for p in builds[:KEEP_BUILDS]} | {keep}
    for build in builds:
        if build.name not in survivors:
            shutil.rmtree(build, ignore_errors=True)


def touch_checked(home: Path, source: str, checked_at: str) -> None:
    """An unchanged source: advance ``checked_at`` only (req-vuln-mosaic-staleness-2)."""
    root = source_dir(home, source)
    build = current_build(home, source)
    if build is None:
        raise FileNotFoundError(f"no current build for {source!r}")
    _atomic_write_json(root / "checked.json", {"build": build, "checked_at": checked_at})


def read_facts(home: Path, source: str) -> DatasetFacts:
    """The facts of the current build, with ``checked_at`` from the overlay; empty when absent."""
    root = source_dir(home, source)
    build = current_build(home, source)
    if build is None:
        return DatasetFacts()
    try:
        facts = json.loads((root / build / "index.json").read_text())
    except (OSError, ValueError):
        return DatasetFacts()
    try:
        overlay = json.loads((root / "checked.json").read_text())
    except (OSError, ValueError):
        overlay = {}
    if overlay.get("build") == build and isinstance(overlay.get("checked_at"), str):
        facts["checked_at"] = overlay["checked_at"]
    return DatasetFacts(**{k: facts.get(k) for k in ("as_of", "checked_at", "source_version", "fetched_at")})


def open_current(home: Path, source: str, artifact: str) -> BinaryIO:
    """Open the current build's artifact and return the descriptor-holding file object.

    The caller reads through the returned file, so a later publication that prunes the build
    cannot take it away mid-read; the path is never resolved a second time.
    """
    root = source_dir(home, source)
    build = current_build(home, source)
    if build is None:
        raise FileNotFoundError(f"no current build for {source!r}")
    return open(root / build / artifact, "rb")
