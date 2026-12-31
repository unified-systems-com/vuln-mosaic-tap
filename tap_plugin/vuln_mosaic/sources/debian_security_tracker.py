"""The Debian security tracker's JSON as one whole file (req-vuln-mosaic-distro-tracker).

Debian publishes no per-CVE machine-readable status: the tracker's per-CVE and per-package pages are HTML, and
the one feed that keeps ``postponed``, ``ignored``, ``no-dsa`` and ``undetermined`` is the whole
``/tracker/data/json`` (George, Q365b, 2026-12-28). It is fetched once per run with ``If-Modified-Since`` (the
tracker sends ``Last-Modified`` and answers 304 when nothing changed; it sends no ETag), asking for gzip, and kept
as received by staged swap, the whole-file sources' pattern (req-vuln-mosaic-store). Only the CVEs the grid holds,
on the listed releases, are planned from it (``vex_distro``).

The download is refused past ``MAX_DOWNLOAD_BYTES`` and the parse past ``MAX_EXPANDED_BYTES`` (Q366b); either
refusal, and any change of shape, leaves the held build serving. Off by default; no rate limit or data licence is
published (Q366d).
"""

from __future__ import annotations

import json
from email.utils import parsedate_to_datetime

from tap_plugin.vuln_mosaic import files
from tap_plugin.vuln_mosaic.fetch import FetchError
from tap_plugin.vuln_mosaic.outcome import RunContext, SourceOutcome
from tap_plugin.vuln_mosaic.staleness import DatasetFacts, is_stale, to_iso
from tap_plugin.vuln_mosaic.tracker_debian import MAX_DOWNLOAD_BYTES, read_tracker

SOURCE = "debian_security_tracker"
URL = "https://security-tracker.debian.org/tracker/data/json"
HOSTS = frozenset({"security-tracker.debian.org"})
ARTIFACT = "tracker.json.gz"
VALIDATORS = "validators.json"

_SITE_UNCHANGED = "6b0f"
_SITE_PUBLISHED = "d7a3"


def refresh(ctx: RunContext) -> SourceOutcome:
    cfg = ctx.settings.sources[SOURCE]
    outcome = SourceOutcome(SOURCE)
    if ctx.settings.mirror.get(SOURCE):
        outcome.ok, outcome.error = False, "a Debian security tracker mirror import is not implemented"
        return outcome
    now = to_iso(ctx.now())
    held = _validators(ctx)
    headers = {"Accept-Encoding": "gzip"}
    if held.get("last_modified") and files.current_build(ctx.home, SOURCE) is not None:
        headers["If-Modified-Since"] = held["last_modified"]
    with files.stage(ctx.home) as staging:
        target = staging / ARTIFACT
        try:
            got = ctx.fetcher_factory(HOSTS).download(URL, target, max_bytes=MAX_DOWNLOAD_BYTES, timeout=600, headers=headers)
        except FetchError as exc:
            if exc.status == 304:
                files.touch_checked(ctx.home, SOURCE, now)
                outcome.counts["unchanged"] = 1
                ctx.progress.info(_SITE_UNCHANGED, "DEBIAN_TRACKER_UNCHANGED", f"{SOURCE}: unchanged upstream (HTTP 304)")
            else:
                outcome.ok, outcome.error = False, str(exc)[:400]
            return _finish(ctx, outcome, cfg.max_age_days)
        encoding = (got.headers.get("content-encoding") or "").lower()
        if encoding not in ("", "gzip"):
            outcome.ok, outcome.error = False, f"served with content-encoding {encoding!r}, which is not read"
            return _finish(ctx, outcome, cfg.max_age_days)
        with open(target, "rb") as stream:
            # Every entry's shape is checked and none is kept. Raises IntegrityError: the held build keeps serving.
            read = read_tracker(stream, (), ())
        packages, ids = read.packages, read.ids
        lm = got.headers.get("last-modified")
        (staging / VALIDATORS).write_text(json.dumps({"last_modified": lm} if lm else {}))
        as_of = to_iso(parsedate_to_datetime(lm)) if lm else now
        facts = DatasetFacts(as_of=as_of, checked_at=now, source_version=lm or got.sha256[:16], fetched_at=now)
        files.publish(ctx.home, SOURCE, f"{ctx.now():%Y%m%dT%H%M%S}", staging, facts)
        outcome.counts.update(packages=packages, ids=ids, bytes=got.size)
        ctx.progress.info(_SITE_PUBLISHED, "DEBIAN_TRACKER_PUBLISHED", f"{SOURCE}: {packages} source package(s), {ids} id(s)", {"packages": packages, "ids": ids, "bytes": got.size})
    return _finish(ctx, outcome, cfg.max_age_days)


def _finish(ctx: RunContext, outcome: SourceOutcome, max_age_days: int) -> SourceOutcome:
    outcome.facts = files.read_facts(ctx.home, SOURCE)
    outcome.source_version = outcome.facts.source_version
    outcome.stale = is_stale(outcome.facts.checked_at, max_age_days, ctx.now())
    return outcome


def _validators(ctx: RunContext) -> dict[str, str]:
    path = files.source_dir(ctx.home, SOURCE) / "current" / VALIDATORS
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(value, dict) else {}


__all__ = ["ARTIFACT", "HOSTS", "SOURCE", "URL", "refresh"]
