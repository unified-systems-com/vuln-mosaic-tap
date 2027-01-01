"""What a refresh is doing while it does it (req-vuln-mosaic-refresh-progress).

Django-free, so the sources, the grid write and the tests share it. Everything goes through core's existing channels
(tap 0.7.1, the plugin's floor), and none is invented here:

- **Run progress** (req-tap-cares-run-progress): each phase is a declared scope, given its terminal status the
  moment it finishes, and every count is set on the report as the work happens. Core publishes progress on each
  ``scope_done`` and ``count`` call, so the run page sees it mid-run. Progress is advisory; the sealed report stays
  the record.
- **Report diagnostics** (req-tap-cares-run-diagnostics): ``info`` / ``warn`` / ``error`` with the calling site's
  token, a ``message_code`` and ``message_data``.
- **The log stream** (req-tap-logging-message-object): the same message, code and data on the ephemeral log, as it
  happens. The log record's ``site`` is this module's forwarding call, one per level; the report entry carries the
  originating site.

Every phase's wall time is a count, ``<phase>.elapsed_ms``, set when the phase ends, so the in-flight counts read
as a checklist of the phases finished so far. No message carries a secret: the sources use no credential, and
what they say is public (feed URLs, CVE ids, HTTP statuses, digests' verdicts).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from typing import Any, Protocol

logger = logging.getLogger(__name__)

_SITE_PHASE_STARTED = "5cb7"
_SITE_PHASE_FINISHED = "807a"
_SITE_PHASE_NOT_COMPLETE = "8ca1"

COMPLETE = "complete"
PARTIAL = "partial"
FAILED = "failed"
NOT_ATTEMPTED = "not_attempted"

# The phases, in run order. Each is a scope named "<kind>:<key>"; the collector declares the ones a run will do.
GRID_READ = "grid:read_ids"
GRID_ENRICH = "grid:enrich"
RETIRE_ALAS = "grid:retire_alas"
CSAF_PLAN = "grid:csaf_vex_plan"
#: The distribution trackers' plans (req-vuln-mosaic-distro-tracker), one scope each.
TRACKER_PLANS = {
    "ubuntu_cve_tracker": "grid:ubuntu_cve_tracker_plan",
    "debian_security_tracker": "grid:debian_security_tracker_plan",
}
#: The opt-in package-matching stage (req-vuln-mosaic-source-links).
SOURCE_LINKS = "grid:source_links"
MALICIOUS_PACKAGES = "grid:malicious_packages"
STATEMENTS = "grid:statements"


def source_phase(name: str) -> str:
    return f"source:{name}"


class Report(Protocol):
    """The slice of tap_cares' RunReport this module uses."""

    def info(self, site: str, message_code: str, message: str, *, message_data: Mapping[str, Any] | None = None) -> None: ...
    def warn(self, site: str, message_code: str, message: str, *, message_data: Mapping[str, Any] | None = None) -> None: ...
    def error(self, site: str, message_code: str, message: str, *, message_data: Mapping[str, Any] | None = None) -> None: ...
    def count(self, label: str, value: int) -> None: ...
    def scope_done(self, scope: Any, status: str, *, reason: str = "", message: str = "") -> None: ...


class Progress:
    """Where a refresh says what it is doing. With no report (the command line, most tests) it only logs.

    ``scopes`` maps each declared phase name to the Scope object the collector declared for it; a phase not in it
    is still timed, counted and logged, but has no scope to finish."""

    def __init__(
        self,
        report: Report | None = None,
        scopes: Mapping[str, Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._report = report
        self._scopes = dict(scopes or {})
        self._clock = clock
        self._started: dict[str, float] = {}
        self._done: dict[str, str] = {}
        self.counts: dict[str, int] = {}

    # -- phases --------------------------------------------------------------

    def begin(self, phase: str, message: str, data: Mapping[str, Any] | None = None) -> None:
        self._started[phase] = self._clock()
        self.info(_SITE_PHASE_STARTED, "PHASE_STARTED", message, {"phase": phase, **(data or {})})

    def end(self, phase: str, status: str = COMPLETE, *, reason: str = "", message: str = "") -> None:
        """The phase's terminal status: its scope is finished now, not at the end of the run. Once per phase."""
        if phase in self._done:
            return
        self._done[phase] = status
        started = self._started.get(phase)
        data: dict[str, Any] = {"phase": phase, "status": status}
        if started is not None:
            elapsed = max(0, int((self._clock() - started) * 1000))
            data["elapsed_ms"] = elapsed
            self.set(f"{phase}.elapsed_ms", elapsed)
        if reason:
            data["reason"] = reason
        scope = self._scopes.get(phase)
        if scope is not None and self._report is not None:
            self._report.scope_done(scope, status, reason=reason, message=message[:400])
        took = f" in {data['elapsed_ms'] / 1000:.1f} s" if "elapsed_ms" in data else ""
        text = f"{phase}: {status}{f' ({reason})' if reason else ''}{took}"
        if message:
            text += f": {message}"
        if status == COMPLETE:
            self.info(_SITE_PHASE_FINISHED, "PHASE_FINISHED", text[:500], data)
        else:
            self.warn(_SITE_PHASE_NOT_COMPLETE, "PHASE_NOT_COMPLETE", text[:500], data)

    def done(self, phase: str) -> bool:
        return phase in self._done

    def finish_remaining(self, reason: str) -> None:
        """Every declared phase without a terminal status gets one: ``failed`` if it began, ``not_attempted`` if not.
        Called when the run stops early, so no declared scope is left unreported."""
        for phase in self._scopes:
            if phase not in self._done:
                self.end(phase, FAILED if phase in self._started else NOT_ATTEMPTED, reason=reason)

    # -- counts --------------------------------------------------------------

    def set(self, label: str, value: int) -> None:
        self.counts[label] = value
        if self._report is not None:
            self._report.count(label, value)

    def add(self, label: str, n: int = 1) -> None:
        self.set(label, self.counts.get(label, 0) + n)

    # -- messages ------------------------------------------------------------

    def info(self, site: str, code: str, message: str, data: Mapping[str, Any] | None = None) -> None:
        payload = dict(data or {})
        if self._report is not None:
            self._report.info(site, code, message, message_data=payload)
        text, extra = _for_log(code, message, payload)
        logger.info("[0555] %s", text, extra=extra)

    def warn(self, site: str, code: str, message: str, data: Mapping[str, Any] | None = None) -> None:
        payload = dict(data or {})
        if self._report is not None:
            self._report.warn(site, code, message, message_data=payload)
        text, extra = _for_log(code, message, payload)
        logger.warning("[2bf4] %s", text, extra=extra)

    def error(self, site: str, code: str, message: str, data: Mapping[str, Any] | None = None) -> None:
        payload = dict(data or {})
        if self._report is not None:
            self._report.error(site, code, message, message_data=payload)
        text, extra = _for_log(code, message, payload)
        logger.error("[43e4] %s", text, extra=extra)


def _for_log(code: str, message: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The message and its data, redacted before any log handler sees them (req-tap-logging-message-object-5).

    The report is sanitized at its seal and its progress as it is published; the log copy leaves at once, so it is
    put through the same sanitizer here: key-name redaction, then the loaded-secret masker. Core's scrubbing
    formatter masks the rendered line too, but not ``message_data``, which a structured sink would serialize."""
    try:
        from tap_cares.run_report import sanitize
    except ImportError:  # no TAP core in this process (the plugin's own tooling): nothing loaded to mask
        return message, {"message_code": code, "message_data": payload}
    cleaned = sanitize({"message": message, "message_data": payload})
    return cleaned["message"], {"message_code": code, "message_data": cleaned["message_data"]}


__all__ = [
    "COMPLETE",
    "CSAF_PLAN",
    "FAILED",
    "GRID_ENRICH",
    "GRID_READ",
    "MALICIOUS_PACKAGES",
    "NOT_ATTEMPTED",
    "PARTIAL",
    "RETIRE_ALAS",
    "SOURCE_LINKS",
    "STATEMENTS",
    "Progress",
    "source_phase",
]
