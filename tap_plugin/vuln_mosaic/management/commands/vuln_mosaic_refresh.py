"""Run one refresh now, in this process (req-vuln-mosaic-refresh): manage.py vuln_mosaic_refresh.

The scheduled collector does the same work hourly; this is for priming a stack after writing a wanted
file. It takes the same writer lock, so it refuses while a scheduled run holds it.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from tap_plugin.vuln_mosaic.locking import LockBusy
from tap_plugin.vuln_mosaic.refresh import run_refresh
from tap_plugin.vuln_mosaic.settings import SettingsError

from tap_plugins import PluginDataDirectoryError


class Command(BaseCommand):
    help = "Refresh every enabled vuln_mosaic source once and print each source's outcome."

    def add_arguments(self, parser) -> None:  # type: ignore[no-untyped-def]
        parser.add_argument(
            "--csaf-max-concurrent-requests", type=int, default=None, dest="csaf",
            help="CSAF VEX documents fetched at once (1 or more). Required when the csaf_vex source is enabled: "
            "the scheduled collector takes it from its run configuration, and nothing defaults it.",
        )

    def handle(self, *args, **options) -> None:  # type: ignore[no-untyped-def]
        if options["csaf"] is not None and options["csaf"] < 1:
            raise CommandError("--csaf-max-concurrent-requests must be 1 or more")
        try:
            report = run_refresh(csaf_max_concurrent_requests=options["csaf"])
        except PluginDataDirectoryError as exc:
            raise CommandError(f"the plugin data directory is not available: {exc}") from None
        except SettingsError as exc:
            raise CommandError(f"settings invalid: {exc}") from None
        except LockBusy:
            raise CommandError("another refresh holds the writer lock; try again shortly") from None
        for outcome in report.outcomes:
            self.stdout.write(outcome.line())
        for note in report.wanted_problems:
            self.stderr.write(note)
        self.stdout.write(report.summary())
        if not report.clean:
            raise CommandError(report.summary())
