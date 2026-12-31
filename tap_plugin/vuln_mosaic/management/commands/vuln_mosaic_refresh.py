"""Run one refresh now, in this process (req-vuln-mosaic-refresh): manage.py vuln_mosaic_refresh.

This refreshes the local copies only: it reads no grid and writes none. The scheduled collector is the path
that does both, so a source that works only from the grid's vulnerability ids (csaf_vex, ubuntu_cve_tracker)
fetches nothing here, and the command says so by name and does not end clean (VM-23). It is for priming a stack
after writing a wanted file. It takes the same writer lock, so it refuses while a scheduled run holds it.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from tap_plugin.vuln_mosaic.locking import LockBusy
from tap_plugin.vuln_mosaic.refresh import run_refresh
from tap_plugin.vuln_mosaic.settings import NoRunPolicy, SettingsError

from tap_plugins import PluginDataDirectoryError


class Command(BaseCommand):
    help = (
        "Refresh the local copies of every vuln_mosaic source the last collector run had enabled, once, and print each "
        "source's outcome. It has no run configuration of its own: it uses the policy that run wrote to the plugin data "
        "directory, and refuses to run when no run has written one. "
        "Reads no grid: sources that work from the grid's vulnerability ids are named as not served; "
        "run the vuln_mosaic:refresh collector for those."
    )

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
        except NoRunPolicy as exc:
            raise CommandError(str(exc)) from None
        except SettingsError as exc:
            raise CommandError(f"settings invalid: {exc}") from None
        except LockBusy:
            raise CommandError("another refresh holds the writer lock; try again shortly") from None
        for outcome in report.outcomes:
            self.stdout.write(outcome.line())
        for note in report.grid_notes():
            self.stdout.write(note)
        for note in report.wanted_problems:
            self.stderr.write(note)
        self.stdout.write(report.summary())
        if not report.clean:
            raise CommandError(report.summary())
