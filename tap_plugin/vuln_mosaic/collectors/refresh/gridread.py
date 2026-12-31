"""Read the vulnerability ids the grid already holds (req-vuln-mosaic-wanted-7).

Read-only: one Gryphon query per configured entity type, paged by id so no type is read in one gulp.
The grid is untrusted input here, so this module only collects strings; ``wanted.ingest_grid``
decides which of them are ids. It needs the ``grid.read`` capability the collector's actor holds.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tap_plugin.vuln_mosaic.ids import validate_grid_id
from tap_plugin.vuln_mosaic.outcome import GridRead
from tap_plugin.vuln_mosaic.settings import Settings, run_grid

PAGE = 2000  # rows per read

Execute = Callable[..., dict[str, Any]]


def _query(entity_type: str, limit: int) -> str:
    # The slug is schema-checked in the run configuration (lowercase, digits, underscores, one `__`); it is query text, not a command.
    return (
        f"MATCH (v:{entity_type}) WHERE v.data.vuln_id > $after "
        "RETURN v.data.vuln_id AS id ORDER BY id ASC LIMIT " + str(limit)
    )


def read_grid_ids(settings: Settings, execute: Execute | None = None) -> GridRead:
    """Every ``vuln_id`` on nodes of the configured types; a type that cannot be read is reported and skipped.

    Read a page at a time with no bound of its own: each type is read until a page comes back short
    (req-vuln-mosaic-wanted-9). The ids are returned as one list, held for the run: about 100 bytes an id, so about
    100 MB at a million distinct ids. A value that is not exactly an id this plugin reads (``ids.validate_grid_id``)
    is dropped here and named (at most twenty)."""
    if execute is None:
        from tap_grid.gryphon import execute_gryphon_raw as execute  # imported late: the refresh core stays Django-free
    result = GridRead()
    seen: set[str] = set()
    refused = 0
    for entity_type in run_grid(settings).vulnerability_types:
        after = ""
        try:
            while True:
                rows = execute(_query(entity_type, PAGE), {"after": after}).get("rows") or []
                values = [r.get("id") for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)]
                for value in values:
                    try:
                        validate_grid_id(value)
                    except ValueError:
                        refused += 1
                        if refused <= 20:
                            result.problems.append(f"grid: not a CVE, GHSA, MAL, GO or ALAS id: {value[:80]!r}")
                        continue
                    if value not in seen:
                        seen.add(value)
                        result.ids.append(value)
                # The two ways a page can fail to say where the next one starts. Neither is a bound: without them a
                # read that is not ordered as asked would be asked for the same page for ever.
                if not values and len(rows) >= PAGE:
                    result.problems.append(f"grid: {entity_type}: a full page held no string vuln_id; stopped reading it")
                elif values and len(rows) >= PAGE and values[-1] <= after:
                    result.problems.append(f"grid: {entity_type}: a page did not advance past {after!r}; stopped reading it")
                if len(rows) < PAGE or not values or values[-1] <= after:
                    break
                after = values[-1]
        except Exception as exc:  # a type that is not installed raises; the other types and the sources go on
            result.problems.append(f"grid: {entity_type}: {type(exc).__name__}: {str(exc)[:160]}")
    if refused > 20:
        result.problems.append(f"grid: {refused - 20} more values were not CVE, GHSA, MAL, GO or ALAS ids")
    return result
