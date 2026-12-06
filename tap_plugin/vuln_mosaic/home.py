"""Where the stores live (req-vuln-mosaic-data-home, req-vuln-mosaic-settings, req-vuln-mosaic-store).

The directory is core's plugin data directory for this plugin (tap's ``spec-tap-plugin-data-directory.md``): the
manifest declares it in ``[data_directory]``, core creates ``<root>/vuln_mosaic/`` at boot, and this module asks
core's accessor for the path. There is no environment variable and no default path here. An explicit ``home``
argument is kept for the tests and for the Django-free callers that are handed a directory.

The accessor is imported inside the function, so importing this module needs no Django.
"""

from __future__ import annotations

import os
from pathlib import Path

SLUG = "vuln_mosaic"


def resolve_home(home: str | os.PathLike[str] | None = None) -> Path:
    """The explicit ``home`` when one is given; otherwise this plugin's data directory from ``tap_plugins.data_dir``.

    Creates nothing. Without an argument it raises ``tap_plugins.PluginDataDirectoryError`` when core cannot hand
    the directory out (it is not provisioned, or the plugin data volume is missing or fails its mount test).
    """
    if home is not None:
        return Path(home)
    from tap_plugins import data_dir

    return data_dir(SLUG)
