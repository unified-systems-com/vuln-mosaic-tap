"""HTTPS downloads with an allow-list, caps and a timeout (req-vuln-mosaic-integrity-4).

Standard library only: ``urllib`` and ``ssl`` resolve to the image's OpenSSL
(req-vuln-mosaic-fips). TLS verification is the default context and is never disabled.
"""

from __future__ import annotations

import hashlib
import http.client
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from tap_plugin.vuln_mosaic.progress import Progress

DEFAULT_TIMEOUT = 60.0
USER_AGENT = "vuln-mosaic-tap (+https://github.com/unified-systems-com/vuln-mosaic-tap)"


class FetchError(RuntimeError):
    """A download failed or was refused; ``str(exc)`` is the reason."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class TransportError(FetchError):
    """The request never got an answer: a timeout, a refused or reset connection, a TLS or name failure, or a
    connection that broke while the body was read. Raised for all of them alike, wherever in the request it happened,
    so a caller can tell "the network failed this request" from "the server answered no" (``status`` is set then)
    and from a refusal of this module's own (a host off the allow-list, a body over its cap)."""


# What a request raises when the transport fails: before the answer (``open``) or while reading it.
_TRANSPORT_ERRORS = (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException)


class Opener(Protocol):
    def open(self, request: urllib.request.Request, timeout: float) -> Any: ...


class _AllowListRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: frozenset[str]) -> None:
        self._allowed = allowed_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        check_url(newurl, self._allowed)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def check_url(url: str, allowed_hosts: frozenset[str]) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise FetchError(f"refusing non-HTTPS URL {url!r}")
    if parts.hostname not in allowed_hosts:
        raise FetchError(f"host {parts.hostname!r} is not on the allow-list")


@dataclass(frozen=True)
class Downloaded:
    sha256: str
    size: int
    headers: Mapping[str, str]


def default_opener(allowed_hosts: frozenset[str]) -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    # Offer HTTP/1.1 by ALPN, as the standard library's own default context does. A context passed in offers
    # nothing unless told to, and a host that serves several names behind one address answers such a connection
    # HTTP 421 (git.launchpad.net, vuln-mosaic-tap#138). Verification is untouched.
    context.set_alpn_protocols(["http/1.1"])
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _AllowListRedirects(allowed_hosts)
    )


class TooLarge(FetchError):
    """The body is over the caller's size limit. Reading stopped at the limit, so its full size is not known."""


class Fetcher:
    """Fetches from a fixed set of hosts. ``opener`` is injectable so tests use no network."""

    def __init__(self, allowed_hosts: frozenset[str], opener: Opener | None = None) -> None:
        self._allowed = allowed_hosts
        self._opener: Opener = opener if opener is not None else default_opener(allowed_hosts)
        # Set by the refresh (req-vuln-mosaic-refresh-progress): requests, bytes received, failures and wall time
        # become counts under "<label>.http", so a run says how many requests each source made and what they cost.
        self.progress: Progress | None = None
        self.label = "http"

    def _account(self, started: float, received: int, failed: bool) -> None:
        if self.progress is None:
            return
        self.progress.add(f"{self.label}.http.requests")
        if failed:
            self.progress.add(f"{self.label}.http.failed")
        if received:
            self.progress.add(f"{self.label}.http.bytes", received)
        self.progress.add(f"{self.label}.http.ms", max(0, int((time.monotonic() - started) * 1000)))

    def _open(self, url: str, timeout: float, headers: Mapping[str, str] | None) -> Any:
        check_url(url, self._allowed)
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            response = self._opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as exc:
            raise FetchError(f"{url}: HTTP {exc.code}", status=exc.code) from None
        except _TRANSPORT_ERRORS as exc:
            raise TransportError(f"{url}: {getattr(exc, 'reason', exc)}") from None
        final = getattr(response, "url", None) or getattr(response, "geturl", lambda: url)()
        check_url(final, self._allowed)
        return response

    def get_bytes(
        self, url: str, *, max_bytes: int, timeout: float = DEFAULT_TIMEOUT, headers: Mapping[str, str] | None = None
    ) -> tuple[bytes, Mapping[str, str]]:
        started = time.monotonic()
        try:
            response = self._open(url, timeout, headers)
        except FetchError:
            self._account(started, 0, True)
            raise
        body, read_whole = b"", False
        try:
            body = _read(response, max_bytes + 1, url)
            header_map = {k.lower(): v for k, v in response.headers.items()}
            # Inside the accounted block: a body over the cap is a failed request, and is counted as one.
            if len(body) > max_bytes:
                raise TooLarge(f"{url}: body larger than {max_bytes} bytes")
            read_whole = True
        finally:
            response.close()
            self._account(started, len(body), not read_whole)
        return body, header_map

    def download(
        self,
        url: str,
        dest: Path,
        *,
        max_bytes: int,
        timeout: float = DEFAULT_TIMEOUT,
        headers: Mapping[str, str] | None = None,
    ) -> Downloaded:
        """Stream to ``dest`` (created exclusively) with a size cap; the digest is of what was received."""
        started = time.monotonic()
        try:
            response = self._open(url, timeout, headers)
        except FetchError:
            self._account(started, 0, True)
            raise
        digest, size, read_whole = hashlib.sha256(), 0, False
        try:
            header_map = {k.lower(): v for k, v in response.headers.items()}
            declared = header_map.get("content-length")
            if declared is not None and declared.isdigit() and int(declared) > max_bytes:
                raise FetchError(f"{url}: declared length {declared} exceeds {max_bytes}")
            with open(dest, "xb") as out:
                _copy(response, out, digest, max_bytes, url)
                size = out.tell()
            # Inside the accounted block: a body shorter than it declared is a failed request, and is counted as one.
            if declared is not None and declared.isdigit() and int(declared) != size:
                raise FetchError(f"{url}: truncated ({size} of {declared} bytes)")
            read_whole = True
        finally:
            response.close()
            self._account(started, size, not read_whole)
        return Downloaded(digest.hexdigest(), size, header_map)


def _read(response: Any, size: int, url: str) -> bytes:
    """One read of the body. A timeout or broken connection here is the same ``TransportError`` as one before the
    answer, not a bare ``TimeoutError`` (vuln-mosaic-tap#106)."""
    try:
        return response.read(size)
    except _TRANSPORT_ERRORS as exc:
        raise TransportError(f"{url}: {exc} (reading the body)") from None


def _copy(response: Any, out: IO[bytes], digest: Any, max_bytes: int, url: str) -> None:
    total = 0
    while chunk := _read(response, 1 << 20, url):
        total += len(chunk)
        if total > max_bytes:
            raise FetchError(f"{url}: body larger than {max_bytes} bytes")
        digest.update(chunk)
        out.write(chunk)
