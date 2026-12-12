"""git as a hardened subprocess (req-vuln-mosaic-cvelist-5).

Every call is an argument list with no shell, a scrubbed environment, ``https`` only,
``transfer.fsckObjects``, a timeout and an output cap. No grid or record text reaches a command line:
the only variable arguments are object ids and paths this module derived from a validated CVE id.

No call fetches a missing object on demand (``GIT_NO_LAZY_FETCH``, vuln-mosaic-tap#86, VM-7). In a blobless clone a
read that touches a blob git does not hold would otherwise fetch that blob alone, one network round trip per
object, inside one bounded command. Blobs arrive only through the explicit, batched ``prefetch_blobs``; a read
that still meets a missing blob fails loudly instead of fetching it alone.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tap_plugin.vuln_mosaic.progress import Progress

REMOTE = "https://github.com/CVEProject/cvelistV5.git"
BRANCH = "main"
APPLIED_REF = "refs/applied/last"
DEFAULT_TIMEOUT = 600.0
MAX_OUTPUT_BYTES = 256 * 1024 * 1024
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# Object ids per prefetch fetch: George, Q58a (2026-12-12), "raise to 1000", on measurements against GitHub's
# cvelistV5 (2026-12-12, 5,000 wanted ids from a fresh clone): 13.2 s at 200 per fetch, 5.1 s at 1,000, 3.4 s at
# 5,000; GitHub accepted 5,000 object ids in one fetch. 200 was the earlier value.
_BATCH = 1000


class GitError(RuntimeError):
    """A git call failed, timed out or produced too much output."""


STDERR_CAP = 1024 * 1024


def _run_bounded(
    command: list[str], stdin: bytes | None, env: dict[str, str], timeout: float, max_output: int
) -> tuple[int, bytes, bytes, str]:
    """Run a command, reading both streams as they arrive and killing it past a cap or deadline.

    ``subprocess.run(capture_output=True)`` buffers without limit and checks afterwards; this stops
    the process the moment a stream passes its cap, so memory stays bounded by the cap.
    Returns (returncode, stdout, stderr, outcome) with outcome one of ok, timeout, overflow.
    """
    proc = subprocess.Popen(  # noqa: S603 - argument list, no shell
        command,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    buffers = {"out": bytearray(), "err": bytearray()}
    over = threading.Event()

    def pump(stream, key: str, cap: int) -> None:  # type: ignore[no-untyped-def]
        buf = buffers[key]
        while chunk := stream.read(65536):
            buf.extend(chunk)
            if len(buf) > cap:
                over.set()
                proc.kill()
                return

    def feed() -> None:
        try:
            assert proc.stdin is not None and stdin is not None
            proc.stdin.write(stdin)
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                proc.stdin.close()  # type: ignore[union-attr]
            except OSError:
                pass

    threads = [
        threading.Thread(target=pump, args=(proc.stdout, "out", max_output), daemon=True),
        threading.Thread(target=pump, args=(proc.stderr, "err", STDERR_CAP), daemon=True),
    ]
    if stdin is not None:
        threads.append(threading.Thread(target=feed, daemon=True))
    for t in threads:
        t.start()
    outcome = "ok"
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        outcome = "timeout"
    for t in threads:
        t.join(timeout=5)
    proc.wait()
    if over.is_set():
        outcome = "overflow"
    return proc.returncode, bytes(buffers["out"]), bytes(buffers["err"]), outcome


@dataclass(frozen=True)
class Change:
    status: str  # A, M, D, T
    path: str
    new_sha: str | None  # None for deletions


class Git:
    def __init__(
        self,
        repo: Path,
        home: Path,
        *,
        remote: str | None = None,
        allow_protocol: str = "https",
        timeout: float = DEFAULT_TIMEOUT,
        max_output: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self.repo, self.remote = repo, remote or REMOTE
        self._home = home / "git-home"
        self._allow = allow_protocol
        self._timeout, self._max_output = timeout, max_output
        # Set by the refresh (req-vuln-mosaic-refresh-progress): each network or bulk step's calls, objects and
        # wall time become counts under "<label>.git.<step>", so a slow run says which step is slow.
        self.progress: Progress | None = None
        self.label = "git"

    @contextmanager
    def _step(self, step: str, objects: int = 0) -> Iterator[None]:
        started = time.monotonic()
        try:
            yield
        finally:
            if self.progress is not None:
                prefix = f"{self.label}.git.{step}"
                self.progress.add(f"{prefix}.calls")
                if objects:
                    self.progress.add(f"{prefix}.objects", objects)
                self.progress.add(f"{prefix}.ms", max(0, int((time.monotonic() - started) * 1000)))

    def _env(self) -> dict[str, str]:
        self._home.mkdir(parents=True, exist_ok=True)
        return {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self._home),
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": self._allow,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            # Never fetch a missing object one at a time behind a read (VM-7): see the module docstring.
            "GIT_NO_LAZY_FETCH": "1",
            "LC_ALL": "C",
        }

    def run(self, *args: str, stdin: bytes | None = None, check: bool = True) -> bytes:
        command = [
            "git",
            "-c", "core.hooksPath=/dev/null",
            "-c", "transfer.fsckObjects=true",
            "-c", "protocol.allow=never",
            "-c", f"protocol.{self._allow}.allow=always",
            "-C", str(self.repo),
            *args,
        ]
        label = " ".join(args[:3])
        code, out, err, outcome = _run_bounded(command, stdin, self._env(), self._timeout, self._max_output)
        if outcome == "timeout":
            raise GitError(f"git {label} timed out after {self._timeout:.0f}s")
        if outcome == "overflow":
            raise GitError(f"git {label} output exceeded {self._max_output} bytes")
        if check and code != 0:
            raise GitError(f"git {label} failed ({code}): {err.decode(errors='replace')[-400:]}")
        return out

    # repository
    def ensure_repo(self, *, blobless: bool = True) -> None:
        if (self.repo / "HEAD").is_file():
            return
        self.repo.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(  # noqa: S603
            # An empty template: git's default one copies sample hooks carrying the executable bit, and this
            # plugin declares no `executes`, so it marks no file in its data directory executable
            # (req-vuln-mosaic-data-home-3). Hooks are off in any case (core.hooksPath above).
            ["git", "init", "-q", "--bare", "--template=", str(self.repo)],
            env=self._env(), check=True, capture_output=True, timeout=60,
        )
        self.run("remote", "add", "origin", self.remote)
        if blobless:
            self.run("config", "remote.origin.promisor", "true")
            self.run("config", "remote.origin.partialclonefilter", "blob:none")

    def fetch_tip(self, *, blobless: bool = True) -> str:
        """Fetch the branch tip at depth 1 and return its commit id."""
        args = ["fetch", "-q", "--depth", "1", "--no-tags"]
        args.append("--filter=blob:none" if blobless else "--no-filter")
        with self._step("fetch_tip"):
            self.run(*args, "origin", BRANCH)
        return self.run("rev-parse", "FETCH_HEAD").decode().strip()

    def applied(self) -> str | None:
        out = self.run("rev-parse", "--verify", "-q", APPLIED_REF, check=False).decode().strip()
        return out if _SHA_RE.fullmatch(out) else None

    def mark_applied(self, commit: str) -> None:
        if not _SHA_RE.fullmatch(commit):
            raise GitError("not a commit id")
        self.run("update-ref", APPLIED_REF, commit)

    def commit_time(self, commit: str) -> str:
        return self.run("show", "-s", "--format=%cI", commit).decode().strip()

    # reading
    def blob_ids(self, commit: str, paths: list[str]) -> dict[str, str | None]:
        """Blob id per path at ``commit`` without fetching the blobs (``None`` when absent).

        Read from the trees with ``ls-tree``, which needs no blob. ``cat-file --batch-check`` looks up each blob
        itself and, in a blobless clone, lazily fetched every one of them alone (VM-7)."""
        if not _SHA_RE.fullmatch(commit):
            raise GitError("not a commit id")
        found: dict[str, str | None] = dict.fromkeys(paths)
        for start in range(0, len(paths), 5000):
            chunk = paths[start : start + 5000]
            # Literal pathspecs: a path is matched as written, never as a glob.
            with self._step("blob_ids", len(chunk)):
                out = self.run("--literal-pathspecs", "ls-tree", "-z", "--full-tree", commit, "--", *chunk)
            for item in out.decode("utf-8", "surrogateescape").split("\0"):
                meta, _, path = item.partition("\t")
                parts = meta.split(" ")
                if path in found and len(parts) == 3 and parts[1] == "blob" and _SHA_RE.fullmatch(parts[2]):
                    found[path] = parts[2]
        return found

    def prefetch_blobs(self, shas: list[str]) -> None:
        """Bring blobs local in batches by object id (observed to work against GitHub, 2026-10-19)."""
        for start in range(0, len(shas), _BATCH):
            chunk = [s for s in shas[start : start + _BATCH] if _SHA_RE.fullmatch(s)]
            if chunk:
                # noop negotiation: we want only these blobs and send no "have" lines; with haves present the
                # upstream's rev-list refuses a bare blob want ("bad revision").
                with self._step("prefetch", len(chunk)):
                    self.run("-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags",
                             "--no-write-fetch-head", "origin", *chunk)

    def read_blobs(self, shas: list[str]) -> dict[str, bytes]:
        """Read blobs in bulk through ``cat-file --batch``, a bounded number per process."""
        out: dict[str, bytes] = {}
        unique = [s for s in dict.fromkeys(shas) if _SHA_RE.fullmatch(s)]
        for start in range(0, len(unique), 400):
            chunk = unique[start : start + 400]
            with self._step("read_blobs", len(chunk)):
                data = self.run("cat-file", "--batch", stdin=("\n".join(chunk) + "\n").encode())
            pos = 0
            for sha in chunk:
                eol = data.index(b"\n", pos)
                header = data[pos:eol].split(b" ")
                if len(header) != 3 or header[1] != b"blob":
                    raise GitError(f"object {sha} is not a readable blob")
                size = int(header[2])
                out[sha] = data[eol + 1 : eol + 1 + size]
                pos = eol + 1 + size + 1
        return out

    def diff(self, old: str, new: str) -> list[Change]:
        """Paths added, modified or deleted between two commits, whatever the gap."""
        raw = self.run("diff", "--raw", "--no-abbrev", "-z", "--no-renames", old, new)
        parts = raw.split(b"\0")
        changes: list[Change] = []
        i = 0
        while i + 1 < len(parts) and parts[i].startswith(b":"):
            meta = parts[i][1:].decode().split(" ")
            status, new_sha = meta[4][0], meta[3]
            path = parts[i + 1].decode("utf-8", "surrogateescape")
            changes.append(Change(status, path, None if status == "D" else new_sha))
            i += 2
        return changes

    def list_records(self, commit: str, prefix: str = "cves/") -> list[tuple[str, str]]:
        """Every blob path under ``prefix`` with its blob id at ``commit`` (full mode, and GHSA lookup)."""
        out = self.run("ls-tree", "-r", "-z", commit, prefix).decode("utf-8", "surrogateescape")
        entries = []
        for item in out.split("\0"):
            if not item:
                continue
            meta, _, path = item.partition("\t")
            parts = meta.split(" ")
            if len(parts) == 3 and parts[1] == "blob":
                entries.append((path, parts[2]))
        return entries

    def import_bundle(self, bundle: Path) -> str:
        """Fetch the branch from an operator-supplied git bundle (req-vuln-mosaic-mirror). Not network."""
        self.run("bundle", "verify", str(bundle))
        self.run("fetch", "-q", "--no-tags", str(bundle), f"+{BRANCH}:refs/mirror/{BRANCH}")
        return self.run("rev-parse", f"refs/mirror/{BRANCH}").decode().strip()
