"""Redacted findings that the workers save as they make them, so that a scan that ends early can report them.

A stage hands each worker one chunk, and a chunk returns its findings only when it ends. The same folder records the
URLs requested so far, so that no page is read twice in one scan.
"""

from contextlib import contextmanager
import hashlib
import json
import logging
import os
from pathlib import Path
import tempfile


logger = logging.getLogger(__name__)
_folder: Path | None = None


def folder() -> Path | None:
    return _folder


def share(path: Path | None) -> None:
    """Save findings to this folder from now on; a worker process receives it from its parent."""
    global _folder
    _folder = path


@contextmanager
def kept():
    """A private folder for the findings of one scan, deleted afterwards."""
    with tempfile.TemporaryDirectory(prefix="credentialthreat-", ignore_cleanup_errors=True) as path:
        share(Path(path))
        try:
            yield Path(path)
        finally:
            share(None)


def save(finding: tuple) -> None:
    """Append a finding to this process's own file. It is written before this returns, so it outlives the process."""
    if _folder is None:
        return
    try:
        with (_folder / f"{os.getpid()}.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(finding) + "\n")
    except OSError as exc:
        logger.error("Finding could not be saved (%s)", type(exc).__name__)


def first_request(url: str) -> bool:
    """Whether no process of this scan has requested the URL before; outside a scan, always.

    Two URLs that redirect to one page would read it twice, in any worker and any stage. The record is an empty file
    named after a hash of the URL, so it names no address, and creating it fails when it exists: of two workers that
    reach the URL at once, one goes on.
    """
    if _folder is None:
        return True
    name = hashlib.blake2b(url.encode("utf-8", "surrogatepass"), digest_size=16).hexdigest() + ".requested"
    try:
        os.close(os.open(_folder / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except FileExistsError:
        return False
    except OSError as exc:  # the request goes on without the record
        logger.error("Request could not be recorded (%s)", type(exc).__name__)
    return True


def saved() -> list[tuple]:
    """The findings of all processes of this scan."""
    found = []
    for file in sorted(_folder.iterdir()) if _folder else ():
        for line in file.read_text(encoding="utf-8").splitlines():
            try:
                origin, resource, matches = json.loads(line)
            except ValueError:  # cut off when the process was killed
                continue
            found.append((origin, resource, [tuple(match) for match in matches]))
    return found
