"""Redacted findings that the workers save as they make them, so that a scan that ends early can report them.

A stage hands each worker one chunk, and a chunk returns its findings only when it ends.
"""

from contextlib import contextmanager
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
