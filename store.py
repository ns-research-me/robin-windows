"""Saved investigations on disk."""
import hashlib
import json
import logging
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from typing import List, Optional

import scrape
from config import RobinConfig

logger = logging.getLogger(__name__)
# Structured audit trail for saved reports: process logs carry who/what file
# was written and a query digest, never the query or report itself.
audit_logger = logging.getLogger("store.audit")

DEFAULT_INVESTIGATIONS_DIR = "investigations"
# F-11: a saved record is bounded by the save schema (~300 KB); anything far
# larger is a foreign/corrupt file and is not read into memory.
MAX_INVESTIGATION_FILE_BYTES = 4 * 1024 * 1024

# Named in the save-failure warning. Keep it equal to the heading in
# TROUBLESHOOTING.md that explains the fix.
TROUBLESHOOTING_SECTION = "Saved investigations fail with permission denied on Linux"

FILENAME_PREFIX = "investigation_"
FILENAME_GLOB = FILENAME_PREFIX + "*.json"


def resolve_dir(investigations_dir=None, cfg: Optional[RobinConfig] = None) -> Path:
    """The directory investigations are written to and read from."""
    if investigations_dir:
        return Path(investigations_dir)
    cfg = cfg if cfg is not None else RobinConfig.from_env()
    return Path(cfg.investigations_dir or DEFAULT_INVESTIGATIONS_DIR)


def _scrub_value(value):
    """F-33: strip control/Cf characters from every string before persistence,
    whichever front door (MCP, UI, direct pipeline) produced the record."""
    if isinstance(value, str):
        return scrape.scrub_untrusted_text(value)
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _scrub_value(item) for key, item in value.items()}
    return value


def _as_record(investigation) -> dict:
    """The JSON body for a `pipeline.Investigation` or a plain mapping."""
    to_record = getattr(investigation, "to_record", None)
    if callable(to_record):
        return _scrub_value(dict(to_record()))
    return _scrub_value(dict(investigation))


def _candidate_names():
    """`investigation_<stamp>.json`, then `_1`, `_2`, ... for the same second."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    yield "{}{}.json".format(FILENAME_PREFIX, stamp)
    suffix = 1
    while True:
        yield "{}{}_{}.json".format(FILENAME_PREFIX, stamp, suffix)
        suffix += 1


def _write_new_file(directory: Path, body: str) -> str:
    """Atomically write `body` to the first free candidate name and return it.

    F-11: the body is written and fsynced to a hidden temp file first, then
    published under a final name with a hard link (which fails if the name
    exists, so two saves in the same second never share a file, and a crash
    mid-write leaves no partial `investigation_*.json`). Filesystems without
    hard links fall back to the old exclusive-create write.
    """
    fd, temp_name = tempfile.mkstemp(prefix=".investigation_", suffix=".tmp",
                                     dir=str(directory))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        for name in _candidate_names():
            target = directory / name
            try:
                os.link(temp_name, target)
            except FileExistsError:
                continue
            except OSError:
                try:
                    with target.open("x", encoding="utf-8", newline="\n") as handle:
                        handle.write(body)
                except FileExistsError:
                    continue
            return name
    finally:
        try:
            os.unlink(temp_name)
        except OSError:
            pass


def save_investigation(investigation, investigations_dir=None,
                       cfg: Optional[RobinConfig] = None):
    """Write an investigation to disk and return it with `saved_as` set.

    An OSError does not raise: it logs one warning naming the TROUBLESHOOTING
    entry, and the investigation comes back with `saved_as` unset.
    """
    directory = resolve_dir(investigations_dir, cfg)
    record = _as_record(investigation)
    record.setdefault("timestamp", datetime.now().isoformat())

    try:
        directory.mkdir(parents=True, exist_ok=True)
        body = json.dumps(record, indent=2)
        name = _write_new_file(directory, body)
    except OSError as exc:
        logger.warning(
            "Could not save the investigation to %s (%s). The investigation is "
            'intact in this session. See "%s" in TROUBLESHOOTING.md.',
            directory, exc, TROUBLESHOOTING_SECTION,
        )
        return investigation

    audit_logger.info(
        "investigation_saved name=%s bytes=%d query_sha256=%s preset=%s model=%s",
        name, len(body.encode("utf-8")),
        hashlib.sha256(str(record.get("query", "")).encode("utf-8")).hexdigest(),
        _audit_token(record.get("preset_key") or record.get("preset"), 40),
        _audit_token(record.get("model"), 60))

    if hasattr(investigation, "saved_as"):
        investigation.saved_as = name
    elif isinstance(investigation, dict):
        investigation["saved_as"] = name
    return investigation


def _audit_token(value, limit: int) -> str:
    """A log-safe, bounded token for audit fields that may hold remote text."""
    text = re.sub(r"[^A-Za-z0-9_.@/+-]", "_", str(value or ""))
    return text[:limit] or "-"


_FILENAME_RE = re.compile(
    r"^" + re.escape(FILENAME_PREFIX) + r"(\d{8}_\d{6})(?:_(\d+))?\.json$")


def _newest_first_key(path: Path):
    """Sort key: the save's timestamp, then its collision suffix as a number.

    A string sort would put `_9` after `_11`. The unsuffixed first save of a
    second ranks below `_1`; a name off the pattern sorts by its text, suffix -1.
    """
    match = _FILENAME_RE.match(path.name)
    if match:
        return (match.group(1), int(match.group(2) or 0))
    return (path.stem[len(FILENAME_PREFIX):], -1)


def load_investigations(investigations_dir=None,
                        cfg: Optional[RobinConfig] = None) -> List[dict]:
    """Every saved investigation, newest first, each carrying `_filename`.

    A file that cannot be read or parsed is skipped, so one bad file does not
    empty the list.
    """
    directory = resolve_dir(investigations_dir, cfg)
    try:
        paths = sorted(directory.glob(FILENAME_GLOB), key=_newest_first_key, reverse=True)
    except OSError as exc:
        logger.warning("Could not list %s (%s).", directory, exc)
        return []

    investigations = []
    for path in paths:
        try:
            if path.stat().st_size > MAX_INVESTIGATION_FILE_BYTES:
                logger.warning("Skipping oversized investigation %s.", path.name)
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.debug("Skipping unreadable investigation %s: %s", path.name, exc)
            continue
        if not isinstance(data, dict):
            continue
        data["_filename"] = path.name
        investigations.append(data)
    return investigations
