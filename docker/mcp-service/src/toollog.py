"""Per-user MCP tool-usage log rendered on the portal's Tools page.

One JSONL file per account at ``<data_dir>/users/<username>/tool_usage.jsonl``,
appended by the ``_tool_guard`` wrapper in :mod:`src.main` on EVERY tool
call — reads included, and refused (disabled-tool) calls too — so the portal
shows what connectors actually did. When an account is deleted the whole
``users/<name>`` directory is archived to ``deleted/`` by the existing
deletion flow, so the log rides along with the collection.

GROWTH LIMIT: a ring buffer capped at MAX_ENTRIES most-recent entries;
persistence mirrors :class:`src.ledger.IdempotencyLedger` (atomic
mkstemp -> fsync -> os.replace under a per-user asyncio lock).

Client-controlled text (the tool name and error snippet) is control-char
stripped and length-capped BEFORE storage (CWE-117 posture): a hostile tool
argument can neither bloat the file per entry nor smuggle markup into the
portal table — the page additionally HTML-escapes everything it renders.
"""

import asyncio
import collections
import contextlib
from datetime import datetime, timezone
import json
import logging
import os
import tempfile
from typing import Any, Dict, List, Optional

from .logging_util import redact_string
from .users import USERNAME_RE

logger = logging.getLogger("anki_mcp.toollog")

MAX_ENTRIES = 1000
MAX_ERROR_CHARS = 300
MAX_TOOL_CHARS = 128


def _check_username(username: str) -> str:
    """Path-traversal guard: usernames become directory names under data_dir."""
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise ValueError(
            f"Invalid username {username!r}: must match ^[a-z0-9_-]{{1,32}}$"
        )
    return username


def sanitize_tool_name(tool: Any) -> str:
    """Control-char-stripped, length-capped tool name for storage."""
    text = str(tool)
    parts = [ch for ch in text if ch >= " " and ch != "\x7f"]
    return "".join(parts).strip()[:MAX_TOOL_CHARS]


def sanitize_error(message: Any) -> str:
    """Redacted, control-char-stripped, length-capped error snippet for storage."""
    text = redact_string(str(message))
    # Collapse line breaks and tabs into single spaces for readable one-line logs;
    # map any other control chars (and DEL) to '?'.
    parts = []
    for ch in text:
        if ch in ("\r", "\n", "\t"):
            parts.append(" ")
        elif ch >= " " and ch != "\x7f":
            parts.append(ch)
        else:
            parts.append("?")
    cleaned = " ".join("".join(parts).split())
    return cleaned[:MAX_ERROR_CHARS]


class ToolUsageLogger:
    """Per-user usage-log ring buffers, one JSONL file per account.

    Writes hold the per-user asyncio lock while appending or compacting.
    The atomic rewrite itself (mkstemp -> json.dump -> fsync -> os.replace)
    runs on a worker thread via ``asyncio.to_thread`` so the event loop is
    never blocked by disk I/O; the per-user lock is held across that call,
    so concurrent ``record`` calls stay serialized. Reads return copies,
    newest first.
    """

    def __init__(self, data_dir: str, max_entries: int = MAX_ENTRIES):
        self._data_dir = data_dir
        self.max_entries = max_entries
        self._logs: Dict[str, List[Dict[str, Any]]] = {}
        self._disk_lines: Dict[str, int] = {}
        self._locks: Dict[str, asyncio.Lock] = {}

    def _file_path(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self._data_dir, "users", username, "tool_usage.jsonl")

    def _legacy_file_path(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self._data_dir, "users", username, "tool_usage.json")

    def _lock_for(self, username: str) -> asyncio.Lock:
        lock = self._locks.get(username)
        if lock is None:
            # benign race: a duplicate Lock is discarded, the first one wins
            lock = asyncio.Lock()
            self._locks.setdefault(username, lock)
            lock = self._locks[username]
        return lock

    def _load(self, username: str) -> List[Dict[str, Any]]:
        jsonl_path = self._file_path(username)
        if os.path.exists(jsonl_path):
            entries_deque: collections.deque[Dict[str, Any]] = collections.deque(
                maxlen=self.max_entries
            )
            line_count = 0
            try:
                with open(jsonl_path, "r", encoding="utf-8") as f:
                    for raw in f:
                        stripped = raw.strip()
                        if not stripped:
                            continue
                        line_count += 1
                        try:
                            parsed = json.loads(stripped)
                        except ValueError:
                            continue
                        if isinstance(parsed, dict):
                            entries_deque.append(parsed)
                entries = list(entries_deque)
                self._disk_lines[username] = line_count
                logger.info(
                    "Loaded %d tool-usage entries for %r", len(entries), username
                )
                return entries
            except OSError as e:
                logger.error("Failed to read tool-usage log for %r: %s", username, e)
                self._disk_lines[username] = 0
                return []

        legacy_path = self._legacy_file_path(username)
        if not os.path.exists(legacy_path):
            self._disk_lines[username] = 0
            return []
        try:
            with open(legacy_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                entries = [e for e in data if isinstance(e, dict)][-self.max_entries :]
                self._disk_lines[username] = self.max_entries * 2  # trigger compaction on next write
                logger.info(
                    "Loaded %d legacy tool-usage entries for %r", len(entries), username
                )
                return entries
            logger.warning("Corrupted tool-usage log for %r; starting fresh", username)
        except (OSError, ValueError) as e:
            logger.error("Failed to read tool-usage log for %r: %s", username, e)
        self._disk_lines[username] = 0
        return []

    def _entries_for(self, username: str) -> List[Dict[str, Any]]:
        entries = self._logs.get(username)
        if entries is None:
            entries = self._load(username)
            self._logs[username] = entries
        return entries

    def _append_line(self, username: str, entry: Dict[str, Any]) -> None:
        path = self._file_path(username)
        dir_name = os.path.dirname(path)
        os.makedirs(dir_name, mode=0o700, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(dir_name, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
        except Exception as e:
            logger.error("Failed to append tool-usage log for %r: %s", username, e)
            raise

    def _save_atomic(self, username: str, entries: List[Dict[str, Any]]) -> None:
        path = self._file_path(username)
        dir_name = os.path.dirname(path)
        os.makedirs(dir_name, mode=0o700, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(dir_name, 0o700)
        temp_fd, temp_path = tempfile.mkstemp(dir=dir_name, prefix="toolusage_", suffix=".tmp")
        try:
            with os.fdopen(temp_fd, "w", encoding="utf-8") as f:
                for entry in entries:
                    f.write(json.dumps(entry, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, path)
        except Exception as e:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass
            logger.error("Failed to atomically save tool-usage log for %r: %s", username, e)
            raise

    async def record(
        self,
        username: str,
        tool: str,
        ok: bool,
        duration_ms: int,
        error: Optional[str] = None,
    ) -> None:
        """Append one entry, evicting beyond the cap and compacting periodically."""
        _check_username(username)
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tool": sanitize_tool_name(tool),
            "ok": bool(ok),
            "duration_ms": int(duration_ms),
            "error": sanitize_error(error) if error else None,
        }
        async with self._lock_for(username):
            entries = self._entries_for(username)
            entries.append(entry)
            while len(entries) > self.max_entries:
                entries.pop(0)
            disk_lines = self._disk_lines.get(username, 0) + 1
            try:
                if disk_lines >= max(self.max_entries * 2, 20):
                    await asyncio.to_thread(self._save_atomic, username, list(entries))
                    self._disk_lines[username] = len(entries)
                else:
                    await asyncio.to_thread(self._append_line, username, entry)
                    self._disk_lines[username] = disk_lines
            except Exception:
                logger.exception("Tool-usage log write failed for %r (in-memory kept)", username)

    async def recent(self, username: str, limit: int = 50) -> List[Dict[str, Any]]:
        """The most recent entries, newest first, as copies."""
        _check_username(username)
        if limit <= 0:
            return []
        async with self._lock_for(username):
            entries = self._entries_for(username)
            return [dict(e) for e in reversed(entries[-limit:])]

    def drop_user(self, username: str) -> None:
        """Forget the in-memory log buffer and lock for a deleted account.

        Audit F-01: the buffer is keyed by the username string, so an account
        recreated under the same name would otherwise start with the previous
        holder's tool history. The on-disk log rides along with the archived
        data directory in the deletion flow; this clears only the
        process-local state. Popping the lock keeps the same benign-race
        posture as ``_lock_for``: a concurrent writer either finishes on the
        old buffer or lazily recreates both entries.
        """
        _check_username(username)
        self._logs.pop(username, None)
        self._disk_lines.pop(username, None)
        self._locks.pop(username, None)
