"""Per-user Anki collection registry for the headless multi-user service.

The registry owns every account's on-disk Anki collection and is the ONLY
component that opens them (Task 5 tools call registry methods instead of an
AnkiConnect client). Data layout under ``settings.data_dir``::

    <data_dir>/users/<username>/collection.anki2
    <data_dir>/users/<username>/collection.media/
    <data_dir>/users/<username>/backups/
    <data_dir>/ledgers/<username>/ledger.json

Design invariants (verified against the anki==26.9.3 wheel):

- ``anki.collection.Collection`` is NOT thread-safe: all access to one user's
  collection is serialized behind that user's ``asyncio.Lock`` and executed on
  worker threads via ``asyncio.to_thread``.
- ``Collection(path)`` opens OR creates the collection; ``col.close()`` sets
  ``col.db = None`` and later use raises ``InvalidInput`` — a backend error
  with EMPTY ``args`` and ``str() == "CollectionNotOpen"`` (pinned wheel
  26.9.3).
- Tags are space-separated STRINGS in this API generation (relevant for
  callers of ``run()``; the registry itself is tag-agnostic).
- ``create_backup`` writes .colpkg files in the NEW package layout: the real
  database is the zstd-compressed ``collection.anki21b`` zip member, while
  ``collection.anki2`` is only a downgrade STUB (a SQLite file whose single
  note tells users to re-import in a newer client — restoring it would wipe
  the user's data). Restoring therefore reads ``collection.anki21b`` via the
  stdlib ``compression.zstd`` (Python 3.14+, PEP 784), falling back to the
  ``zstandard`` package on older Pythons, and falls back to a raw
  ``collection.anki2`` member only for legacy packages that lack 21b
  (all verified against the pinned wheel 26.9.3).

Locking model:

- Per-user ``asyncio.Lock``: guards the user's Collection handle and all
  file/thread state mutations for that user.
- Registry-level ``asyncio.Lock`` (``_registry_lock``): guards the
  open-collection dict (state creation, LRU eviction snapshots, idle sweep).
- Eviction/idle-close snapshot BOTH conditions (victim lock unlocked) and the
  detach (``victim.col = None``) inside ONE no-await critical section under
  ``_registry_lock``. Because ``run()`` reads ``state.col`` only while holding
  the user lock, a coroutine that acquires the victim's lock afterwards sees
  ``None`` and opens a fresh handle — it can never touch the detached one, so
  the detached handle is closed without holding any user lock and without a
  lock-ordering deadlock (a user lock is never awaited while holding
  ``_registry_lock``).
- ``drop_user`` (user-deletion hook) follows close_all's pattern: it pops the
  ``_UserState`` and detaches the handle in one critical section under
  ``_registry_lock``, then closes the detached handle while holding the
  popped state's user lock. An in-flight ``run()``/``sync_user`` therefore
  finishes before its handle is closed, while any call arriving after the pop
  creates fresh state and a fresh collection — a recreated username can never
  inherit the deleted account's serving state.
"""

import asyncio
import contextlib
import contextvars
import functools
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar
from urllib.parse import urlparse

from anki.collection import Collection
from anki.errors import InvalidInput, NetworkError, SyncError, SyncErrorKind
from anki.sync import SyncAuth, SyncOutput
from anki.sync_pb2 import SyncCollectionResponse

from .ledger import MAX_ENTRIES as LEDGER_MAX_ENTRIES
from .config import get_settings
from .ledger import IdempotencyLedger
from .logging_util import redact_string
from .users import USERNAME_RE

_T = TypeVar("_T")


async def _finish_before_cancel(operation: asyncio.Future[_T]) -> _T:
    """Retain the caller's locks until work already started has finished."""
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        while not operation.done():
            try:
                await asyncio.shield(operation)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not operation.cancelled():
            operation.exception()  # Observe any error while preserving the caller's cancellation.
        raise


async def _collection_worker(fn: Callable[..., _T], *args: Any, **kwargs: Any) -> _T:
    # Executor futures are independent of asyncio Tasks, including during
    # shutdown. Shielding keeps cancellation from releasing a collection lock
    # while native code in this worker is still using the handle.
    loop = asyncio.get_running_loop()
    call = functools.partial(fn, *args, **kwargs)
    worker = loop.run_in_executor(None, contextvars.copy_context().run, call)
    return await _finish_before_cancel(worker)



def _backport_decompress(data: bytes) -> bytes:
    """One-shot zstd decompression via the ``zstandard`` backport, fail-closed.

    Streaming adapter (``decompressobj``) because the wheel writes frames
    WITHOUT an embedded content size, which the backport's one-shot
    ``decompress()`` refuses ("could not determine content size in frame
    header"). Unlike the stdlib one-shot, the streaming path silently ACCEPTS
    garbage: an empty input decompresses to ``b""``, a truncated frame yields
    its partial prefix, and trailing bytes after a complete frame land in
    ``unused_data`` — all probed against zstandard 0.25.0. A restore must
    never half-apply a corrupt database, so each of those shapes fails LOUD:
    the frame is accepted only when it decompressed completely (``eof``) with
    no trailing data. ``zstandard`` is imported INSIDE so importing this
    module stays safe on runtimes without the backport.
    """
    import zstandard

    dobj = zstandard.ZstdDecompressor().decompressobj()
    out = dobj.decompress(data) + dobj.flush()
    if not dobj.eof or dobj.unused_data:
        raise ValueError(
            "truncated, empty, or trailing-data zstd frame (dobj.eof=%s, %d trailing bytes)"
            % (dobj.eof, len(dobj.unused_data))
        )
    return out


def _load_zstd_decompress():
    """One-shot zstd decompression for the wheel's backup member, or None.

    Prefers the stdlib ``compression.zstd`` (Python 3.14+, PEP 784) — what the
    Docker image runs. On older Pythons falls back to the ``zstandard``
    reference backport behind :func:`_backport_decompress`. Restore must never
    be the broken half of the backup/restore pair just because the runtime
    predates the stdlib module.
    """
    try:
        from compression import zstd

        return zstd.decompress
    except ImportError:
        pass
    try:
        import zstandard  # noqa: F401  (availability probe; the adapter imports it itself)

        return _backport_decompress
    except ImportError:
        return None


_zstd_decompress = _load_zstd_decompress()


def _zstd_decompress_stream_to_file(
    fh: Any, out_fh: Any, max_bytes: int, member_name: str = "collection.anki21b"
) -> int:
    """Streamingly decompress a zstd member into ``out_fh``, aborting above ``max_bytes``."""
    _chunk_size = 65536
    try:
        from compression import zstd
    except ImportError:
        zstd = None  # type: ignore[assignment]

    if zstd is not None:
        decompressor = zstd.ZstdDecompressor()
        written = 0
        while True:
            chunk = fh.read(_chunk_size)
            if not chunk:
                break
            if decompressor.eof:
                raise ValueError(
                    f"Trailing garbage after zstd stream in {member_name!r}"
                )
            remaining = min(_chunk_size, max_bytes - written + 1)
            piece = decompressor.decompress(chunk, max_length=remaining)
            if piece:
                written += len(piece)
                if written > max_bytes:
                    raise ValueError(
                        f"Decompressed {member_name!r} exceeds the {max_bytes}-byte restore cap"
                    )
                out_fh.write(piece)
            while not decompressor.eof and not decompressor.needs_input:
                remaining = min(_chunk_size, max_bytes - written + 1)
                more = decompressor.decompress(b"", max_length=remaining)
                if not more:
                    break
                written += len(more)
                if written > max_bytes:
                    raise ValueError(
                        f"Decompressed {member_name!r} exceeds the {max_bytes}-byte restore cap"
                    )
                out_fh.write(more)
        if not decompressor.eof or decompressor.unused_data:
            raise ValueError(
                f"Truncated, empty, or trailing-data zstd stream in {member_name!r}"
            )
        return written

    try:
        import zstandard
    except ImportError as e:
        raise ValueError(
            "No zstd decompression backend available (requires Python 3.14+ or 'zstandard')"
        ) from e

    dctx = zstandard.ZstdDecompressor()
    written = 0
    try:
        with dctx.stream_reader(
            fh, read_size=_chunk_size, read_across_frames=False, closefd=False
        ) as reader:
            while True:
                to_read = min(_chunk_size, max_bytes - written + 1)
                chunk = reader.read(to_read)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(
                        f"Decompressed {member_name!r} exceeds the {max_bytes}-byte restore cap"
                    )
                out_fh.write(chunk)
        if fh.read(1):
            raise ValueError(
                f"Trailing garbage after zstd stream in {member_name!r}"
            )
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(f"Invalid zstd stream in {member_name!r}: {e}") from e
    if written == 0:
        raise ValueError(f"Empty or truncated zstd stream in {member_name!r}")
    return written


def _zstd_decompress_stream(fh: Any, max_bytes: int, member_name: str = "collection.anki21b") -> bytes:
    """Streamingly decompress a zstd member into bytes, aborting above ``max_bytes``."""
    buf = io.BytesIO()
    _zstd_decompress_stream_to_file(fh, buf, max_bytes, member_name)
    return buf.getvalue()


def _validate_sync_redirect(new_endpoint: str, initial_endpoint: Optional[str]) -> str:
    """Validate AnkiWeb server-supplied sync redirect target (#22)."""
    if not isinstance(new_endpoint, str) or not new_endpoint:
        raise ValueError("Empty sync redirect endpoint")
    parsed = urlparse(new_endpoint)
    if parsed.scheme.lower() != "https" or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Untrusted sync redirect endpoint: {new_endpoint!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Sync redirect endpoint missing host: {new_endpoint!r}")
    if initial_endpoint:
        init = urlparse(initial_endpoint)
        init_host = (init.hostname or "").lower()
        if not init_host or (host != init_host and not host.endswith("." + init_host)):
            raise ValueError(
                f"Sync redirect host {host!r} does not match configured host {init_host!r}"
            )
    else:
        if host != "ankiweb.net" and not host.endswith(".ankiweb.net"):
            raise ValueError(f"Untrusted AnkiWeb sync redirect host: {host!r}")
    return new_endpoint


logger = logging.getLogger("anki_mcp.collections")

# Reasons embedded into backup filenames as backup-<timestamp>-<reason>.colpkg.
# The reason travels in the NAME so a backup's provenance survives on disk and
# list_backups() can report it without a sidecar index.
BACKUP_REASONS = (
    "pre-sync",
    "pre-full-download",
    "pre-delete-notes",
    "pre-change-note-type",
    "pre-find-and-replace",
    "pre-delete-deck",
    "pre-rename-deck",
    "pre-restore",
    "pre-remove-note-type-field",
    "pre-remove-note-type-template",
    "pre-delete-note-type",
    "pre-restore-note-type-stock",
    "pre-delete-media",
    "manual",
)

# Backup classes for retention (prune_backups): reasons whose snapshots are
# ROUTINE churn — written automatically on every sync or on-demand backup, so
# they arrive in bursts and are interchangeable — versus SAFETY snapshots,
# which guard one specific destructive operation (pre-delete-notes,
# pre-change-note-type, ...) and are irreplaceable once gone. Routine churn
# must never evict a safety snapshot, so the two classes get separate budgets.
ROUTINE_BACKUP_REASONS = frozenset({"pre-sync", "manual"})
# The routine budget never falls below this, so a retention cap full of safety
# snapshots still leaves room for recent pre-sync/manual states (and a bare
# backups/ directory full of foreign names is pruned to something, not zero).
_ROUTINE_BACKUP_FLOOR = 2

# backup-<timestamp>[-<reason>[-<collision attempt>]].colpkg. The timestamp is
# second-resolution and zero-padded; reason words are lowercase and hyphen-joined,
# which is why an uppercase or underscore-bearing suffix cannot masquerade as a
# reason. Ordering never relies on filenames alone: _backup_sort_key breaks
# same-second ties by mtime_ns and the numeric collision attempt (the reason
# group is non-greedy so a trailing -2/-3... lands in group 3, not the reason).
BACKUP_FILENAME_RE = re.compile(r"^backup-(\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2})(?:-([a-z0-9]+(?:-[a-z0-9]+)*?))?(?:-(\d+))?\.colpkg$")


def _parse_backup_filename(name: str) -> Optional[Tuple[str, Optional[str], int]]:
    """Split a backup filename into (timestamp, reason, collision attempt).

    The numeric suffix ``_backup_locked`` appends on a same-second, same-reason
    collision (``-2``, ``-3``, ...) is separated from the reason slug —
    ``backup-...-pre-sync-2.colpkg`` parses as reason ``pre-sync``, attempt 2,
    NOT reason ``pre-sync-2`` — while reasons without trailing digits stay
    intact. A base name without a suffix parses as attempt 1. Returns None for
    names that are not genuine backup filenames (foreign files must never be
    reported by list_backups or accepted by restore_backup).
    """
    match = BACKUP_FILENAME_RE.fullmatch(name)
    if match is None:
        return None
    attempt = match.group(3)
    return match.group(1), match.group(2), int(attempt) if attempt else 1


def _backup_sort_key(path: str) -> Tuple[str, int, int]:
    """Chronological sort key for a backup file: (timestamp, mtime_ns, attempt).

    The zero-padded timestamp is only second-resolution, so files written
    within the same second — reason-tagged renames and their numeric collision
    suffixes — tie on it; mtime_ns breaks those ties by actual write time and
    attempt by write order (1 < 2). Newest-first ordering is
    ``sorted(paths, key=_backup_sort_key, reverse=True)``; a plain filename
    tiebreak would be wrong (ASCII ``'.' > '-'`` sorts ``backup-<ts>-<r>.colpkg``
    AFTER ``backup-<ts>-<r>-2.colpkg``, i.e. oldest-first inverted). Names that
    do not parse and files whose stat fails (raced with prune) sort OLDEST
    (``""``/0), so retention evicts them before any genuine snapshot.
    """
    parsed = _parse_backup_filename(os.path.basename(path))
    if parsed is None:
        ts_str, attempt = "", 0
    else:
        ts_str, _reason, attempt = parsed
    try:
        mtime_ns = os.stat(path).st_mtime_ns
    except OSError:
        mtime_ns = 0
    return (ts_str, mtime_ns, attempt)

# Restore reads one zip member into memory; the bound rejects a bomb-sized
# member BEFORE the read allocates for it (chunked read stops at cap+1). Real
# collections are far below this; .colpkg files are only ever written by the
# wheel's create_backup, so this guards against a planted file, not traffic.
_MAX_RESTORE_MEMBER_BYTES = 1024 * 1024 * 1024

# Follow-up actions for a sync_collection handshake result. The wheel's
# sync_collection() performs login plus the regular delta sync and reports
# what more the server requires; the bulk transfers are separate calls.
_CHANGES_REQUIRED = SyncCollectionResponse.ChangesRequired


def _plan_sync_followup(out: SyncOutput) -> Tuple[str, Optional[int]]:
    """Map a ``sync_collection`` result to the follow-up the caller must run.

    Returns ``(action, server_media_usn)`` with action one of:

    - ``"none"``     — NO_CHANGES/NORMAL_SYNC: the handshake already settled
      everything (the regular delta runs inside ``sync_collection``).
    - ``"download"`` — the server holds a collection this client must pull
      wholesale (fresh/empty local collection, e.g. first sync of an account
      with existing data). Run ``full_upload_or_download(upload=False)`` with
      the response's ``server_media_usn``.
    - ``"upload"``   — the local collection must replace the server's. Run
      ``full_upload_or_download(upload=True)`` (no media USN).
    - ``"error"``    — FULL_SYNC asks for a user-chosen direction (desktop
      "on next sync, force full sync" option); the caller surfaces it as a
      failure unless the caller-supplied ``full_sync_direction`` settles it
      (see :meth:`sync_user`).

    Regression context: the first sync of a real account returns
    ``required: FULL_DOWNLOAD`` and, until this is acted on, the collection
    stays empty while the portal reports success.
    """
    required = out.required
    if required in (_CHANGES_REQUIRED.NO_CHANGES, _CHANGES_REQUIRED.NORMAL_SYNC):
        return "none", None
    if required == _CHANGES_REQUIRED.FULL_DOWNLOAD:
        return "download", int(out.server_media_usn)
    if required == _CHANGES_REQUIRED.FULL_UPLOAD:
        return "upload", None
    return "error", None


def _check_username(username: str) -> str:
    """Path-traversal guard: usernames become directory names under data_dir.

    Reuses Task 1's USERNAME_RE (same policy as src/users.py, matched with
    fullmatch so trailing-newline quirks cannot smuggle a path through).
    """
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise ValueError(
            f"Invalid username {username!r}: must match ^[a-z0-9_-]{{1,32}}$ "
            "(usernames are used as directory names and must be path-safe)"
        )
    return username


def _check_backup_reason(reason: str) -> str:
    """Return ``reason`` if it is one of BACKUP_REASONS, else raise ValueError."""
    if reason not in BACKUP_REASONS:
        raise ValueError(f"Invalid backup reason {reason!r}: must be one of {', '.join(BACKUP_REASONS)}")
    return reason


def _extract_collection_member_to_file(
    path: str, out_fh: Any, max_bytes: int = _MAX_RESTORE_MEMBER_BYTES
) -> int:
    """Stream the SQLite collection stored inside a .colpkg backup to ``out_fh``.

    Verified against the pinned wheel (26.9.3): ``create_backup`` writes the
    NEW colpkg layout — the real database is the zstd-compressed
    ``collection.anki21b`` member, while ``collection.anki2`` is only a
    downgrade STUB whose single note says "Please update to the latest Anki
    version, then import the .colpkg/.apkg file again"; restoring the stub
    would wipe the user's data, so it is NEVER used while the real member
    exists. Legacy packages (older wheels) carry the raw database in
    ``collection.anki2`` instead. Exactly one member is read directly —
    never ``extractall`` — so a crafted zip cannot write outside the target
    directory (zip-slip), and the streamed copy is byte-bounded so a planted
    bomb-sized member is rejected without buffering in memory.
    """
    _chunk_size = 65536

    def _bounded_copy(archive: "zipfile.ZipFile", name: str) -> int:
        info = archive.getinfo(name)
        if info.file_size > max_bytes or info.compress_size > max_bytes:
            raise ValueError(
                f"Backup {os.path.basename(path)!r} member {name!r} declares "
                f"{info.file_size} bytes, over the restore cap"
            )
        written = 0
        with archive.open(name) as fh:
            while True:
                to_read = min(_chunk_size, max_bytes - written + 1)
                chunk = fh.read(to_read)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(
                        f"Backup {os.path.basename(path)!r} member {name!r} exceeds the restore cap"
                    )
                out_fh.write(chunk)
        return written

    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        if "collection.anki21b" in names:
            if _zstd_decompress is None:
                raise ValueError(
                    f"Backup {os.path.basename(path)!r} stores its database in the zstd-compressed "
                    "'collection.anki21b' member but no zstd implementation is available; "
                    "restore requires Python 3.14+ (stdlib compression.zstd) or the "
                    "'zstandard' package (pip install zstandard)"
                )
            info = archive.getinfo("collection.anki21b")
            if info.file_size > max_bytes or info.compress_size > max_bytes:
                raise ValueError(
                    f"Backup {os.path.basename(path)!r} member 'collection.anki21b' declares "
                    f"{info.file_size} bytes, over the restore cap"
                )
            with archive.open("collection.anki21b") as fh:
                return _zstd_decompress_stream_to_file(fh, out_fh, max_bytes, "collection.anki21b")
        if "collection.anki2" in names:
            return _bounded_copy(archive, "collection.anki2")
        raise ValueError(
            f"Backup {os.path.basename(path)!r} contains no collection database "
            "(expected a 'collection.anki21b' or 'collection.anki2' member)"
        )


def _read_collection_member(path: str, max_bytes: int = _MAX_RESTORE_MEMBER_BYTES) -> bytes:
    """Return the SQLite collection bytes stored inside a .colpkg backup."""
    buf = io.BytesIO()
    _extract_collection_member_to_file(path, buf, max_bytes=max_bytes)
    return buf.getvalue()


def _stage_restore(
    backup_path: str, staged_path: Path, max_bytes: int = _MAX_RESTORE_MEMBER_BYTES
) -> None:
    try:
        with staged_path.open("wb") as staged:
            _extract_collection_member_to_file(backup_path, staged, max_bytes=max_bytes)
            staged.flush()
            os.fsync(staged.fileno())
        staged_path.chmod(0o600)

        # Read the staged file in isolation. SQLite must never recover or create a
        # journal for the candidate being checked.
        uri = f"{staged_path.resolve().as_uri()}?mode=ro&immutable=1"
        error = f"Backup {os.path.basename(backup_path)!r} does not contain a valid Anki collection"

        def compare_casefolded(left: str, right: str) -> int:
            left, right = left.casefold(), right.casefold()
            return (left > right) - (left < right)

        try:
            with contextlib.closing(sqlite3.connect(uri, uri=True)) as db:
                # The wheel declares this collation. quick_check checks structure
                # without verifying index order or UNIQUE constraints.
                db.create_collation("unicase", compare_casefolded)
                tables = db.execute(
                    "SELECT count(*) FROM sqlite_master "
                    "WHERE type = 'table' AND name IN ('col', 'notes', 'cards')"
                ).fetchone()
                if tables != (3,) or db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
                    raise ValueError(error)
        except sqlite3.DatabaseError as exc:
            raise ValueError(error) from exc
    except Exception:
        with contextlib.suppress(OSError):
            staged_path.unlink(missing_ok=True)
        raise


@dataclass
class _UserState:
    """Per-user registry entry. ``col`` is None while the user has no open collection."""

    username: str
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    col: Optional[Collection] = None
    last_used: float = 0.0
    closing: Optional[asyncio.Event] = None


class CollectionRegistry:
    """Lazily-opened, LRU-capped pool of per-user Anki collections.

    Constructor parameters mirror the Task 1 settings (``data_dir``,
    ``idle_timeout_minutes``, ``max_open_collections``,
    ``max_concurrent_syncs``, ``backup_retention``, and storage quotas);
    construction performs no I/O — collections, media/backup directories and
    ledgers are created lazily per user.
    """

    def __init__(
        self,
        data_dir: str,
        idle_timeout_minutes: int = 15,
        max_open_collections: int = 5,
        max_concurrent_syncs: int = 2,
        backup_retention: int = 20,
        max_user_storage_bytes: int = 512 * 1024 * 1024,
        max_user_media_files: int = 5000,
    ):
        self.data_dir = str(data_dir)
        self.idle_timeout_minutes = int(idle_timeout_minutes)
        self.max_open_collections = int(max_open_collections)
        self.max_concurrent_syncs = int(max_concurrent_syncs)
        self.backup_retention = int(backup_retention)
        self.max_user_storage_bytes = int(max_user_storage_bytes)
        self.max_user_media_files = int(max_user_media_files)
        # Retention < 1 would mean "delete every backup", including the one
        # sync just wrote; fail loud like Settings does for the same env var.
        if self.backup_retention < 1:
            raise ValueError(f"backup_retention must be >= 1, got {self.backup_retention}")
        if self.max_open_collections < 1:
            raise ValueError(f"max_open_collections must be >= 1, got {self.max_open_collections}")
        if self.max_concurrent_syncs < 1:
            raise ValueError(f"max_concurrent_syncs must be >= 1, got {self.max_concurrent_syncs}")
        # Test seam: the idle sweep compares against this many seconds.
        self._idle_seconds = self.idle_timeout_minutes * 60.0
        self._users: Dict[str, _UserState] = {}
        self._registry_lock = asyncio.Lock()
        self._shutting_down = False
        self._sync_semaphore = asyncio.Semaphore(self.max_concurrent_syncs)
        self._ledgers: Dict[str, IdempotencyLedger] = {}
        # IdempotencyLedger's constructor does a small file read; guard its
        # one-time creation with a threading lock so concurrent callers cannot
        # build two live objects for the same file.
        self._ledgers_lock = threading.Lock()

    # -- paths (each entry point validates the username first) ---------------

    def _user_root(self, username: str) -> str:
        return os.path.join(self.data_dir, "users", username)

    def _collection_path(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self._user_root(username), "collection.anki2")

    def _media_dir(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self._user_root(username), "collection.media")

    def _backups_dir(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self._user_root(username), "backups")

    def _ledger_path(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self.data_dir, "ledgers", username, "ledger.json")

    def _sync_state_path(self, username: str) -> str:
        _check_username(username)
        return os.path.join(self._user_root(username), "sync_state.json")

    def _load_full_download_timestamps(self, username: str, now: float) -> List[float]:
        """Return recent auto-full-download Unix timestamps within the last 24h."""
        path = self._sync_state_path(username)
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
        except (FileNotFoundError, OSError, ValueError):
            return []
        stamps = raw.get("auto_full_downloads", []) if isinstance(raw, dict) else []
        cutoff = now - 86400.0
        return [float(ts) for ts in stamps if isinstance(ts, (int, float)) and float(ts) >= cutoff]

    def _record_full_download_timestamp(self, username: str, now: float) -> None:
        """Persist an auto-full-download timestamp atomically in sync_state.json."""
        path = self._sync_state_path(username)
        stamps = self._load_full_download_timestamps(username, now)
        stamps.append(now)
        parent = os.path.dirname(path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        tmp_fd, tmp_path = tempfile.mkstemp(dir=parent, prefix="sync_state_", suffix=".tmp")
        try:
            with os.fdopen(tmp_fd, "w", encoding="utf-8") as f:
                json.dump({"auto_full_downloads": stamps}, f)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, path)
        except OSError:
            with contextlib.suppress(OSError):
                os.remove(tmp_path)

    @staticmethod
    def _has_unsynced_local_changes(col: Collection) -> Tuple[bool, str]:
        """Detect unsynced local mutations before an automatic full download.

        Checks ``usn = -1`` across content and schema tables (notes, cards,
        revlog, graves, decks, deck_config, notetypes, templates) rather than
        relying on ``col.mod > col.ls``, because read-only operations such as
        ``decks.select(...)`` bump ``col.mod`` and ``config.usn`` without any
        real user mutation. Falls back to ``col.mod > col.ls`` only when ``db``
        is absent (minimal test doubles).
        """
        db = getattr(col, "db", None)
        if db is not None and hasattr(db, "scalar"):
            existing_tables: Optional[set] = None
            if hasattr(db, "list"):
                try:
                    existing_tables = set(
                        db.list("SELECT name FROM sqlite_master WHERE type='table'")
                    )
                except Exception:
                    return True, "unable to verify unsynced state for sqlite_master"
            for table in (
                "notes",
                "cards",
                "revlog",
                "graves",
                "decks",
                "deck_config",
                "notetypes",
                "templates",
                "fields",
            ):
                if existing_tables is not None and table not in existing_tables:
                    continue
                if existing_tables is not None:
                    try:
                        cols = set(db.list(f"SELECT name FROM pragma_table_info('{table}')"))
                    except Exception:
                        return True, f"unable to verify unsynced state for {table}"
                    if "usn" not in cols:
                        continue
                try:
                    dirty_count = db.scalar(f"SELECT COUNT(*) FROM {table} WHERE usn = -1")
                except Exception:
                    return True, f"unable to verify unsynced state for {table}"
                if dirty_count and int(dirty_count) > 0:
                    return True, f"{int(dirty_count)} unsynced row(s) in {table}"
        media = getattr(col, "media", None)
        if media is not None and hasattr(media, "have_dirty"):
            try:
                if media.have_dirty():
                    return True, "unsynced local media changes"
            except Exception:
                return True, "unable to verify unsynced state for media"
        if db is None:
            mod = getattr(col, "mod", None)
            ls = getattr(col, "ls", None)
            if isinstance(mod, (int, float)) and isinstance(ls, (int, float)) and ls > 0 and mod > ls:
                return True, "local collection modified after last sync"
        return False, ""

    @staticmethod
    def _finish_media_sync(col: Collection, auth: Any, timeout_seconds: float = 30.0) -> None:
        """Start media sync after a full download and briefly wait for completion."""
        if not hasattr(col, "sync_media"):
            return
        try:
            col.sync_media(auth)
        except Exception as exc:
            logger.warning("Post-full-download media sync failed to start: %r", redact_string(str(exc)))
            return
        status_fn = getattr(col, "media_sync_status", None)
        if status_fn is None:
            return
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                st = status_fn()
                if not getattr(st, "active", False):
                    return
            except Exception:
                return
            time.sleep(0.25)

    def user_media_stats(self, username: str) -> Tuple[int, int]:
        """Return ``(total_bytes, regular_file_count)`` in user's media dir, ignoring symlinks."""
        _check_username(username)
        media_dir = self._media_dir(username)
        total_bytes = 0
        count = 0
        try:
            with os.scandir(media_dir) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    try:
                        if entry.is_file(follow_symlinks=False):
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                            count += 1
                    except OSError:
                        continue
        except FileNotFoundError:
            return 0, 0
        return total_bytes, count

    def user_storage_bytes(self, username: str) -> int:
        """Total regular-file bytes under ``users/<username>`` and ``ledgers/<username>`` (symlinks skipped)."""
        _check_username(username)
        roots = (
            self._user_root(username),
            os.path.dirname(self._ledger_path(username)),
        )
        total = 0
        for root in roots:
            if not os.path.isdir(root):
                continue
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                # Do not descend into symlinked subdirectories.
                dirnames[:] = [
                    d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))
                ]
                for fn in filenames:
                    fp = os.path.join(dirpath, fn)
                    if os.path.islink(fp):
                        continue
                    try:
                        st = os.lstat(fp)
                        if stat.S_ISREG(st.st_mode):
                            total += st.st_size
                    except OSError:
                        continue
        return total

    # -- the access primitive -------------------------------------------------

    async def run(self, username: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run ``fn(col, *args, **kwargs)`` with the user's open collection.

        Acquires the user's lock, opens (or creates) the collection, runs
        ``fn`` on a worker thread (the Collection is not thread-safe), and
        returns its result. Errors from ``fn`` propagate unchanged to the
        caller (tools translate them into structured output). If the failure
        is a stale/closed handle, the collection is reopened ONCE and the
        call retried ONCE.
        """
        _check_username(username)
        state = await self._get_state(username)
        async with state.lock:
            col = await self._ensure_open(state)
            try:
                return await _collection_worker(fn, col, *args, **kwargs)
            except Exception as exc:
                if state.col is col and self._is_stale(col, exc):
                    # %r over the MESSAGE (not %s over exc): backend exception
                    # text embeds client-controlled content VERBATIM (e.g. a
                    # find_and_replace regex=true pattern inside a Rust regex
                    # parse error), and %s would let one tool call author
                    # multi-line log records (CWE-117). The wheel's
                    # BackendError keeps args empty (message in _message), so
                    # %r of the exception object would drop the diagnostic.
                    logger.warning(
                        "Stale collection handle for %r (%s: %r); reopening once and retrying",
                        username,
                        type(exc).__name__,
                        str(exc),
                    )
                    col = await self._recover_stale(state, col)
                    return await _collection_worker(fn, col, *args, **kwargs)
                raise
            finally:
                state.last_used = time.time()

    @staticmethod
    def _is_stale(col: Collection, exc: Exception) -> bool:
        """True if ``exc`` indicates the handle was closed underneath us.

        Contract: the retry may fire ONLY when the handle was genuinely
        closed. The handle check is authoritative — ``col.close()`` sets
        ``db = None``, and every close path in this registry goes through
        ``col.close()``. The single fallback is the closed handle's EXACT
        backend signature: ``InvalidInput`` with EMPTY ``args`` and
        ``str(exc) == "CollectionNotOpen"`` (probed on the pinned wheel
        26.9.3 — a closed handle raises precisely that, while a backend
        INPUT error on a healthy handle, e.g. a bad find_and_replace regex,
        raises ``InvalidInput`` whose message is a ``<pre>regex parse
        error:...`` diagnostic). Exact type identity alone is not enough:
        it also matched those healthy-handle input errors, closing and
        reopening a good handle and re-executing ``fn`` (the retry re-runs
        it, so non-idempotent mutations must not be re-run). Exception TEXT
        beyond this one exact marker is still NEVER matched — tool-layer
        messages can carry user-controlled strings (model/field names), and
        an application exception that merely mentions "CollectionNotOpen"
        on a healthy handle must propagate unchanged (and is not an
        ``InvalidInput`` instance anyway, so it cannot match).
        """
        if getattr(col, "db", None) is None:
            return True
        return isinstance(exc, InvalidInput) and str(exc) == "CollectionNotOpen"

    async def _recover_stale(self, state: _UserState, col: Collection) -> Collection:
        """Drop a stale handle and reopen. Caller holds state.lock."""
        try:
            await _collection_worker(col.close)  # no-op when db is already None
        except Exception:
            logger.debug("Ignoring error while closing stale handle for %r", state.username, exc_info=True)
        state.col = None
        return await self._ensure_open(state)

    # -- open / evict / close --------------------------------------------------

    async def _get_state(self, username: str) -> _UserState:
        async with self._registry_lock:
            state = self._users.get(username)
            if state is None:
                state = _UserState(username=username)
                self._users[username] = state
            return state

    async def _ensure_open(self, state: _UserState) -> Collection:
        """Return the user's open collection, opening/creating it if needed.

        Caller must hold state.lock. Waits for any background close (eviction/idle
        reap) on ``state.closing`` and closes newly evicted victim handles BEFORE
        opening a new SQLite ``Collection`` handle (#9).
        """
        while True:
            col = state.col
            if col is not None and col.db is not None:
                return col
            if col is not None:
                # Handle exists but is closed (e.g. closed behind our back); replace it.
                state.col = None
                try:
                    await _collection_worker(col.close)
                except Exception:
                    logger.debug("Ignoring error closing detached handle for %r", state.username, exc_info=True)

            async with self._registry_lock:
                closing_ev = state.closing
            if closing_ev is not None:
                await closing_ev.wait()
                continue
            break

        username = state.username
        user_root = self._user_root(username)
        os.makedirs(user_root, mode=0o700, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(user_root, 0o700)
        os.makedirs(self._media_dir(username), mode=0o700, exist_ok=True)
        os.makedirs(self._backups_dir(username), mode=0o700, exist_ok=True)

        # LRU eviction BEFORE opening a new collection: pick victims under the
        # registry lock (mark victim.closing + detach atomically), close evicted
        # handles BEFORE opening the new SQLite handle, and signal/clear closing
        # in finally.
        async with self._registry_lock:
            evicted = self._evict_lru_locked(exclude=state)

        return await _finish_before_cancel(asyncio.create_task(self._open_after_eviction(state, evicted)))

    async def _open_after_eviction(
        self, state: _UserState, evicted: List[Tuple[_UserState, Collection, asyncio.Event]]
    ) -> Collection:
        for victim, old_col, ev in evicted:
            logger.info(
                "Evicted least-recently-used collection for %r (max_open_collections=%d)",
                victim.username,
                self.max_open_collections,
            )
            try:
                await _collection_worker(old_col.close)
            except Exception:
                logger.warning("Failed to close evicted collection for %r", victim.username, exc_info=True)
            finally:
                async with self._registry_lock:
                    if victim.closing is ev:
                        victim.closing = None
                ev.set()

        new_col = await _collection_worker(Collection, self._collection_path(state.username))

        shutting_down = False
        async with self._registry_lock:
            if self._shutting_down:
                shutting_down = True
            else:
                state.col = new_col
                state.last_used = time.time()

        if shutting_down:
            try:
                await _collection_worker(new_col.close)
            except Exception:
                logger.warning("Failed to close collection for %r during shutdown", state.username, exc_info=True)
            raise RuntimeError("CollectionRegistry is shutting down")

        return new_col

    def _evict_lru_locked(self, exclude: _UserState) -> List[Tuple[_UserState, Collection, asyncio.Event]]:
        """Detach LRU victims until there is room for one more open collection.

        Caller holds _registry_lock; contains no await points. Sets
        ``victim.closing`` so concurrent ``_ensure_open(victim)`` awaits close
        completion before opening a fresh SQLite handle.
        """
        evicted: List[Tuple[_UserState, Collection, asyncio.Event]] = []
        while self._open_count_locked() >= self.max_open_collections:
            victim: Optional[_UserState] = None
            for candidate in sorted(self._users.values(), key=lambda s: s.last_used):
                if candidate is exclude or candidate.col is None:
                    continue
                if not candidate.lock.locked():
                    victim = candidate
                    break
            if victim is None:
                logger.warning(
                    "All %d open collections are busy; temporarily exceeding max_open_collections=%d",
                    self._open_count_locked(),
                    self.max_open_collections,
                )
                break
            old_col = victim.col
            assert old_col is not None
            ev = asyncio.Event()
            victim.col = None
            victim.closing = ev
            evicted.append((victim, old_col, ev))
        return evicted

    def _open_count_locked(self) -> int:
        return sum(1 for s in self._users.values() if s.col is not None)

    async def close_idle(self) -> List[str]:
        """Close collections idle beyond idle_timeout_minutes; returns usernames closed.

        Loop-friendly: main() schedules this once a minute. Busy users are
        never touched; a user closed here reopens transparently on next use.
        """
        now = time.time()
        victims: List[Tuple[_UserState, Collection, asyncio.Event]] = []
        async with self._registry_lock:
            for state in self._users.values():
                if state.col is None or state.lock.locked():
                    continue
                if now - state.last_used >= self._idle_seconds:
                    old_col = state.col
                    ev = asyncio.Event()
                    state.col = None
                    state.closing = ev
                    victims.append((state, old_col, ev))
        if not victims:
            return []
        return await _finish_before_cancel(asyncio.create_task(self._close_idle_victims(victims)))

    async def _close_idle_victims(
        self, victims: List[Tuple[_UserState, Collection, asyncio.Event]]
    ) -> List[str]:
        closed: List[str] = []
        for state, old_col, ev in victims:
            try:
                await _collection_worker(old_col.close)
                closed.append(state.username)
                logger.info(
                    "Closed idle collection for %r (idle >= %d minute(s))",
                    state.username,
                    self.idle_timeout_minutes,
                )
            except Exception:
                logger.warning("Failed to close idle collection for %r", state.username, exc_info=True)
            finally:
                async with self._registry_lock:
                    if state.closing is ev:
                        state.closing = None
                ev.set()
        return closed

    async def close_all(self) -> None:
        """Close every open collection (shutdown hook).

        Waits for in-flight operations by acquiring each user's lock before
        closing that user's (already detached) handle.
        """
        async with self._registry_lock:
            self._shutting_down = True
            pending: List[Tuple[_UserState, Collection]] = []
            for state in self._users.values():
                if state.col is not None:
                    old_col = state.col
                    state.col = None
                    pending.append((state, old_col))
        try:
            for state, old_col in pending:
                try:
                    async with state.lock:
                        await _collection_worker(old_col.close)
                except Exception:
                    logger.warning("Failed to close collection for %r during shutdown", state.username, exc_info=True)
            if pending:
                logger.info("Closed %d open collection(s) at shutdown", len(pending))
        finally:
            async with self._registry_lock:
                self._shutting_down = False

    async def drop_user(self, username: str) -> None:
        """Detach ALL serving state for ``username`` (user-deletion hook)."""
        _check_username(username)
        async with self._registry_lock:
            state = self._users.pop(username, None)
            closing_ev = state.closing if state is not None else None
            detached_col = state.col if state is not None else None
            if state is not None:
                state.col = None
        if closing_ev is not None:
            await closing_ev.wait()
        if state is not None:
            try:
                async with state.lock:
                    col = state.col
                    state.col = None
                    if detached_col is not None:
                        await _collection_worker(detached_col.close)
                    if col is not None and col is not detached_col:
                        await _collection_worker(col.close)
            except Exception:
                logger.warning("Failed to close collection for deleted user %r", username, exc_info=True)
        with self._ledgers_lock:
            self._ledgers.pop(username, None)

    # -- introspection (tests / health endpoints) ------------------------------

    def open_usernames(self) -> List[str]:
        """Usernames with a currently-open collection, least-recently-used first."""
        return [
            s.username
            for s in sorted(self._users.values(), key=lambda s: s.last_used)
            if s.col is not None
        ]

    def is_open(self, username: str) -> bool:
        _check_username(username)
        state = self._users.get(username)
        return state is not None and state.col is not None and state.col.db is not None

    # -- per-user idempotency ledger -------------------------------------------

    def ledger(self, username: str) -> IdempotencyLedger:
        """The user's persistent idempotency ledger (created on first use)."""
        _check_username(username)
        with self._ledgers_lock:
            led = self._ledgers.get(username)
            if led is None:
                led = IdempotencyLedger(self._ledger_path(username), max_entries=LEDGER_MAX_ENTRIES)
                self._ledgers[username] = led
            return led

    # -- backup pruning ----------------------------------------------------------

    def prune_backups(self, username: str) -> List[str]:
        """Prune backups/ by retention CLASS; returns the sorted kept names.

        Files are classified via BACKUP_FILENAME_RE: a file whose reason tag
        exists and is NOT in ROUTINE_BACKUP_REASONS is SAFETY (a destructive-
        op snapshot such as pre-delete-notes); everything else — pre-sync and
        manual churn, plain and foreign names — is ROUTINE. The newest
        ``backup_retention`` SAFETY files and the newest
        ``max(_ROUTINE_BACKUP_FLOOR, backup_retention - kept_safety)``
        ROUTINE files survive; the rest are deleted. Routine pre-sync churn
        can therefore no longer evict destructive-op snapshots, at the cost
        of the total exceeding ``backup_retention`` by at most
        ``_ROUTINE_BACKUP_FLOOR``. "Newest" is _backup_sort_key order
        (timestamp, then mtime_ns/collision attempt within one second) —
        real Anki backups are named
        ``backup-YYYY-MM-DD-HH.MM.SS[-<reason>].colpkg`` (verified against
        the wheel), but a filename tiebreak alone would mis-order same-second
        collision suffixes. Exposed as a method for testability and reuse by
        sync_user.
        """
        _check_username(username)
        backup_dir = self._backups_dir(username)
        try:
            names = sorted(
                n
                for n in os.listdir(backup_dir)
                if not os.path.islink(os.path.join(backup_dir, n))
                and os.path.isfile(os.path.join(backup_dir, n))
            )
        except FileNotFoundError:
            return []

        def _is_safety(name: str) -> bool:
            match = BACKUP_FILENAME_RE.fullmatch(name)
            return match is not None and match.group(2) is not None and match.group(2) not in ROUTINE_BACKUP_REASONS

        def _key(name: str) -> Tuple[str, int, int]:
            return _backup_sort_key(os.path.join(backup_dir, name))

        # Newest first per class; within one second the sort key orders by
        # write time and collision attempt, not by ASCII filename.
        safety = sorted((name for name in names if _is_safety(name)), key=_key, reverse=True)
        routine = sorted((name for name in names if not _is_safety(name)), key=_key, reverse=True)
        kept_safety = list(safety[: self.backup_retention]) if self.backup_retention > 0 else []
        routine_budget = max(_ROUTINE_BACKUP_FLOOR, self.backup_retention - len(kept_safety))
        kept_routine = list(routine[:routine_budget]) if routine_budget > 0 else []

        # Enforce total backup byte budget under max_user_storage_bytes (#19),
        # trimming oldest routine backups first then oldest excess safety ones
        # while always retaining at least the newest 1 backup if present.
        def _bsize(name: str) -> int:
            try:
                return os.lstat(os.path.join(backup_dir, name)).st_size
            except OSError:
                return 0

        kept_all = sorted(kept_safety + kept_routine, key=_key, reverse=True)
        total_bytes = sum(_bsize(n) for n in kept_all)
        while len(kept_all) > 1 and total_bytes > self.max_user_storage_bytes:
            if kept_routine:
                victim = kept_routine.pop()
                kept_all.remove(victim)
                total_bytes -= _bsize(victim)
            elif len(kept_safety) > 1:
                victim = kept_safety.pop()
                kept_all.remove(victim)
                total_bytes -= _bsize(victim)
            else:
                break

        keep = set(kept_all)
        for name in names:
            if name not in keep:
                try:
                    os.remove(os.path.join(backup_dir, name))
                except OSError:
                    logger.warning("Failed to prune backup %s for %r", name, username, exc_info=True)
        return sorted(keep)

    # -- backups (snapshot engine) -----------------------------------------------

    def _backup_locked(self, col: Collection, username: str, reason: str) -> str:
        """Create a reason-tagged backup of the user's collection; returns its filename.

        The caller holds the user's lock (inside a ``run()`` closure, or under
        the lock in sync_user/restore_backup): ``create_backup`` must not race
        a concurrent collection operation. The backend writes a plain
        ``backup-<timestamp>.colpkg`` — verified against the wheel, it writes
        NO file when nothing changed since the last backup (returning False,
        or True while overwriting a same-second name), so the before/after
        directory diff is authoritative, not the return value. When no new
        file appears, the newest existing backup already IS the current state:
        routine callers get its name back, while a destructive-op (SAFETY)
        caller additionally gets a SAFETY-tagged copy — returning the routine
        name alone would let the next pre-sync burst prune it under the
        ROUTINE budget. The reason is inserted AFTER the unchanged timestamp
        prefix; ordering (here and in prune_backups/list_backups) goes through
        _backup_sort_key, so it stays chronological even within one second.
        Prunes on the way out — by retention CLASS: destructive-op (SAFETY)
        snapshots get ``backup_retention`` slots of their own and routine
        pre-sync churn cannot evict them, so the directory may hold up to
        ``backup_retention + _ROUTINE_BACKUP_FLOOR`` files in total.
        """
        _check_backup_reason(reason)
        backup_dir = self._backups_dir(username)
        try:
            before = set(os.listdir(backup_dir))
        except FileNotFoundError:
            before = set()
        col.create_backup(backup_folder=backup_dir, force=True, wait_for_completion=True)
        try:
            after = set(os.listdir(backup_dir))
        except FileNotFoundError:
            after = set()

        def _key(name: str) -> Tuple[str, int, int]:
            return _backup_sort_key(os.path.join(backup_dir, name))

        new_files = sorted(after - before, key=_key, reverse=True)
        if not new_files:
            # Nothing changed since the last backup (or a same-second backup
            # overwrote an existing plain name): the newest surviving backup
            # reflects the current state. Only genuine backup names qualify —
            # a foreign file must never be returned as a backup handle.
            existing = sorted(
                (
                    name
                    for name in after
                    if BACKUP_FILENAME_RE.fullmatch(name)
                    and not os.path.islink(os.path.join(backup_dir, name))
                    and os.path.isfile(os.path.join(backup_dir, name))
                ),
                key=_key,
                reverse=True,
            )
            if not existing:
                raise RuntimeError(f"No backup exists for user {username!r} and none was created")
            latest = existing[0]
            latest_reason = _parse_backup_filename(latest)[1]
            if reason not in ROUTINE_BACKUP_REASONS and (
                latest_reason is None or latest_reason in ROUTINE_BACKUP_REASONS
            ):
                # Anki skipped the write because the newest (routine) snapshot
                # already holds the current state — but THIS call snapshots a
                # destructive op. Materialize a dedicated SAFETY-tagged copy
                # of it: same bytes, own reason-tagged name, so retention
                # protects it under the SAFETY cap instead of letting routine
                # churn (which cannot evict SAFETY files) bury the only
                # pre-delete state behind fresh pre-sync backups.
                ts = time.strftime("%Y-%m-%d-%H.%M.%S", time.localtime())
                target = f"backup-{ts}-{reason}.colpkg"
                attempt = 2
                while os.path.exists(os.path.join(backup_dir, target)):
                    target = f"backup-{ts}-{reason}-{attempt}.colpkg"
                    attempt += 1
                shutil.copy2(os.path.join(backup_dir, latest), os.path.join(backup_dir, target))
                self.prune_backups(username)
                return target
            return latest
        newest = new_files[0]
        match = BACKUP_FILENAME_RE.fullmatch(newest)
        if match is None:
            # Unreachable for wheel-written names; fail loud rather than
            # rename an unexpected file into a mangled reason-tagged name.
            raise RuntimeError(f"Backup backend produced unexpected filename {newest!r}")
        final_name = f"backup-{match.group(1)}-{reason}.colpkg"
        # Same-second, same-reason snapshots must never overwrite each other:
        # os.rename silently REPLACES on POSIX, which would destroy the
        # pre-delete state a destructive op just snapshotted. Disambiguate
        # with a numeric suffix instead (_parse_backup_filename separates it
        # from the reason). Ordering note: within one second _backup_sort_key
        # breaks ties by mtime_ns and attempt, so the suffixed (later-written)
        # snapshot sorts NEWER than the base name — retention prunes the
        # older state first.
        candidate = final_name
        attempt = 2
        while os.path.exists(os.path.join(backup_dir, candidate)):
            candidate = f"backup-{match.group(1)}-{reason}-{attempt}.colpkg"
            attempt += 1
        os.rename(os.path.join(backup_dir, newest), os.path.join(backup_dir, candidate))
        self.prune_backups(username)
        return candidate

    def list_backups(self, username: str) -> List[Dict[str, Any]]:
        """Parse the user's backup files into display records, newest first.

        Only the backups directory is ever listed (never a caller-supplied
        path), and only files matching BACKUP_FILENAME_RE are returned —
        filenames are the only handles restore_backup accepts, so a crafted
        name can neither escape the directory nor reach the restore path.
        A missing directory (user never opened) yields an empty list.
        """
        _check_username(username)
        backup_dir = self._backups_dir(username)
        try:
            names = os.listdir(backup_dir)
        except FileNotFoundError:
            return []
        entries: List[Dict[str, Any]] = []
        for name in names:
            match = BACKUP_FILENAME_RE.fullmatch(name)
            if match is None:
                continue
            full_path = os.path.join(backup_dir, name)
            if os.path.islink(full_path) or not os.path.isfile(full_path):
                continue
            try:
                size = os.lstat(full_path).st_size
            except OSError:
                continue  # raced with prune_backups; never list a dead file
            entries.append(
                {
                    "filename": name,
                    "timestamp": match.group(1),
                    "reason": match.group(2) or "unknown",
                    "size_bytes": size,
                }
            )
        # Newest first by the chronological sort key: timestamp, then
        # mtime_ns/collision attempt within the same second (a plain filename
        # tiebreak would sort ``-2`` after the base name).
        entries.sort(
            key=lambda entry: _backup_sort_key(os.path.join(backup_dir, entry["filename"])),
            reverse=True,
        )
        return entries

    async def backup_user(self, username: str, reason: str) -> str:
        """Create a backup tagged with ``reason`` and return its filename.

        The public entry point for on-demand backups (portal, tests): the
        snapshot runs inside ``run()``'s user-lock + worker-thread discipline,
        exactly like every other collection access. An invalid reason is
        rejected BEFORE any collection is opened or directory created.
        """
        _check_username(username)
        _check_backup_reason(reason)

        def _backup(col: Collection) -> str:
            return self._backup_locked(col, username, reason)

        return await self.run(username, _backup)

    def snapshot_locked(self, col: Collection, username: str, reason: str) -> str:
        """Public face of ``_backup_locked`` for callers already inside ``run()``.

        The tools layer takes fail-closed snapshots inside its mutation
        closures (the per-user lock is already held there); reaching for the
        underscore-private method across the module boundary would freeze it
        as de-facto API. Tests keep monkeypatching ``_backup_locked`` — this
        alias deliberately delegates so the seam stays intact.
        """
        return self._backup_locked(col, username, reason)

    def backup_path(self, username: str, filename: str) -> str:
        """Filesystem path of a validated backup file inside the user's backups dir."""
        _check_username(username)
        if not BACKUP_FILENAME_RE.fullmatch(filename):
            raise ValueError(f"Invalid backup filename {filename!r}")
        full_path = os.path.join(self._backups_dir(username), filename)
        if os.path.islink(full_path):
            raise ValueError(f"Refusing symlink backup {filename!r}")
        return full_path

    # -- sync ------------------------------------------------------------------

    async def sync_user(
        self,
        username: str,
        ankiweb_email: str,
        ankiweb_password: str,
        endpoint: Optional[str] = None,
        on_step: Optional[Callable[[str], None]] = None,
        full_sync_direction: Optional[str] = None,
        acquire_timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Back up, then synchronize the user's collection with AnkiWeb.

        Contract (mirrors the legacy ambiguous-outcome behaviour that Task 5's
        ledger logic keys off):
        - ``{"success": True, "output": str(out)}`` on success;
        - ``{"success": False, "error": ..., "error_type": ...}`` on failure;
        - additionally ``"outcome_unknown": True`` when a network-layer error
          hit DURING ``sync_collection`` (the server may or may not have
          applied the transfer — the idempotency ledger must not poison the
          key). Login-stage failures are NOT ambiguous: nothing was synced.
        - additionally ``"full_sync_required": True`` when the server demands
          a full sync with a USER-CHOSEN direction and no ``full_sync_direction``
          was supplied; the failure is definitive (nothing was transferred).

        ``full_sync_direction`` settles that demand on this service instead of
        the desktop client: ``"upload"`` replaces AnkiWeb's copy with this
        service's collection, ``"download"`` replaces this service's
        collection with AnkiWeb's (a pre-sync backup already protects the
        losing side). It is ignored for every other handshake result, and any
        other value is rejected before any network call.

        ``acquire_timeout`` bounds only the WAIT for a global sync slot (the
        pre-tool automatic sync passes it so a saturated slot pool degrades to
        a quick "skipped" instead of stalling a client's mutation behind
        someone else's transfer): on ``asyncio.TimeoutError`` it returns
        ``{"success": False, "error_type": "TimeoutError"}`` WITHOUT taking
        the user lock, backing up, or syncing. ``None`` (the default) waits
        indefinitely, as sync_collection/portal syncs always have. The bound
        covers the semaphore acquire ONLY. If a backend call is already
        running when the coroutine is cancelled, the user lock and sync slot
        stay held until that call finishes.
        """
        _check_username(username)
        # Fail BEFORE any network call or directory creation when credentials
        # are missing — sync is opt-in per user.
        if not ankiweb_email or not ankiweb_password:
            return {
                "success": False,
                "error": "AnkiWeb credentials not set for this user; configure them before syncing",
                "error_type": "ValueError",
            }
        if full_sync_direction not in (None, "upload", "download"):
            return {
                "success": False,
                "error": (
                    f"Invalid full_sync_direction {full_sync_direction!r}: "
                    "must be 'upload' or 'download' (or omitted)"
                ),
                "error_type": "ValueError",
            }

        state = await self._get_state(username)
        # Global concurrency gate first, then the user lock (fixed order). An
        # acquire_timeout bounds ONLY this wait (see the docstring: the sync
        # itself is never cancelled mid-transfer); on timeout this returns
        # without taking the user lock, backing up, or syncing.
        if acquire_timeout is not None:
            try:
                await asyncio.wait_for(self._sync_semaphore.acquire(), timeout=acquire_timeout)
            except asyncio.TimeoutError:
                return {
                    "success": False,
                    "error": f"skipped: no sync slot free within {acquire_timeout}s",
                    "error_type": "TimeoutError",
                }
        else:
            await self._sync_semaphore.acquire()
        try:
            async with state.lock:
                col = await self._ensure_open(state)
                state.last_used = time.time()
                step = "backup"
                try:
                    if on_step is not None:
                        on_step("backup")
                    # Shared snapshot path (reason-tagged file + prune); runs on
                    # a worker thread because create_backup blocks until the
                    # backup lands, and it is safe here: we already hold the
                    # user lock, so no other collection access can interleave.
                    await _collection_worker(self._backup_locked, col, username, "pre-sync")

                    step = "login"
                    if on_step is not None:
                        on_step("login")
                    auth = await _collection_worker(col.sync_login, ankiweb_email, ankiweb_password, endpoint)

                    step = "sync"
                    if on_step is not None:
                        on_step("sync")
                    out = await _collection_worker(col.sync_collection, auth, True)

                    # Follow validated AnkiWeb endpoint redirects only (#22).
                    if out.new_endpoint:
                        auth.endpoint = _validate_sync_redirect(out.new_endpoint, endpoint)

                    followup, server_media_usn = _plan_sync_followup(out)
                    user_chosen = False
                    auto_downloaded = False
                    sync_warnings: List[str] = []
                    if followup == "error":
                        # FULL_SYNC: the server demands a direction. When no
                        # explicit direction was passed, consult
                        # ANKI_SYNC_MISMATCH_POLICY: "download" safely pulls
                        # from AnkiWeb if local state is clean and within
                        # cooldown/circuit-breaker limits; otherwise refuse and
                        # require an explicit choice.
                        if full_sync_direction is None:
                            settings = get_settings()
                            blocked_reason: Optional[str] = None
                            unsynced_detail: Optional[str] = None
                            if settings.anki_sync_mismatch_policy != "download":
                                blocked_reason = "policy_prompt"
                            else:
                                dirty, detail = await _collection_worker(self._has_unsynced_local_changes, col)
                                if dirty:
                                    blocked_reason = "unsynced_local_changes"
                                    unsynced_detail = detail
                                else:
                                    now_ts = time.time()
                                    recent_downloads = self._load_full_download_timestamps(username, now_ts)
                                    if (
                                        settings.anki_full_download_cooldown_seconds > 0
                                        and recent_downloads
                                        and (now_ts - max(recent_downloads)) < settings.anki_full_download_cooldown_seconds
                                    ):
                                        blocked_reason = "cooldown"
                                    elif (
                                        settings.anki_full_download_max_per_24h == 0
                                        or len(recent_downloads) >= settings.anki_full_download_max_per_24h
                                    ):
                                        blocked_reason = "circuit_breaker_24h"
                            if blocked_reason is not None:
                                reason_note = ""
                                if blocked_reason == "unsynced_local_changes":
                                    reason_note = f" Auto-download was skipped to protect local changes ({unsynced_detail})."
                                elif blocked_reason == "cooldown":
                                    reason_note = " Auto-download cooldown is active."
                                elif blocked_reason == "circuit_breaker_24h":
                                    reason_note = " Auto-download 24h limit reached."
                                refusal: Dict[str, Any] = {
                                    "success": False,
                                    "error": (
                                        "AnkiWeb requires a full sync with a user-chosen direction "
                                        "(the desktop client's 'force full sync' option was used on this "
                                        "account)."
                                        + reason_note
                                        + " Open the desktop client, run a full sync there to settle "
                                        "the direction, then sync this service again — or retry with "
                                        "full_sync_direction='upload' (replace AnkiWeb's copy with this "
                                        "service's collection) or 'download' (replace this service's "
                                        "collection with AnkiWeb's)."
                                    ),
                                    "error_type": "ValueError",
                                    "full_sync_required": True,
                                    "auto_download_blocked_reason": blocked_reason,
                                }
                                if unsynced_detail:
                                    refusal["unsynced_local_changes"] = unsynced_detail
                                return refusal
                            # Safe auto-download: take a protected safety snapshot first.
                            await _collection_worker(self._backup_locked, col, username, "pre-full-download")
                            auto_downloaded = True
                            followup = "download"
                            server_media_usn = int(out.server_media_usn)
                        else:
                            user_chosen = True
                            followup = full_sync_direction
                            server_media_usn = int(out.server_media_usn) if full_sync_direction == "download" else None
                    if followup == "download":
                        if on_step is not None:
                            on_step("full-download")
                        await _collection_worker(
                            col.full_upload_or_download,
                            auth=auth,
                            server_usn=server_media_usn,
                            upload=False,
                        )
                        if auto_downloaded:
                            self._record_full_download_timestamp(username, time.time())
                        # A full download replaces the local DB wholesale; clear
                        # stale idempotency entries and pull media to stay in sync.
                        try:
                            await _finish_before_cancel(asyncio.create_task(self.ledger(username).clear()))
                        except Exception as ledger_exc:
                            safe_ledger_err = redact_string(str(ledger_exc))
                            logger.warning(
                                "Failed to clear idempotency ledger for %r after full download: %r",
                                username,
                                safe_ledger_err,
                            )
                            sync_warnings.append("Failed to clear idempotency ledger after full download.")
                        await _collection_worker(self._finish_media_sync, col, auth)
                        mode_note = (
                            " with user-chosen direction"
                            if user_chosen
                            else (" automatically (ANKI_SYNC_MISMATCH_POLICY=download)" if auto_downloaded else "")
                        )
                        output = (
                            "Full download from AnkiWeb completed "
                            f"(host {out.host_number})"
                            + mode_note
                            + "; collection and media pulled to this service."
                        )
                    elif followup == "upload":
                        if on_step is not None:
                            on_step("full-upload")
                        await _collection_worker(
                            col.full_upload_or_download,
                            auth=auth,
                            server_usn=None,
                            upload=True,
                        )
                        output = (
                            "Full upload to AnkiWeb completed "
                            f"(host {out.host_number})"
                            + (" with user-chosen direction" if user_chosen else "")
                            + "; collection and media pushed from this service."
                        )
                    else:
                        output = str(out)
                    logger.info(
                        "Sync completed for %r (follow-up: %s%s)",
                        username,
                        followup,
                        ", user-chosen" if user_chosen else "",
                    )
                    ok_res: Dict[str, Any] = {"success": True, "output": output}
                    if sync_warnings:
                        ok_res["warnings"] = sync_warnings
                    return ok_res
                except Exception as exc:
                    safe_err = redact_string(str(exc))
                    result: Dict[str, Any] = {
                        "success": False,
                        "error": safe_err,
                        "error_type": type(exc).__name__,
                    }
                    if step == "sync" and self._is_ambiguous_sync_failure(exc):
                        result["outcome_unknown"] = True
                        logger.error(
                            "Network failure during sync_collection for %r; outcome unknown: %r",
                            username,
                            safe_err,
                        )
                    else:
                        logger.error("Sync failed for %r at step %r: %r", username, step, safe_err)
                    return result
        finally:
            # Covers every exit of the locked body above — returns, backend
            # exceptions, and cancellations alike — exactly like the former
            # ``async with self._sync_semaphore:`` did.
            self._sync_semaphore.release()

    @staticmethod
    def _is_ambiguous_sync_failure(exc: Exception) -> bool:
        """Network-layer failure mid-transfer: the true outcome is unknowable.

        Auth failures (SyncErrorKind.AUTH) are definitive — nothing changed.
        Everything else the backend reports as NetworkError / non-auth
        SyncError happened while the transfer was in flight.
        """
        if isinstance(exc, NetworkError):
            return True
        return isinstance(exc, SyncError) and getattr(exc, "kind", None) is not SyncErrorKind.AUTH

    # -- restore ------------------------------------------------------------------

    async def restore_backup(self, username: str, filename: str) -> Dict[str, Any]:
        """Replace the user's collection with the database inside ``filename``.

        Safety chain: the username is path-checked, and the filename must
        match BACKUP_FILENAME_RE AND be one of ``list_backups(username)``'s
        exact strings, so it can never carry a path component (traversal
        guard). Before anything is replaced a ``pre-restore`` snapshot is
        taken — a restore is itself reversible. The database is read out of
        the .colpkg zip as a single member and checked in a staging directory.
        The open collection handle is detached and closed with drop_user's discipline
        (detach under the registry lock, close while holding the user lock,
        so no other coroutine can touch the closing handle), and the bytes
        replace ``collection.anki2`` atomically (fsync + chmod 0600 + ``os.replace``).
        ``state.col`` stays ``None``, so the next ``run()`` reopens the
        restored file fresh. On success the per-user idempotency ledger is
        cleared (audit F-11): mutations committed after the snapshot was
        created were never applied to the restored collection, so their
        records must not replay. Returns the restore record for the caller.
        """
        _check_username(username)
        if not BACKUP_FILENAME_RE.fullmatch(filename) or filename not in {
            entry["filename"] for entry in self.list_backups(username)
        }:
            raise ValueError(f"Unknown backup {filename!r} for user {username!r}")

        state = await self._get_state(username)
        async with state.lock:
            backup_path = self.backup_path(username, filename)
            if not os.path.isfile(backup_path):
                raise ValueError(f"Unknown backup {filename!r} for user {username!r}")
            col = await self._ensure_open(state)
            state.last_used = time.time()
            collection_path = self._collection_path(username)
            max_restore_bytes = (
                min(_MAX_RESTORE_MEMBER_BYTES, self.max_user_storage_bytes)
                if self.max_user_storage_bytes > 0
                else _MAX_RESTORE_MEMBER_BYTES
            )
            with tempfile.TemporaryDirectory(dir=os.path.dirname(collection_path), prefix=".restore-") as staging:
                staged_path = Path(staging) / "collection.anki2"
                # Stage and check the target before the pre-restore snapshot.
                # At the retention cap, that snapshot may prune the target.
                await _collection_worker(_stage_restore, backup_path, staged_path, max_restore_bytes)
                snapshot = await _collection_worker(self._backup_locked, col, username, "pre-restore")
                # Detach the handle while holding both locks, then close it
                # while still holding the user lock.
                async with self._registry_lock:
                    old_col = state.col
                    state.col = None
                if old_col is not None:
                    try:
                        await _collection_worker(old_col.close)
                    except Exception:
                        logger.warning("Failed to close collection for %r before restore", username, exc_info=True)
                for sidecar in (
                    f"{collection_path}-wal",
                    f"{collection_path}-shm",
                    f"{collection_path}-journal",
                ):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(sidecar)
                os.replace(staged_path, collection_path)
            logger.info(
                "Restored collection for %r from %r (pre-restore snapshot: %r)",
                username,
                filename,
                snapshot,
            )
            # (e) Wipe the idempotency ledger (audit F-11): keys recorded
            # after the restored snapshot are stale — the restored collection
            # never saw those mutations, so replaying them would return
            # cached results without applying anything. The registry
            # accessor loads any on-disk ledger first, so records that
            # outlived a service restart are wiped too; the atomic save
            # runs on a worker thread under the ledger's own lock.
            await _finish_before_cancel(asyncio.create_task(self.ledger(username).clear()))
            return {"restored_from": filename, "pre_restore_snapshot": snapshot}
