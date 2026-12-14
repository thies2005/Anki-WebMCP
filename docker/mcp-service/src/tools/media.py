"""Media file storage, retrieval, and listing tools.

Path safety: ``_validate_media_filename`` only accepts a SINGLE path segment
(no ``/``, no ``\\``, not ``..``, no control characters), so a validated name
joined onto the media directory can never escape it. File bytes are never
logged — log lines carry filenames and sizes only.

Size policy: uploads and downloads larger than ``MEDIA_MAX_BYTES`` (default
16 MiB decoded) are refused (the MCP surface is not a bulk-transfer channel);
the same cap bounds both memory copies of one payload.
"""

import base64
import logging
import os
import stat
from typing import Any, Dict, Optional

from ..config import get_settings
from ..errors import CollectionToolError
from ..models import MutationResponse, SyncStatus, validate_media_filename
from ..sync_manager import SyncManager

logger = logging.getLogger("anki_mcp.tools.media")

_FILENAME_MAX_CHARS = 255
_FORBIDDEN_MEDIA_EXTENSIONS = frozenset({".html", ".htm", ".js", ".mjs"})


def _media_max_bytes() -> int:
    """Return the configured per-file media byte cap (MEDIA_MAX_BYTES)."""
    return get_settings().media_max_bytes


def _validate_media_filename(filename: str) -> str:
    """Accept only a safe single-segment media filename; raise CollectionToolError otherwise.

    Delegates the separator/``..``/control-char rule to the shared
    models.validate_media_filename so the rule can never drift between the
    pydantic layer and the tools layer; adds the empty/length checks this
    layer needs and converts to the tools' error type. Rejection happens
    BEFORE any filesystem or media-map access.
    """
    if not filename or not filename.strip():
        raise CollectionToolError("Media filename must not be empty.")
    if len(filename) > _FILENAME_MAX_CHARS:
        raise CollectionToolError(f"Media filename is limited to {_FILENAME_MAX_CHARS} characters.")
    try:
        return validate_media_filename(filename)
    except ValueError as e:
        raise CollectionToolError(str(e)) from e


def _reject_active_media_extension(filename: str) -> None:
    """Refuse active script/HTML media extensions to prevent stored XSS in card rendering."""
    ext = os.path.splitext(filename.strip())[1].lower()
    if ext in _FORBIDDEN_MEDIA_EXTENSIONS:
        raise CollectionToolError(
            f"Refusing media filename {filename!r}: active script/HTML extension {ext!r} is not allowed."
        )


def _decode_media_payload(data_base64: str) -> bytes:
    """Decode and size-cap a base64 media payload (with pre-decode length bound)."""
    max_bytes = _media_max_bytes()
    # Base64 encodes 3 bytes into 4 ASCII characters; bound before decoding to prevent OOM.
    max_b64_len = ((max_bytes + 2) // 3) * 4 + 4
    if len(data_base64) > max_b64_len:
        raise CollectionToolError(
            f"Media payload is too large: encoded payload exceeds limit for {max_bytes} bytes."
        )
    try:
        data = base64.b64decode(data_base64, validate=True)
    except ValueError as e:
        raise CollectionToolError(f"data_base64 is not valid base64: {e}") from e
    if len(data) > max_bytes:
        raise CollectionToolError(
            f"Media payload is too large: {len(data)} bytes decoded (limit is {max_bytes})."
        )
    return data


async def store_media_file(
    sync_manager: SyncManager,
    registry,
    username: str,
    filename: str,
    data_base64: str,
) -> MutationResponse:
    """Store a media file for the user's collection; returns the ACTUAL stored name.

    The wheel sanitizes names on write (e.g. 'a/b.txt' becomes 'ab.txt'), so
    the response carries the post-sanitization filename from
    ``col.media.write_data``. Not destructive — no snapshot.
    """
    _validate_media_filename(filename)  # before the mutation: no I/O on bad input
    _reject_active_media_extension(filename)
    data = _decode_media_payload(data_base64)
    logger.info("Executing store_media_file for %r: %r (%d bytes)", username, filename, len(data))

    def _store(col) -> Dict[str, Any]:
        media_dir = col.media.dir()
        strip_illegal = getattr(col.media, "strip_illegal", None)
        canonical_name = strip_illegal(filename) if callable(strip_illegal) else filename
        _validate_media_filename(canonical_name)
        _reject_active_media_extension(canonical_name)

        target_path = os.path.join(media_dir, canonical_name)
        if os.path.islink(target_path) or (
            canonical_name != filename and os.path.islink(os.path.join(media_dir, filename))
        ):
            raise CollectionToolError(f"Refusing symlink media target {canonical_name!r}.")

        # Always treat store_media_file as additive: col.media.write_data may
        # suffix colliding filenames rather than overwriting, so quota checks
        # must never assume an existing file will be replaced in place.
        is_new_file = True
        _media_bytes, media_count = registry.user_media_stats(username)
        if is_new_file and media_count >= registry.max_user_media_files:
            raise CollectionToolError(
                f"Per-user media file limit reached ({registry.max_user_media_files} files)."
            )
        total_storage = registry.user_storage_bytes(username)
        projected = total_storage + len(data)
        if projected > registry.max_user_storage_bytes:
            raise CollectionToolError(
                f"Per-user storage quota exceeded ({projected} > {registry.max_user_storage_bytes} bytes)."
            )
        actual_name = col.media.write_data(canonical_name, data)
        return {"filename": actual_name}

    async def _mutation() -> Dict[str, Any]:
        return await registry.run(username, _store)

    return await sync_manager.execute_mutation(
        username,
        operation_name="store_media_file",
        mutation_fn=_mutation,
    )


async def get_media_file(registry, username: str, filename: str) -> Dict[str, Any]:
    """Read a media file back as base64 (files over MEDIA_MAX_BYTES are refused)."""
    _validate_media_filename(filename)
    logger.info("Executing get_media_file for %r: %r", username, filename)

    def _read(col) -> Dict[str, Any]:
        path = os.path.join(col.media.dir(), filename)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except FileNotFoundError as exc:
            raise CollectionToolError(
                f"Media file {filename!r} not found in collection media."
            ) from exc
        except OSError as exc:
            raise CollectionToolError(
                f"Media file {filename!r} cannot be opened safely: {exc}"
            ) from exc
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise CollectionToolError(
                    f"Media file {filename!r} is not a regular file."
                )
            max_bytes = _media_max_bytes()
            if st.st_size > max_bytes:
                raise CollectionToolError(
                    f"Media file {filename!r} is too large to return ({st.st_size} bytes; "
                    f"limit is {max_bytes})."
                )
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise CollectionToolError(
                f"Media file {filename!r} is too large to return (limit is {max_bytes} bytes)."
            )
        return {
            "filename": filename,
            "size_bytes": len(data),
            "data_base64": base64.b64encode(data).decode("ascii"),
        }

    return await registry.run(username, _read)


async def list_media_files(registry, username: str, limit: int = 200) -> Dict[str, Any]:
    """List the user's media filenames (sorted), capped at ``limit`` entries."""
    limit = max(1, min(limit, 2000))
    logger.info("Executing list_media_files for %r: limit=%d", username, limit)

    def _list(col) -> Dict[str, Any]:
        media_dir = col.media.dir()
        names = sorted(
            name
            for name in os.listdir(media_dir)
            if not os.path.islink(os.path.join(media_dir, name))
            and os.path.isfile(os.path.join(media_dir, name))
        )
        return {
            "count": min(len(names), limit),
            "total": len(names),
            "truncated": len(names) > limit,
            "files": names[:limit],
        }

    return await registry.run(username, _list)


async def delete_media_file(
    sync_manager: SyncManager,
    registry,
    username: str,
    filename: str,
    confirm: bool = False,
    idempotency_key: Optional[str] = None,
) -> MutationResponse:
    """Move a media file to Anki's media trash after a fail-closed snapshot & confirm gate."""
    _validate_media_filename(filename)
    if not confirm:
        logger.info("delete_media_file for %r skipped: confirm=False", username)
        return MutationResponse(
            success=False,
            local_status="skipped",
            sync_status=SyncStatus(),
            error=(
                "This operation deletes a media file from your collection; pass confirm=true "
                "to proceed (a pre-delete-media collection snapshot is taken first)."
            ),
        )
    logger.info("Executing delete_media_file for %r: %r", username, filename)

    def _delete(col) -> Dict[str, Any]:
        path = os.path.join(col.media.dir(), filename)
        if os.path.islink(path):
            raise CollectionToolError(f"Refusing symlink media file {filename!r}.")
        if not os.path.isfile(path):
            raise CollectionToolError(f"Media file {filename!r} not found in collection media.")
        registry.snapshot_locked(col, username, "pre-delete-media")
        col.media.trash_files([filename])
        return {"filename": filename, "deleted": True, "snapshot_reason": "pre-delete-media"}

    async def _mutation() -> Dict[str, Any]:
        return await registry.run(username, _delete)

    return await sync_manager.execute_mutation(
        username,
        operation_name="delete_media_file",
        mutation_fn=_mutation,
        idempotency_key=idempotency_key,
        request_payload={"filename": filename},
    )
