"""Targeted regression tests for the audit security, functionality, and UX fixes."""

import base64
import io
import json
import os
import zipfile
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from src.collections import (
    CollectionRegistry,
    _stage_restore,
    _zstd_decompress_stream_to_file,
)
from src.config import Settings, validate_deployment_config
from src.errors import CollectionToolError
from src.ledger import IdempotencyLedger, MAX_ENTRY_BYTES
from src.logging_util import redact_string, sanitize_data
from src.main import create_app
from src.oauth import OAuthStore
from src.sync_manager import SyncManager
from src.toolpolicy import CORRUPT_POLICY_SENTINEL, ToolPolicyStore, validate_patterns
from src.tools import media as media_tools
from src.users import UserStore
from src.webauth import LoginRateLimiter
from src.webflash import FLASH_COOKIE_NAME, MAX_FLASH_MESSAGE_CHARS, verify_flash


# ---------------------------------------------------------------------------
# 1. Streaming .colpkg restore cap + staged file cleanup
# ---------------------------------------------------------------------------


def _compress_zstd(data: bytes) -> bytes:
    try:
        from compression import zstd

        return zstd.compress(data)
    except ImportError:
        import zstandard

        return zstandard.ZstdCompressor().compress(data)


def test_zstd_decompress_stream_to_file_enforces_cap_and_streams_chunks():
    # Multi-chunk compressible payload (> 64 KiB) to exercise chunked streaming loop.
    raw = b"A" * (200 * 1024)
    compressed = _compress_zstd(raw)

    ok_out = io.BytesIO()
    written = _zstd_decompress_stream_to_file(io.BytesIO(compressed), ok_out, max_bytes=len(raw))
    assert written == len(raw)
    assert ok_out.getvalue() == raw

    capped_out = io.BytesIO()
    with pytest.raises(ValueError, match="exceeds the"):
        _zstd_decompress_stream_to_file(io.BytesIO(compressed), capped_out, max_bytes=len(raw) - 1)


def test_stage_restore_enforces_max_bytes_and_cleans_up_staged_file(tmp_path):
    backup = tmp_path / "backup.colpkg"
    payload = b"X" * (128 * 1024)
    compressed = _compress_zstd(payload)
    with zipfile.ZipFile(backup, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("collection.anki21b", compressed)

    staged = tmp_path / "staged.anki2"
    with pytest.raises(ValueError, match="exceeds the"):
        _stage_restore(str(backup), staged, max_bytes=64 * 1024)
    assert not staged.exists()


# ---------------------------------------------------------------------------
# 2. Fail-closed dirty-local check (with fields table)
# ---------------------------------------------------------------------------


class _FakeDB:
    def __init__(self, tables, cols_by_table, counts_by_table, *, fail_on=None):
        self._tables = tables
        self._cols_by_table = cols_by_table
        self._counts_by_table = counts_by_table
        self._fail_on = fail_on

    def list(self, sql):
        if self._fail_on == "sqlite_master" and "sqlite_master" in sql:
            raise RuntimeError("sqlite_master unreadable")
        if "sqlite_master" in sql:
            return list(self._tables)
        for table in self._cols_by_table:
            if f"pragma_table_info('{table}')" in sql:
                if self._fail_on == f"pragma:{table}":
                    raise RuntimeError("pragma error")
                return list(self._cols_by_table[table])
        return []

    def scalar(self, sql):
        for table, count in self._counts_by_table.items():
            if f"FROM {table} " in sql:
                if self._fail_on == f"scalar:{table}":
                    raise RuntimeError("scalar error")
                return count
        return 0


def test_has_dirty_local_state_checks_fields_and_fails_closed():
    # Dirty row in fields table is detected.
    db_dirty_fields = _FakeDB(
        tables=["notes", "fields"],
        cols_by_table={"notes": ["id", "usn"], "fields": ["ntid", "ord", "usn"]},
        counts_by_table={"notes": 0, "fields": 2},
    )
    dirty, reason = CollectionRegistry._has_unsynced_local_changes(SimpleNamespace(db=db_dirty_fields, media=None))
    assert dirty is True
    assert "fields" in reason

    # Missing usn column on a table is tolerated when pragma succeeds.
    db_no_usn = _FakeDB(
        tables=["notes", "fields"],
        cols_by_table={"notes": ["id", "usn"], "fields": ["ntid", "ord"]},
        counts_by_table={"notes": 0},
    )
    dirty, reason = CollectionRegistry._has_unsynced_local_changes(SimpleNamespace(db=db_no_usn, media=None))
    assert dirty is False
    assert reason == ""

    # DB query exception fails closed (returns True).
    db_fail = _FakeDB(
        tables=["notes"],
        cols_by_table={"notes": ["id", "usn"]},
        counts_by_table={"notes": 0},
        fail_on="scalar:notes",
    )
    dirty, reason = CollectionRegistry._has_unsynced_local_changes(SimpleNamespace(db=db_fail, media=None))
    assert dirty is True
    assert "unable to verify" in reason

    # Media have_dirty() exception fails closed (returns True).
    class _BrokenMedia:
        def have_dirty(self):
            raise RuntimeError("media db corrupt")

    dirty, reason = CollectionRegistry._has_unsynced_local_changes(
        SimpleNamespace(db=db_no_usn, media=_BrokenMedia())
    )
    assert dirty is True
    assert "media" in reason


# ---------------------------------------------------------------------------
# 3. Compound-key & ?code= redaction (preserving idempotency_key)
# ---------------------------------------------------------------------------


def test_compound_key_and_oauth_code_redaction_preserves_idempotency_key():
    msg = (
        'GET /oauth/callback?code=supersecretcode&state=ok '
        'data_encryption_key="enc-123" csrf_token=tok-456 '
        'password_hash=hash-789 idempotency_key="idem-keep-me"'
    )
    redacted = redact_string(msg)
    assert "supersecretcode" not in redacted
    assert "?code=[REDACTED]&state=ok" in redacted
    assert "enc-123" not in redacted
    assert "tok-456" not in redacted
    assert "hash-789" not in redacted
    assert 'idempotency_key="idem-keep-me"' in redacted

    payload = {
        "data_encryption_key": "secret1",
        "csrf_token": "secret2",
        "custom_password": "secret3",
        "token_hash": "secret4",
        "idempotency_key": "idem-123",
        "safe_field": "visible",
    }
    sanitized = sanitize_data(payload)
    assert sanitized["data_encryption_key"] == "[REDACTED]"
    assert sanitized["csrf_token"] == "[REDACTED]"
    assert sanitized["custom_password"] == "[REDACTED]"
    assert sanitized["token_hash"] == "[REDACTED]"
    assert sanitized["idempotency_key"] == "idem-123"
    assert sanitized["safe_field"] == "visible"


# ---------------------------------------------------------------------------
# 4. Media quota collision semantics + active extension block
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_store_media_file_blocks_active_extensions_and_enforces_additive_quota(tmp_path):
    users_file = str(tmp_path / "users.json")
    store = UserStore(users_file, encryption_secret="test-secret-key-123456")
    store.create_user("alice", "password1234", role="user")
    settings = Settings(
        data_dir=str(tmp_path),
        users_file=users_file,
        session_secret="test-secret-key-123456",
        sync_before_tools=False,
    )
    reg = CollectionRegistry(
        data_dir=str(tmp_path),
        max_user_media_files=1,
        max_user_storage_bytes=10 * 1024 * 1024,
    )
    sync_mgr = SyncManager(reg, store, settings)

    try:
        # Active script/HTML extensions are refused.
        for bad_name in ("evil.html", "page.HTM", "script.js", "mod.mjs"):
            with pytest.raises(CollectionToolError, match="not allowed"):
                await media_tools.store_media_file(
                    sync_mgr, reg, "alice", bad_name, base64.b64encode(b"hello").decode()
                )

        # First valid upload succeeds (hits max_user_media_files=1).
        first = await media_tools.store_media_file(
            sync_mgr, reg, "alice", "img.png", base64.b64encode(b"png-bytes").decode()
        )
        assert first.success is True

        # Uploading the same filename again must still be treated as additive
        # (col.media.write_data may suffix colliding names) and hit the 1-file cap.
        second = await media_tools.store_media_file(
            sync_mgr, reg, "alice", "img.png", base64.b64encode(b"png-bytes-2").decode()
        )
        assert second.success is False
        assert "media file limit" in (second.error or "").lower()
    finally:
        await reg.close_all()


# ---------------------------------------------------------------------------
# 5. Flash truncation + Path=/ clear + TrustedHostMiddleware loopback /health
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_flash_truncation_and_trusted_host_loopback_health(tmp_path):
    users_file = str(tmp_path / "users.json")
    secret = "test-secret-key-123456"
    store = UserStore(users_file, encryption_secret=secret)
    store.create_user("admin", "password1234", role="admin")

    settings = Settings(
        data_dir=str(tmp_path),
        users_file=users_file,
        session_secret=secret,
        allowed_hosts="anki.example.com",
        sync_before_tools=False,
    )
    app = create_app(settings)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
        # Loopback /health must pass even when ALLOWED_HOSTS is restricted.
        health_ok = await client.get("/health")
        assert health_ok.status_code == 200

        # Untrusted Host header must be rejected by TrustedHostMiddleware.
        bad_host = await client.get("/health", headers={"Host": "evil.example.org"})
        assert bad_host.status_code == 400

    # Verify flash truncation when an error message exceeds MAX_FLASH_MESSAGE_CHARS.
    async with httpx.AsyncClient(transport=transport, base_url="http://anki.example.com") as client:
        # Log in as admin to get a session cookie + CSRF token.
        login_page = await client.get("/login")
        assert login_page.status_code == 200
        import re

        prelogin_match = re.search(r'name="prelogin_token"\s+value="([^"]+)"', login_page.text)
        assert prelogin_match
        login_resp = await client.post(
            "/login",
            data={
                "username": "admin",
                "password": "password1234",
                "prelogin_token": prelogin_match.group(1),
            },
            follow_redirects=False,
        )
        assert login_resp.status_code == 303

        admin_page = await client.get("/admin")
        csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', admin_page.text)
        assert csrf_match

        # Trigger a very long error flash (> MAX_FLASH_MESSAGE_CHARS) via /portal/backup/create.
        async def _boom(*_args, **_kwargs):
            raise RuntimeError("X" * (MAX_FLASH_MESSAGE_CHARS + 200))

        app.state.anki_registry.backup_user = _boom  # type: ignore[method-assign]
        resp = await client.post(
            "/portal/backup/create",
            data={"csrf_token": csrf_match.group(1)},
            follow_redirects=False,
        )
        assert resp.status_code == 303
        flash_val = resp.cookies.get(FLASH_COOKIE_NAME)
        assert flash_val
        session_cookie = client.cookies.get("anki_session", "")
        parsed = verify_flash(secret, flash_val, binding=session_cookie)
        assert parsed is not None
        assert len(parsed[1]) <= MAX_FLASH_MESSAGE_CHARS
        assert parsed[1].endswith("…")

        # Visiting /admin with a flash cookie clears both Path=/admin and Path=/.
        after = await client.get("/admin")
        set_cookies = after.headers.get_list("set-cookie")
        flash_clears = [h for h in set_cookies if h.startswith(f"{FLASH_COOKIE_NAME}=")]
        assert any("Path=/admin" in h for h in flash_clears)
        assert any("Path=/" in h and "Path=/admin" not in h for h in flash_clears)

    await app.state.anki_registry.close_all()


# ---------------------------------------------------------------------------
# 6. ToolPolicyStore fail-closed sentinel + non-string validation
# ---------------------------------------------------------------------------


def test_tool_policy_corrupt_sentinel_and_non_string_rejection(tmp_path):
    with pytest.raises(ValueError, match="must be strings"):
        validate_patterns(["sync_collection", 123])  # type: ignore[list-item]

    policy_file = tmp_path / "tool_policy.json"
    policy_file.write_text("{not-json", encoding="utf-8")
    policy = ToolPolicyStore(str(policy_file))
    assert policy.is_corrupt() is True
    assert policy.check_tool("list_decks") == CORRUPT_POLICY_SENTINEL


# ---------------------------------------------------------------------------
# 7. LoginRateLimiter lockout-preserving eviction
# ---------------------------------------------------------------------------


def test_login_rate_limiter_evicts_unlocked_before_locked():
    now = [1000.0]
    limiter = LoginRateLimiter(max_failures=2, max_ip_failures=10, lockout_seconds=600, max_entries=3, now_fn=lambda: now[0])

    # Lock ("victim", "1.1.1.1") with 2 failures.
    limiter.record_failure("victim", "1.1.1.1")
    limiter.record_failure("victim", "1.1.1.1")
    assert limiter.check("victim", "1.1.1.1") is False

    # Churn unlocked entries from other IPs past max_entries=3.
    limiter.record_failure("other1", "2.2.2.2")
    limiter.record_failure("other2", "3.3.3.3")
    limiter.record_failure("other3", "4.4.4.4")

    # Locked entry must survive eviction.
    assert limiter.check("victim", "1.1.1.1") is False


# ---------------------------------------------------------------------------
# 8. OAuthStore persisted rotated refresh token replay detection
# ---------------------------------------------------------------------------


def test_oauth_rotated_refresh_replay_persists_across_reload(tmp_path):
    state_file = str(tmp_path / "oauth_state.json")
    store = OAuthStore(state_file)
    client = store.register_client("Test Client", ["https://example.com/cb"])
    access1, refresh1, _ = store.issue_grant_tokens("alice", client["client_id"])

    rotated = store.rotate_grant_tokens(refresh1, client["client_id"])
    assert rotated is not None
    access2, refresh2, _, _ = rotated

    # Reload from disk into a fresh OAuthStore instance.
    reloaded = OAuthStore(state_file)
    assert reloaded.authenticate_access_token(access2) is not None

    # Replaying refresh1 after reload must detect reuse and revoke the entire grant.
    assert reloaded.rotate_grant_tokens(refresh1, client["client_id"]) is None
    assert reloaded.authenticate_access_token(access2) is None
    assert reloaded.rotate_grant_tokens(refresh2, client["client_id"]) is None


# ---------------------------------------------------------------------------
# 9. IdempotencyLedger 64 KiB per-entry cap + error truncation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ledger_entry_size_cap_and_failure_truncation(tmp_path):
    ledger_path = str(tmp_path / "ledger.json")
    ledger = IdempotencyLedger(ledger_path)

    oversized_result = {"blob": "x" * (MAX_ENTRY_BYTES + 1024)}
    with pytest.raises(ValueError, match="maximum serialized size"):
        await ledger.record_success("k-big", oversized_result)
    assert await ledger.get("k-big") is None

    huge_err = "E" * (MAX_ENTRY_BYTES + 4096)
    await ledger.record_failure("k-err", huge_err)
    rec = await ledger.get("k-err")
    assert rec is not None
    assert rec["status"] == "failed"
    assert rec["error"].endswith("...")
    assert len(json.dumps({"k-err": rec}, separators=(",", ":")).encode("utf-8")) <= MAX_ENTRY_BYTES


# ---------------------------------------------------------------------------
# 10. Settings MCP_PATH normalization & DATA_ENCRYPTION_KEY validation
# ---------------------------------------------------------------------------


def test_settings_mcp_path_normalization_and_data_encryption_key_validation(tmp_path):
    s = Settings(
        data_dir=str(tmp_path),
        mcp_path="  mcp/v1/  ",
        session_secret="valid-session-secret-123",
        data_encryption_key="short",
    )
    assert s.mcp_path == "/mcp/v1"
    problems = validate_deployment_config(s)
    assert any("DATA_ENCRYPTION_KEY is too short" in p for p in problems)

    s_placeholder = Settings(
        data_dir=str(tmp_path),
        session_secret="valid-session-secret-123",
        data_encryption_key="replace-with-something",
    )
    problems2 = validate_deployment_config(s_placeholder)
    assert any("DATA_ENCRYPTION_KEY is still a placeholder" in p for p in problems2)
